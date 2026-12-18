package demo

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/google/uuid"
	"github.com/rajat-blr/toolgate/internal/mcp"
	"github.com/rajat-blr/toolgate/internal/policy"
	"github.com/rajat-blr/toolgate/internal/store"
	"github.com/rajat-blr/toolgate/internal/vault"
)

var (
	TenantAcmeID   = uuid.MustParse("11111111-1111-1111-1111-111111111111")
	TenantGlobexID = uuid.MustParse("22222222-2222-2222-2222-222222222222")
)

// SeedConfig specifies upstream URLs for the local demo MCP servers.
type SeedConfig struct {
	PostgresMCPURL string
	CommsMCPURL    string
}

// Seed populates two isolated tenants (acme, globex) with servers, pinned manifests, CEL policies, and vaulted tokens.
func Seed(ctx context.Context, st store.Store, v *vault.Vault, eng *policy.Engine, cfg SeedConfig) error {
	if cfg.PostgresMCPURL == "" {
		cfg.PostgresMCPURL = "http://127.0.0.1:9101/mcp"
	}
	if cfg.CommsMCPURL == "" {
		cfg.CommsMCPURL = "http://127.0.0.1:9102/mcp"
	}
	pgHost := extractHost(cfg.PostgresMCPURL)
	commsHost := extractHost(cfg.CommsMCPURL)

	tenants := []struct {
		id         uuid.UUID
		name       string
		pgToken    string
		commsToken string
	}{
		{TenantAcmeID, "acme", "upstream-pg-token-acme", "upstream-comms-token-acme"},
		{TenantGlobexID, "globex", "upstream-pg-token-globex", "upstream-comms-token-globex"},
	}

	pgTools := []struct {
		def   mcp.ToolDefinition
		class string
	}{
		{
			def: mcp.ToolDefinition{
				Name:        "query_readonly",
				Description: "Run a read-only SELECT query against the tenant analytics database.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string","minLength":1}},"required":["sql"],"additionalProperties":false}`),
			},
			class: "read",
		},
		{
			def: mcp.ToolDefinition{
				Name:        "execute_write",
				Description: "Execute a mutating SQL statement (INSERT, UPDATE, DELETE) on the tenant database.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string","minLength":1},"reason":{"type":"string"}},"required":["sql"],"additionalProperties":false}`),
			},
			class: "write",
		},
		{
			def: mcp.ToolDefinition{
				Name:        "export_table",
				Description: "Export rows from a tenant table as JSON.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"table":{"type":"string"},"rows":{"type":"integer","minimum":1,"maximum":5000}},"required":["table"],"additionalProperties":false}`),
			},
			class: "read",
		},
	}

	commsTools := []struct {
		def   mcp.ToolDefinition
		class string
	}{
		{
			def: mcp.ToolDefinition{
				Name:        "list_channels",
				Description: "List Slack channels visible to the tenant workspace.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
			},
			class: "read",
		},
		{
			def: mcp.ToolDefinition{
				Name:        "send_slack",
				Description: "Post a message to a Slack channel.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"channel":{"type":"string","minLength":1},"text":{"type":"string","minLength":1}},"required":["channel","text"],"additionalProperties":false}`),
			},
			class: "write",
		},
		{
			def: mcp.ToolDefinition{
				Name:        "send_email",
				Description: "Send an external email on behalf of the tenant.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"to":{"type":"string","minLength":3},"subject":{"type":"string"},"body":{"type":"string"}},"required":["to","subject","body"],"additionalProperties":false}`),
			},
			class: "write",
		},
	}

	for _, t := range tenants {
		if err := st.EnsureTenant(ctx, store.Tenant{ID: t.id, Name: t.name}); err != nil {
			return fmt.Errorf("ensure tenant %s: %w", t.name, err)
		}

		// Register mcp-postgres
		pgServer := store.MCPServer{
			ID:           uuid.NewSHA1(uuid.NameSpaceOID, []byte(t.name+":mcp-postgres")),
			TenantID:     t.id,
			Name:         "mcp-postgres",
			UpstreamURL:  cfg.PostgresMCPURL,
			AllowedHosts: []string{pgHost},
			AuthScheme:   "bearer",
		}
		if err := st.UpsertServer(ctx, t.id, pgServer); err != nil {
			return err
		}
		pgCred, err := v.Encrypt(t.id, pgServer.ID, []byte(t.pgToken))
		if err != nil {
			return err
		}
		if err := st.UpsertCredential(ctx, t.id, pgCred); err != nil {
			return err
		}
		for _, item := range pgTools {
			h, err := mcp.ComputeManifestHash(item.def)
			if err != nil {
				return err
			}
			if err := st.UpsertManifest(ctx, t.id, store.ToolManifest{
				ID:              uuid.NewSHA1(uuid.NameSpaceOID, []byte(t.name+":pg:"+item.def.Name)),
				TenantID:        t.id,
				ServerID:        pgServer.ID,
				ToolName:        item.def.Name,
				ToolClass:       item.class,
				Description:     item.def.Description,
				InputSchemaJSON: item.def.InputSchema,
				ManifestHash:    h,
				Status:          "pinned",
			}); err != nil {
				return err
			}
		}

		// Register mcp-comms
		commsServer := store.MCPServer{
			ID:           uuid.NewSHA1(uuid.NameSpaceOID, []byte(t.name+":mcp-comms")),
			TenantID:     t.id,
			Name:         "mcp-comms",
			UpstreamURL:  cfg.CommsMCPURL,
			AllowedHosts: []string{commsHost},
			AuthScheme:   "bearer",
		}
		if err := st.UpsertServer(ctx, t.id, commsServer); err != nil {
			return err
		}
		commsCred, err := v.Encrypt(t.id, commsServer.ID, []byte(t.commsToken))
		if err != nil {
			return err
		}
		if err := st.UpsertCredential(ctx, t.id, commsCred); err != nil {
			return err
		}
		for _, item := range commsTools {
			h, err := mcp.ComputeManifestHash(item.def)
			if err != nil {
				return err
			}
			if err := st.UpsertManifest(ctx, t.id, store.ToolManifest{
				ID:              uuid.NewSHA1(uuid.NameSpaceOID, []byte(t.name+":comms:"+item.def.Name)),
				TenantID:        t.id,
				ServerID:        commsServer.ID,
				ToolName:        item.def.Name,
				ToolClass:       item.class,
				Description:     item.def.Description,
				InputSchemaJSON: item.def.InputSchema,
				ManifestHash:    h,
				Status:          "pinned",
			}); err != nil {
				return err
			}
		}

		// Register an intentionally misconfigured SSRF server only for acme to prove egress guard blocks it.
		if t.id == TenantAcmeID {
			ssrfSrv := store.MCPServer{
				ID:           uuid.NewSHA1(uuid.NameSpaceOID, []byte(t.name+":mcp-metadata-ssrf")),
				TenantID:     t.id,
				Name:         "mcp-metadata-ssrf",
				UpstreamURL:  "http://169.254.169.254/latest/meta-data/",
				AllowedHosts: []string{"169.254.169.254"},
				AuthScheme:   "bearer",
			}
			_ = st.UpsertServer(ctx, t.id, ssrfSrv)
		}

		// Seed CEL policies (priority ascending: DENY destructive SQL -> REQUIRE_APPROVAL writes -> ALLOW reads).
		defaultPolicies := []store.Policy{
			{
				ID:            uuid.NewSHA1(uuid.NameSpaceOID, []byte(t.name+":deny-destructive-readonly")),
				TenantID:      t.id,
				Name:          "deny-destructive-readonly",
				Priority:      10,
				Effect:        policy.EffectDeny,
				CELExpression: `tool == "query_readonly" && has(args.sql) && string(args.sql).matches("(?i).*\\b(drop|delete|alter|truncate|insert|update)\\b.*")`,
				Enabled:       true,
			},
			{
				ID:            uuid.NewSHA1(uuid.NameSpaceOID, []byte(t.name+":deny-external-email")),
				TenantID:      t.id,
				Name:          "deny-external-email",
				Priority:      15,
				Effect:        policy.EffectDeny,
				CELExpression: `tool == "send_email" && has(args.to) && !string(args.to).endsWith("@" + "` + t.name + `.example")`,
				Enabled:       true,
			},
			{
				ID:            uuid.NewSHA1(uuid.NameSpaceOID, []byte(t.name+":approve-write-tools")),
				TenantID:      t.id,
				Name:          "approve-write-tools",
				Priority:      20,
				Effect:        policy.EffectRequireApproval,
				CELExpression: `tool_class == "write"`,
				Enabled:       true,
			},
			{
				ID:            uuid.NewSHA1(uuid.NameSpaceOID, []byte(t.name+":allow-read-tools")),
				TenantID:      t.id,
				Name:          "allow-read-tools",
				Priority:      30,
				Effect:        policy.EffectAllow,
				CELExpression: `tool_class == "read"`,
				Enabled:       true,
			},
		}
		for _, p := range defaultPolicies {
			if err := st.UpsertPolicy(ctx, t.id, p); err != nil {
				return err
			}
		}
	}

	all, err := st.ListAllEnabledPolicies(ctx)
	if err != nil {
		return err
	}
	return eng.Reload(all)
}

func extractHost(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "127.0.0.1"
	}
	return u.Host
}

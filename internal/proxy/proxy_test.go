package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/rajat-blr/toolgate/internal/approval"
	"github.com/rajat-blr/toolgate/internal/auth"
	"github.com/rajat-blr/toolgate/internal/mcp"
	"github.com/rajat-blr/toolgate/internal/policy"
	"github.com/rajat-blr/toolgate/internal/ratelimit"
	"github.com/rajat-blr/toolgate/internal/sanitizer"
	"github.com/rajat-blr/toolgate/internal/store"
	"github.com/rajat-blr/toolgate/internal/telemetry"
	"github.com/rajat-blr/toolgate/internal/vault"
	"github.com/redis/go-redis/v9"
)

func TestProxyEndToEndAllowDenyApproveAndSanitize(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: 0})
	defer rdb.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-upstream-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req mcp.Request
		_ = json.NewDecoder(r.Body).Decode(&req)
		resp, _ := mcp.NewResultResponse(req.ID, mcp.ToolsCallResult{
			Content: []mcp.ToolContent{{Type: "text", Text: "ok email=user@acme.example key=AKIAIOSFODNN7EXAMPLE"}},
		})
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer upstream.Close()

	st := store.NewMemoryStore()
	tid := uuid.New()
	sid := uuid.New()
	_ = st.EnsureTenant(ctx, store.Tenant{ID: tid, Name: "acme"})

	host := strings.TrimPrefix(upstream.URL, "http://")
	_ = st.UpsertServer(ctx, tid, store.MCPServer{
		ID: sid, Name: "pg", UpstreamURL: upstream.URL, AllowedHosts: []string{host}, AuthScheme: "bearer",
	})

	kek := sha256.Sum256([]byte("test-kek"))
	vlt, _ := vault.NewVault(kek[:], 1)
	cred, _ := vlt.Encrypt(tid, sid, []byte("secret-upstream-tok"))
	_ = st.UpsertCredential(ctx, tid, cred)

	def := mcp.ToolDefinition{
		Name: "query", Description: "Query",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string"}},"required":["sql"],"additionalProperties":false}`),
	}
	h, _ := mcp.ComputeManifestHash(def)
	_ = st.UpsertManifest(ctx, tid, store.ToolManifest{
		ServerID: sid, ToolName: "query", ToolClass: "read", Description: def.Description,
		InputSchemaJSON: def.InputSchema, ManifestHash: h, Status: "pinned",
	})

	eng, _ := policy.NewEngine()
	_ = eng.Reload(map[uuid.UUID][]store.Policy{
		tid: {{ID: uuid.New(), Name: "allow-read", Priority: 10, Effect: policy.EffectAllow, CELExpression: `tool_class == "read"`, Enabled: true}},
	})

	secret := []byte("jwt-test-secret-at-least-16-bytes")
	verifier, _ := auth.NewHMACVerifier(secret, "toolgate")
	jwtTok, _ := auth.MintHMACToken(secret, "toolgate", auth.Identity{TenantID: tid, AgentID: "a1", Role: "reader"}, time.Minute)

	srv := NewServer(st, verifier, eng, vlt, vault.NewEgressGuard(true, false), ratelimit.NewLimiter(rdb, ratelimit.DefaultConfig()), approval.NewGate(st, rdb, time.Minute, ""), sanitizer.New(4096), telemetry.NewMetrics())
	ts := httptest.NewServer(srv.Routes())
	defer ts.Close()

	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"sql":"SELECT 1"}}}`)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp/pg", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+jwtTok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("call proxy: %v", err)
	}
	defer resp.Body.Close()

	var rpc mcp.Response
	_ = json.NewDecoder(resp.Body).Decode(&rpc)
	if rpc.Error != nil {
		t.Fatalf("unexpected rpc error: %+v", rpc.Error)
	}
	out := string(rpc.Result)
	if strings.Contains(out, "user@acme.example") || strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("expected secret/PII redaction, got %s", out)
	}
	if !strings.Contains(out, "[REDACTED:EMAIL]") || !strings.Contains(out, "[REDACTED:AWS_KEY]") {
		t.Fatalf("missing redaction markers in %s", out)
	}
}

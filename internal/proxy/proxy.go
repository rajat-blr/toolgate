package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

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
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// Server is the ToolGate MCP data-plane reverse proxy.
type Server struct {
	Store     store.Store
	Auth      *auth.Verifier
	Schema    *mcp.SchemaValidator
	Policy    *policy.Engine
	Vault     *vault.Vault
	Egress    *vault.EgressGuard
	Limiter   *ratelimit.Limiter
	Approvals *approval.Gate
	Sanitizer *sanitizer.Sanitizer
	Metrics   *telemetry.Metrics
	Client    *http.Client
}

func NewServer(
	st store.Store,
	verifier *auth.Verifier,
	pol *policy.Engine,
	v *vault.Vault,
	egress *vault.EgressGuard,
	lim *ratelimit.Limiter,
	gate *approval.Gate,
	san *sanitizer.Sanitizer,
	metrics *telemetry.Metrics,
) *Server {
	if metrics == nil {
		metrics = telemetry.NewMetrics()
	}
	if san == nil {
		san = sanitizer.New(sanitizer.DefaultMaxBytes)
	}
	return &Server{
		Store:     st,
		Auth:      verifier,
		Schema:    mcp.NewSchemaValidator(),
		Policy:    pol,
		Vault:     v,
		Egress:    egress,
		Limiter:   lim,
		Approvals: gate,
		Sanitizer: san,
		Metrics:   metrics,
		Client:    egress.HTTPClient(),
	}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
	})
	mux.Handle("/metrics", s.Metrics.Handler())
	mux.Handle("/mcp/", s.Auth.Middleware(http.HandlerFunc(s.handleMCP)))
	return mux
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	reqStart := time.Now()
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	id, ok := auth.FromContext(r.Context())
	if !ok {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	serverName := strings.Trim(strings.TrimPrefix(r.URL.Path, "/mcp/"), "/")
	if serverName == "" {
		writeRPC(w, mcp.NewErrorResponse(nil, mcp.NewRPCError(mcp.CodeInvalidRequest, "missing MCP server name in path", nil)))
		return
	}

	ctx, span := s.Metrics.Tracer.Start(r.Context(), "mcp.proxy",
		trace.WithAttributes(
			attribute.String("tenant.id", id.TenantID.String()),
			attribute.String("agent.id", id.AgentID),
			attribute.String("mcp.server", serverName),
		),
	)
	defer span.End()
	traceID := span.SpanContext().TraceID().String()

	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeRPC(w, mcp.NewErrorResponse(nil, mcp.NewRPCError(mcp.CodeParseError, "failed to read request body", nil)))
		return
	}
	req, rpcErr := mcp.ParseRequest(body)
	if rpcErr != nil {
		writeRPC(w, mcp.NewErrorResponse(nil, rpcErr))
		return
	}

	srv, err := s.Store.GetServerByName(ctx, id.TenantID, serverName)
	if err != nil {
		s.Metrics.RequestsTotal.WithLabelValues(serverName, req.Method, "server_not_found").Inc()
		s.recordAudit(ctx, id, traceID, serverName, "", "DENY", mcp.CodePolicyDenied, "", "", map[string]any{"reason": "unknown or unauthorized server"})
		writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodePolicyDenied, "MCP server not registered for tenant", nil)))
		return
	}

	// Enforce SSRF & host allowlist before any outbound call.
	if _, err := s.Egress.ValidateTarget(srv.UpstreamURL, srv.AllowedHosts); err != nil {
		s.Metrics.RequestsTotal.WithLabelValues(serverName, req.Method, "egress_blocked").Inc()
		s.recordAudit(ctx, id, traceID, serverName, "", "EGRESS_BLOCKED", mcp.CodeEgressBlocked, "", "", map[string]any{"reason": err.Error()})
		writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeEgressBlocked, err.Error(), nil)))
		return
	}

	switch req.Method {
	case "initialize":
		s.handleInitialize(ctx, w, id, srv, body, req)
	case "tools/list":
		s.handleToolsList(ctx, w, id, traceID, srv, body, req)
	case "tools/call":
		s.handleToolsCall(ctx, w, r, id, traceID, srv, req, reqStart)
	default:
		s.Metrics.RequestsTotal.WithLabelValues(serverName, req.Method, "method_not_found").Inc()
		writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeMethodNotFound, "unsupported MCP method", nil)))
	}
}

func (s *Server) handleInitialize(ctx context.Context, w http.ResponseWriter, id *auth.Identity, srv *store.MCPServer, rawBody []byte, req *mcp.Request) {
	upResp, err := s.forwardUpstream(ctx, id.TenantID, srv, rawBody)
	if err != nil {
		s.Metrics.RequestsTotal.WithLabelValues(srv.Name, "initialize", "upstream_error").Inc()
		writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeInternalError, err.Error(), nil)))
		return
	}
	s.Metrics.RequestsTotal.WithLabelValues(srv.Name, "initialize", "allow").Inc()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(upResp)
}

func (s *Server) handleToolsList(ctx context.Context, w http.ResponseWriter, id *auth.Identity, traceID string, srv *store.MCPServer, rawBody []byte, req *mcp.Request) {
	upResp, err := s.forwardUpstream(ctx, id.TenantID, srv, rawBody)
	if err != nil {
		s.Metrics.RequestsTotal.WithLabelValues(srv.Name, "tools/list", "upstream_error").Inc()
		writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeInternalError, err.Error(), nil)))
		return
	}

	var rpcResp mcp.Response
	if err := json.Unmarshal(upResp, &rpcResp); err != nil || rpcResp.Error != nil {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(upResp)
		return
	}

	var listRes mcp.ToolsListResult
	if err := json.Unmarshal(rpcResp.Result, &listRes); err != nil {
		writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeInternalError, "invalid upstream tools/list result", nil)))
		return
	}

	pinnedList, err := s.Store.ListManifests(ctx, id.TenantID, &srv.ID)
	if err != nil {
		writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeInternalError, "failed to load pinned manifests", nil)))
		return
	}
	pinnedByName := make(map[string]store.ToolManifest, len(pinnedList))
	for _, m := range pinnedList {
		pinnedByName[m.ToolName] = m
	}

	safeTools := make([]mcp.ToolDefinition, 0, len(listRes.Tools))
	for _, tool := range listRes.Tools {
		pinned, ok := pinnedByName[tool.Name]
		if !ok || pinned.Status != "pinned" {
			// Unpinned or revoked tools are stripped fail-closed.
			continue
		}
		observedHash, err := mcp.ComputeManifestHash(tool)
		if err != nil || observedHash != pinned.ManifestHash {
			s.Metrics.ManifestDriftTotal.WithLabelValues(srv.Name, tool.Name).Inc()
			_ = s.Store.RecordDriftAlert(ctx, id.TenantID, store.DriftAlert{
				ServerID:            srv.ID,
				ServerName:          srv.Name,
				ToolName:            tool.Name,
				PinnedHash:          pinned.ManifestHash,
				ObservedHash:        observedHash,
				PinnedDescription:   pinned.Description,
				ObservedDescription: tool.Description,
				PinnedSchemaJSON:    pinned.InputSchemaJSON,
				ObservedSchemaJSON:  tool.InputSchema,
				Status:              "open",
			})
			s.recordAudit(ctx, id, traceID, srv.Name, tool.Name, "MANIFEST_DRIFT", mcp.CodeManifestDrift, "", "", map[string]any{
				"pinned_hash":   pinned.ManifestHash,
				"observed_hash": observedHash,
			})
			continue
		}
		safeTools = append(safeTools, tool)
	}

	out, _ := mcp.NewResultResponse(req.ID, mcp.ToolsListResult{Tools: safeTools})
	s.Metrics.RequestsTotal.WithLabelValues(srv.Name, "tools/list", "allow").Inc()
	writeRPC(w, out)
}

func (s *Server) handleToolsCall(ctx context.Context, w http.ResponseWriter, r *http.Request, id *auth.Identity, traceID string, srv *store.MCPServer, req *mcp.Request, reqStart time.Time) {
	params, pErr := mcp.ParseToolsCallParams(req.Params)
	if pErr != nil {
		writeRPC(w, mcp.NewErrorResponse(req.ID, pErr))
		return
	}

	canonArgs, err := mcp.CanonicalJSON(params.Arguments)
	if err != nil {
		writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeInvalidParams, "invalid JSON arguments", nil)))
		return
	}
	argsHash := approval.ComputeArgsHash(id.TenantID, srv.Name, params.Name, canonArgs)

	// 1. Pinned manifest lookup & drift verification (fail closed).
	manifestStart := time.Now()
	pinned, err := s.Store.GetManifest(ctx, id.TenantID, srv.ID, params.Name)
	if err != nil || pinned.Status != "pinned" {
		s.Metrics.RequestsTotal.WithLabelValues(srv.Name, "tools/call", "manifest_unpinned").Inc()
		s.recordAudit(ctx, id, traceID, srv.Name, params.Name, "MANIFEST_DRIFT", mcp.CodeManifestDrift, argsHash, "", map[string]any{"reason": "tool not pinned"})
		writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeManifestDrift, "tool is not pinned or has been revoked", nil)))
		return
	}
	// If any open drift alert exists for this server/tool, fail closed immediately.
	if alerts, aErr := s.Store.ListDriftAlerts(ctx, id.TenantID); aErr == nil {
		for _, a := range alerts {
			if a.Status == "open" && a.ServerID == srv.ID && a.ToolName == params.Name {
				s.Metrics.RequestsTotal.WithLabelValues(srv.Name, "tools/call", "manifest_drift").Inc()
				s.recordAudit(ctx, id, traceID, srv.Name, params.Name, "MANIFEST_DRIFT", mcp.CodeManifestDrift, argsHash, "", map[string]any{"alert_id": a.ID.String()})
				writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeManifestDrift, "tool blocked due to open manifest drift alert", map[string]any{"alert_id": a.ID.String()})))
				return
			}
		}
	}

	// 2. JSON Schema validation against pinned inputSchema.
	if err := s.Schema.Validate(pinned.InputSchemaJSON, canonArgs); err != nil {
		s.Metrics.StageOverheadSecs.WithLabelValues("schema").Observe(time.Since(manifestStart).Seconds())
		s.Metrics.RequestsTotal.WithLabelValues(srv.Name, "tools/call", "schema_invalid").Inc()
		s.recordAudit(ctx, id, traceID, srv.Name, params.Name, "SCHEMA_INVALID", mcp.CodeSchemaInvalid, argsHash, "", map[string]any{"error": err.Error()})
		writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeSchemaInvalid, err.Error(), nil)))
		return
	}
	s.Metrics.StageOverheadSecs.WithLabelValues("schema").Observe(time.Since(manifestStart).Seconds())

	// 3. CEL Policy evaluation.
	var argsMap map[string]any
	_ = json.Unmarshal(canonArgs, &argsMap)
	policyStart := time.Now()
	decision := s.Policy.Evaluate(id.TenantID, policy.EvalInput{
		Tenant:    id.TenantID.String(),
		Agent:     id.AgentID,
		Role:      id.Role,
		Server:    srv.Name,
		Tool:      params.Name,
		ToolClass: pinned.ToolClass,
		Args:      argsMap,
	})
	s.Metrics.StageOverheadSecs.WithLabelValues("policy").Observe(time.Since(policyStart).Seconds())
	s.Metrics.PolicyDecisions.WithLabelValues(srv.Name, params.Name, decision.Effect).Inc()

	switch decision.Effect {
	case policy.EffectDeny:
		s.Metrics.RequestsTotal.WithLabelValues(srv.Name, "tools/call", "denied").Inc()
		s.recordAudit(ctx, id, traceID, srv.Name, params.Name, "DENY", mcp.CodePolicyDenied, argsHash, "", map[string]any{"policy": decision.PolicyName, "reason": decision.Reason})
		writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodePolicyDenied, decision.Reason, map[string]any{"policy": decision.PolicyName})))
		return

	case policy.EffectRequireApproval:
		approvalHeader := strings.TrimSpace(r.Header.Get("X-ToolGate-Approval-Id"))
		if approvalHeader != "" {
			aid, err := uuid.Parse(approvalHeader)
			if err != nil {
				s.recordAudit(ctx, id, traceID, srv.Name, params.Name, "APPROVAL_INVALID", mcp.CodeApprovalRequired, argsHash, "", map[string]any{"reason": "invalid approval uuid"})
				writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeApprovalRequired, "invalid X-ToolGate-Approval-Id header", nil)))
				return
			}
			if _, err := s.Approvals.Consume(ctx, id.TenantID, aid, srv.Name, params.Name, canonArgs); err != nil {
				s.Metrics.RequestsTotal.WithLabelValues(srv.Name, "tools/call", "approval_rejected").Inc()
				s.recordAudit(ctx, id, traceID, srv.Name, params.Name, "APPROVAL_REJECTED", mcp.CodeApprovalRequired, argsHash, "", map[string]any{"approval_id": aid.String(), "reason": err.Error()})
				writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeApprovalRequired, err.Error(), map[string]any{"approval_id": aid.String()})))
				return
			}
		} else {
			pending, err := s.Approvals.CreatePending(ctx, id.TenantID, id.AgentID, srv.ID, srv.Name, params.Name, canonArgs)
			if err != nil {
				writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeInternalError, "failed to create pending approval", nil)))
				return
			}
			// Optional blocking wait mode via header.
			if strings.EqualFold(r.Header.Get("X-ToolGate-Wait-Approval"), "true") {
				status, waitErr := s.Approvals.WaitForDecision(ctx, id.TenantID, pending.ID, 20*time.Second)
				if waitErr == nil && status == store.ApprovalApproved {
					if _, cErr := s.Approvals.Consume(ctx, id.TenantID, pending.ID, srv.Name, params.Name, canonArgs); cErr == nil {
						goto ApprovedProceed
					}
				}
				s.recordAudit(ctx, id, traceID, srv.Name, params.Name, "APPROVAL_"+status, mcp.CodeApprovalRequired, argsHash, "", map[string]any{"approval_id": pending.ID.String()})
				writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeApprovalRequired, "approval not granted: "+status, map[string]any{"approval_id": pending.ID.String(), "status": status})))
				return
			}

			s.Metrics.RequestsTotal.WithLabelValues(srv.Name, "tools/call", "approval_required").Inc()
			s.recordAudit(ctx, id, traceID, srv.Name, params.Name, "REQUIRE_APPROVAL", mcp.CodeApprovalRequired, argsHash, "", map[string]any{"approval_id": pending.ID.String(), "policy": decision.PolicyName})
			writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeApprovalRequired, "human approval required before executing tool", map[string]any{
				"approval_id": pending.ID.String(),
				"args_hash":   pending.ArgsHash,
				"expires_at":  pending.ExpiresAt.Format(time.RFC3339),
			})))
			return
		}
	}

ApprovedProceed:
	// 4. Rate & write-budget check in Redis (fail closed).
	rlStart := time.Now()
	rlRes, rlErr := s.Limiter.Allow(ctx, id.TenantID, id.AgentID, pinned.ToolClass)
	s.Metrics.StageOverheadSecs.WithLabelValues("ratelimit").Observe(time.Since(rlStart).Seconds())
	if rlErr != nil || !rlRes.Allowed {
		reason := "rate limit exceeded"
		if rlErr != nil {
			reason = rlErr.Error()
		}
		s.Metrics.RequestsTotal.WithLabelValues(srv.Name, "tools/call", "rate_limited").Inc()
		s.recordAudit(ctx, id, traceID, srv.Name, params.Name, "RATE_LIMITED", mcp.CodeRateLimited, argsHash, "", map[string]any{"tool_class": pinned.ToolClass, "limit": rlRes.Limit, "reason": reason})
		writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeRateLimited, reason, map[string]any{"tool_class": pinned.ToolClass, "limit": rlRes.Limit})))
		return
	}

	// 5. Re-marshal clean request with canonical arguments and forward via Vault + EgressGuard.
	forwardPayload, _ := json.Marshal(mcp.Request{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      req.ID,
		Method:  "tools/call",
		Params:  mustMarshal(mcp.ToolsCallParams{Name: params.Name, Arguments: canonArgs}),
	})
	upRaw, err := s.forwardUpstream(ctx, id.TenantID, srv, forwardPayload)
	if err != nil {
		s.Metrics.RequestsTotal.WithLabelValues(srv.Name, "tools/call", "upstream_error").Inc()
		s.recordAudit(ctx, id, traceID, srv.Name, params.Name, "UPSTREAM_ERROR", mcp.CodeInternalError, argsHash, "", map[string]any{"error": err.Error()})
		writeRPC(w, mcp.NewErrorResponse(req.ID, mcp.NewRPCError(mcp.CodeInternalError, err.Error(), nil)))
		return
	}

	// 6. Sanitize upstream tool output before returning to agent.
	sanStart := time.Now()
	var upRPC mcp.Response
	var sanReport sanitizer.Report
	finalBytes := upRaw
	if err := json.Unmarshal(upRaw, &upRPC); err == nil && upRPC.Error == nil && len(upRPC.Result) > 0 {
		var toolRes mcp.ToolsCallResult
		if err := json.Unmarshal(upRPC.Result, &toolRes); err == nil {
			cleaned, rep := s.Sanitizer.SanitizeToolsCallResult(toolRes)
			sanReport = rep
			for cat, count := range rep.Redactions {
				s.Metrics.SanitizerRedacts.WithLabelValues(cat).Add(float64(count))
			}
			sanResp, _ := mcp.NewResultResponse(upRPC.ID, cleaned)
			finalBytes, _ = json.Marshal(sanResp)
		}
	}
	s.Metrics.StageOverheadSecs.WithLabelValues("sanitizer").Observe(time.Since(sanStart).Seconds())
	s.Metrics.StageOverheadSecs.WithLabelValues("total_overhead").Observe(time.Since(reqStart).Seconds())

	// 7. Hash-chained audit log entry.
	respSum := sha256.Sum256(finalBytes)
	meta := map[string]any{
		"policy":            decision.PolicyName,
		"tool_class":        pinned.ToolClass,
		"truncated":         sanReport.Truncated,
		"redactions":        sanReport.Redactions,
		"injection_signals": sanReport.InjectionSignals,
	}
	s.recordAudit(ctx, id, traceID, srv.Name, params.Name, "ALLOW", 0, argsHash, hex.EncodeToString(respSum[:]), meta)
	s.Metrics.RequestsTotal.WithLabelValues(srv.Name, "tools/call", "allow").Inc()

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(finalBytes)
}

func (s *Server) forwardUpstream(ctx context.Context, tenantID uuid.UUID, srv *store.MCPServer, payload []byte) ([]byte, error) {
	vaultStart := time.Now()
	cred, err := s.Store.GetCredential(ctx, tenantID, srv.ID)
	if err != nil {
		return nil, fmt.Errorf("missing upstream credential for server %s", srv.Name)
	}
	secretBytes, err := s.Vault.Decrypt(*cred)
	if err != nil {
		return nil, errors.New("failed to decrypt upstream credential")
	}
	secret := string(secretBytes)
	defer func() {
		for i := range secretBytes {
			secretBytes[i] = 0
		}
	}()
	s.Metrics.StageOverheadSecs.WithLabelValues("vault").Observe(time.Since(vaultStart).Seconds())

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.UpstreamURL, bytes.NewReader(payload))
	if err != nil {
		return nil, errors.New(vault.Scrub(err.Error(), secret))
	}
	upReq.Header.Set("Content-Type", "application/json")
	if srv.AuthScheme == "" || strings.EqualFold(srv.AuthScheme, "bearer") {
		upReq.Header.Set("Authorization", "Bearer "+secret)
	}

	resp, err := s.Client.Do(upReq)
	if err != nil {
		return nil, errors.New(vault.Scrub(fmt.Sprintf("upstream call failed: %v", err), secret))
	}
	defer resp.Body.Close()

	// Cap upstream read to 4 MB to protect proxy memory before sanitizer truncation.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, errors.New(vault.Scrub(fmt.Sprintf("read upstream body: %v", err), secret))
	}
	if resp.StatusCode >= 400 {
		return nil, errors.New(vault.Scrub(fmt.Sprintf("upstream HTTP %d: %s", resp.StatusCode, string(raw)), secret))
	}
	return raw, nil
}

func (s *Server) recordAudit(ctx context.Context, id *auth.Identity, traceID, serverName, toolName, decision string, errCode int, argsHash, respHash string, meta map[string]any) {
	metaBytes, _ := json.Marshal(meta)
	_, _ = s.Store.AppendAuditEvent(ctx, id.TenantID, store.AuditEvent{
		TraceID:      traceID,
		AgentID:      id.AgentID,
		ServerName:   serverName,
		ToolName:     toolName,
		Decision:     decision,
		ErrorCode:    errCode,
		ArgsHash:     argsHash,
		ResponseHash: respHash,
		MetadataJSON: metaBytes,
	})
}

func mustMarshal(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func writeRPC(w http.ResponseWriter, resp mcp.Response) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

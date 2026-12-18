package proxy

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/rajat-blr/toolgate/internal/approval"
	"github.com/rajat-blr/toolgate/internal/audit"
	"github.com/rajat-blr/toolgate/internal/mcp"
	"github.com/rajat-blr/toolgate/internal/policy"
	"github.com/rajat-blr/toolgate/internal/store"
	"github.com/rajat-blr/toolgate/internal/telemetry"
)

// ControlPlane exposes tenant-scoped operator APIs for policies, manifests, drift alerts, approvals, and audits.
type ControlPlane struct {
	Store     store.Store
	Policy    *policy.Engine
	Approvals *approval.Gate
	Metrics   *telemetry.Metrics
}

func NewControlPlane(st store.Store, pol *policy.Engine, gate *approval.Gate, metrics *telemetry.Metrics) *ControlPlane {
	if metrics == nil {
		metrics = telemetry.NewMetrics()
	}
	return &ControlPlane{
		Store:     st,
		Policy:    pol,
		Approvals: gate,
		Metrics:   metrics,
	}
}

func (cp *ControlPlane) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/metrics", cp.Metrics.Handler())
	mux.HandleFunc("/v1/tenants", cp.handleTenants)
	mux.HandleFunc("/v1/policies", cp.handlePolicies)
	mux.HandleFunc("/v1/policies/reload", cp.handlePolicyReload)
	mux.HandleFunc("/v1/manifests", cp.handleManifests)
	mux.HandleFunc("/v1/manifests/pin", cp.handleManifestPin)
	mux.HandleFunc("/v1/drift-alerts", cp.handleDriftAlerts)
	mux.HandleFunc("/v1/drift-alerts/", cp.handleDriftAlertAction)
	mux.HandleFunc("/v1/approvals", cp.handleApprovals)
	mux.HandleFunc("/v1/approvals/", cp.handleApprovalAction)
	mux.HandleFunc("/v1/audit", cp.handleAuditList)
	mux.HandleFunc("/v1/audit/verify", cp.handleAuditVerify)
	return withCORS(mux)
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Tenant-Id")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func tenantFromRequest(r *http.Request) (uuid.UUID, bool) {
	raw := strings.TrimSpace(r.Header.Get("X-Tenant-Id"))
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return uuid.Nil, false
	}
	return id, true
}

func (cp *ControlPlane) handleTenants(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tenants, err := cp.Store.ListTenants(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]any{"tenants": tenants})
}

func (cp *ControlPlane) handlePolicies(w http.ResponseWriter, r *http.Request) {
	tid, ok := tenantFromRequest(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "missing or invalid X-Tenant-Id")
		return
	}
	switch r.Method {
	case http.MethodGet:
		pols, err := cp.Store.ListPolicies(r.Context(), tid)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]any{"policies": pols})
	case http.MethodPost, http.MethodPut:
		var p store.Policy
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		if err := cp.Policy.ValidateExpression(p.CELExpression); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := cp.Store.UpsertPolicy(r.Context(), tid, p); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		all, err := cp.Store.ListAllEnabledPolicies(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := cp.Policy.Reload(all); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]any{"status": "saved_and_reloaded"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (cp *ControlPlane) handlePolicyReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	all, err := cp.Store.ListAllEnabledPolicies(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := cp.Policy.Reload(all); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]any{"status": "reloaded"})
}

func (cp *ControlPlane) handleManifests(w http.ResponseWriter, r *http.Request) {
	tid, ok := tenantFromRequest(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "missing or invalid X-Tenant-Id")
		return
	}
	manifests, err := cp.Store.ListManifests(r.Context(), tid, nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]any{"manifests": manifests})
}

func (cp *ControlPlane) handleManifestPin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tid, ok := tenantFromRequest(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "missing or invalid X-Tenant-Id")
		return
	}
	var req struct {
		ServerID        uuid.UUID       `json:"server_id"`
		ToolName        string          `json:"tool_name"`
		ToolClass       string          `json:"tool_class"`
		Description     string          `json:"description"`
		InputSchemaJSON json.RawMessage `json:"input_schema_json"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	h, err := mcp.ComputeManifestHash(mcp.ToolDefinition{
		Name:        req.ToolName,
		Description: req.Description,
		InputSchema: req.InputSchemaJSON,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	mf := store.ToolManifest{
		ServerID:        req.ServerID,
		ToolName:        req.ToolName,
		ToolClass:       req.ToolClass,
		Description:     req.Description,
		InputSchemaJSON: req.InputSchemaJSON,
		ManifestHash:    h,
		Status:          "pinned",
	}
	if err := cp.Store.UpsertManifest(r.Context(), tid, mf); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]any{"manifest_hash": h})
}

func (cp *ControlPlane) handleDriftAlerts(w http.ResponseWriter, r *http.Request) {
	tid, ok := tenantFromRequest(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "missing or invalid X-Tenant-Id")
		return
	}
	alerts, err := cp.Store.ListDriftAlerts(r.Context(), tid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]any{"drift_alerts": alerts})
}

func (cp *ControlPlane) handleDriftAlertAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tid, ok := tenantFromRequest(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "missing or invalid X-Tenant-Id")
		return
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/drift-alerts/"), "/"), "/")
	if len(parts) != 2 || parts[1] != "resolve" {
		http.NotFound(w, r)
		return
	}
	alertID, err := uuid.Parse(parts[0])
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid alert id")
		return
	}
	if err := cp.Store.ResolveDriftAlert(r.Context(), tid, alertID); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]any{"status": "resolved"})
}

func (cp *ControlPlane) handleApprovals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tid, ok := tenantFromRequest(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "missing or invalid X-Tenant-Id")
		return
	}
	status := r.URL.Query().Get("status")
	list, err := cp.Store.ListApprovals(r.Context(), tid, status)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]any{"approvals": list})
}

func (cp *ControlPlane) handleApprovalAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tid, ok := tenantFromRequest(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "missing or invalid X-Tenant-Id")
		return
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/approvals/"), "/"), "/")
	if len(parts) != 2 || (parts[1] != "approve" && parts[1] != "deny") {
		http.NotFound(w, r)
		return
	}
	aid, err := uuid.Parse(parts[0])
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid approval id")
		return
	}
	var body struct {
		DecidedBy string `json:"decided_by"`
		Reason    string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.DecidedBy == "" {
		body.DecidedBy = "operator"
	}

	updated, err := cp.Approvals.Decide(r.Context(), tid, aid, parts[1] == "approve", body.DecidedBy, body.Reason)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSONResp(w, http.StatusOK, updated)
}

func (cp *ControlPlane) handleAuditList(w http.ResponseWriter, r *http.Request) {
	tid, ok := tenantFromRequest(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "missing or invalid X-Tenant-Id")
		return
	}
	events, err := cp.Store.ListAuditEvents(r.Context(), tid, store.AuditFilter{
		ToolName: r.URL.Query().Get("tool"),
		Decision: r.URL.Query().Get("decision"),
		TraceID:  r.URL.Query().Get("trace_id"),
		Limit:    200,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]any{"events": events})
}

func (cp *ControlPlane) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	tid, ok := tenantFromRequest(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "missing or invalid X-Tenant-Id")
		return
	}
	chain, err := cp.Store.ListAuditChain(r.Context(), tid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	res := audit.VerifyChain(chain)
	status := http.StatusOK
	if !res.Valid {
		status = http.StatusConflict
	}
	writeJSONResp(w, status, res)
}

func writeJSONResp(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSONResp(w, code, map[string]string{"error": msg})
}

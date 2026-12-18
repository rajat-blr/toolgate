package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMemoryStoreTenantIsolationAndAuditChain(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()

	tenantA := uuid.New()
	tenantB := uuid.New()
	_ = st.EnsureTenant(ctx, Tenant{ID: tenantA, Name: "acme"})
	_ = st.EnsureTenant(ctx, Tenant{ID: tenantB, Name: "globex"})

	srvA := MCPServer{ID: uuid.New(), Name: "mcp-postgres", UpstreamURL: "http://127.0.0.1:9101/mcp"}
	_ = st.UpsertServer(ctx, tenantA, srvA)

	if _, err := st.GetServerByName(ctx, tenantB, "mcp-postgres"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound for tenantB reading tenantA server, got %v", err)
	}

	ev1, err := st.AppendAuditEvent(ctx, tenantA, AuditEvent{
		AgentID: "a1", ServerName: "mcp-postgres", ToolName: "query_readonly",
		Decision: "ALLOW", ArgsHash: "h1", ResponseHash: "r1",
	})
	if err != nil {
		t.Fatalf("append audit 1: %v", err)
	}
	ev2, err := st.AppendAuditEvent(ctx, tenantA, AuditEvent{
		AgentID: "a1", ServerName: "mcp-postgres", ToolName: "execute_write",
		Decision: "DENY", ErrorCode: -32001, ArgsHash: "h2", ResponseHash: "r2",
	})
	if err != nil {
		t.Fatalf("append audit 2: %v", err)
	}
	if ev1.Seq != 1 || ev2.Seq != 2 || ev2.PrevHash != ev1.EventHash {
		t.Fatalf("broken chain linkage: ev1=%+v ev2=%+v", ev1, ev2)
	}

	// Tenant B sees zero audit events.
	bEvents, _ := st.ListAuditChain(ctx, tenantB)
	if len(bEvents) != 0 {
		t.Fatalf("expected 0 audit events for tenantB, got %d", len(bEvents))
	}

	// Approval single-use consumption check.
	appID := uuid.New()
	_ = st.CreateApproval(ctx, tenantA, Approval{
		ID: appID, AgentID: "a1", ServerID: srvA.ID, ServerName: "mcp-postgres",
		ToolName: "execute_write", CanonicalArgsJSON: json.RawMessage(`{"sql":"UPDATE x SET y=1"}`),
		ArgsHash: "exact-hash", Nonce: "n1", Status: ApprovalPending,
		ExpiresAt: time.Now().UTC().Add(5 * time.Minute),
	})
	if _, err := st.DecideApproval(ctx, tenantA, appID, ApprovalApproved, "admin", "ok"); err != nil {
		t.Fatalf("decide approval: %v", err)
	}
	if _, err := st.ConsumeApproval(ctx, tenantA, appID, "wrong-hash", time.Now()); err != ErrApprovalConflict {
		t.Fatalf("expected ErrApprovalConflict on mismatched args_hash, got %v", err)
	}
	if _, err := st.ConsumeApproval(ctx, tenantA, appID, "exact-hash", time.Now()); err != nil {
		t.Fatalf("consume approval failed: %v", err)
	}
	if _, err := st.ConsumeApproval(ctx, tenantA, appID, "exact-hash", time.Now()); err != ErrApprovalConflict {
		t.Fatalf("expected replay consume to fail with ErrApprovalConflict, got %v", err)
	}
}

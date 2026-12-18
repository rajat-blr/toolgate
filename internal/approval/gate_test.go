package approval

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rajat-blr/toolgate/internal/store"
)

func TestApprovalLifecycleHashBindingReplayAndExpiry(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	tid := uuid.New()
	sid := uuid.New()
	_ = st.EnsureTenant(ctx, store.Tenant{ID: tid, Name: "acme"})

	gate := NewGate(st, nil, 5*time.Minute, "")

	origArgs := json.RawMessage(`{"sql": "UPDATE users SET active=false WHERE id=42", "reason": "cleanup"}`)
	pending, err := gate.CreatePending(ctx, tid, "agent-ops", sid, "mcp-postgres", "execute_write", origArgs)
	if err != nil {
		t.Fatalf("create pending: %v", err)
	}

	// Blocking waiter wakes immediately when operator approves.
	waitErrCh := make(chan error, 1)
	waitStatusCh := make(chan string, 1)
	go func() {
		status, err := gate.WaitForDecision(ctx, tid, pending.ID, 2*time.Second)
		waitStatusCh <- status
		waitErrCh <- err
	}()

	time.Sleep(25 * time.Millisecond)
	if _, err := gate.Decide(ctx, tid, pending.ID, true, "oncall@acme.dev", "verified ticket"); err != nil {
		t.Fatalf("decide approve: %v", err)
	}
	if err := <-waitErrCh; err != nil {
		t.Fatalf("wait error: %v", err)
	}
	if status := <-waitStatusCh; status != store.ApprovalApproved {
		t.Fatalf("expected APPROVED, got %s", status)
	}

	// Tampering with ONE character in SQL must fail hash verification.
	tamperedArgs := json.RawMessage(`{"sql": "UPDATE users SET active=false WHERE id=43", "reason": "cleanup"}`)
	if _, err := gate.Consume(ctx, tid, pending.ID, "mcp-postgres", "execute_write", tamperedArgs); !errors.Is(err, store.ErrApprovalConflict) {
		t.Fatalf("expected ErrApprovalConflict on tampered args, got %v", err)
	}

	// Exact same arguments (even with reordered JSON keys) succeed once.
	reorderedSameArgs := json.RawMessage(`{"reason":"cleanup","sql":"UPDATE users SET active=false WHERE id=42"}`)
	if _, err := gate.Consume(ctx, tid, pending.ID, "mcp-postgres", "execute_write", reorderedSameArgs); err != nil {
		t.Fatalf("expected consume to succeed on canonical equivalent args, got %v", err)
	}

	// Replay with identical approval_id must fail.
	if _, err := gate.Consume(ctx, tid, pending.ID, "mcp-postgres", "execute_write", reorderedSameArgs); !errors.Is(err, store.ErrApprovalConflict) {
		t.Fatalf("expected ErrApprovalConflict on replay, got %v", err)
	}

	// Expired approval cannot be consumed.
	shortGate := NewGate(st, nil, 20*time.Millisecond, "")
	expPending, err := shortGate.CreatePending(ctx, tid, "agent-ops", sid, "mcp-postgres", "execute_write", origArgs)
	if err != nil {
		t.Fatalf("create short pending: %v", err)
	}
	_, _ = shortGate.Decide(ctx, tid, expPending.ID, true, "admin", "ok")
	time.Sleep(35 * time.Millisecond)
	if _, err := shortGate.Consume(ctx, tid, expPending.ID, "mcp-postgres", "execute_write", origArgs); !errors.Is(err, store.ErrApprovalConflict) {
		t.Fatalf("expected ErrApprovalConflict on expired approval, got %v", err)
	}
}

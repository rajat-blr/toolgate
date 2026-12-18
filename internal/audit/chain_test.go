package audit

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/rajat-blr/toolgate/internal/store"
)

func TestVerifyChainDetectsTamperingAndDeletion(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	tid := uuid.New()
	_ = st.EnsureTenant(ctx, store.Tenant{ID: tid, Name: "acme"})

	for i := 0; i < 4; i++ {
		_, err := st.AppendAuditEvent(ctx, tid, store.AuditEvent{
			AgentID: "agent-1", ServerName: "mcp-postgres", ToolName: "query_readonly",
			Decision: "ALLOW", ArgsHash: "a", ResponseHash: "r",
		})
		if err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}

	chain, _ := st.ListAuditChain(ctx, tid)
	res := VerifyChain(chain)
	if !res.Valid || res.Checked != 4 {
		t.Fatalf("expected valid chain of 4, got %+v", res)
	}

	// Tamper row 2 -> verifier must catch exact seq=2.
	st.TamperAuditForTest(tid, 2, "DENY")
	tamperedChain, _ := st.ListAuditChain(ctx, tid)
	res = VerifyChain(tamperedChain)
	if res.Valid || res.FailedSeq != 2 {
		t.Fatalf("expected tamper failure at seq 2, got %+v", res)
	}

	// Deleting row 1 causes sequence gap.
	gapRes := VerifyChain(chain[1:])
	if gapRes.Valid || gapRes.FailedSeq != 2 {
		t.Fatalf("expected sequence gap failure at seq 2, got %+v", gapRes)
	}
}

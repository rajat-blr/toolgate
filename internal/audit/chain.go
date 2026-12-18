package audit

import (
	"fmt"

	"github.com/google/uuid"
	"github.com/rajat-blr/toolgate/internal/store"
)

// VerificationResult summarizes integrity verification over a tenant's audit chain.
type VerificationResult struct {
	Valid         bool      `json:"valid"`
	Checked       int       `json:"checked"`
	FailedSeq     int64     `json:"failed_seq,omitempty"`
	FailedEventID uuid.UUID `json:"failed_event_id,omitempty"`
	Reason        string    `json:"reason,omitempty"`
}

// VerifyChain validates sequential numbering, prev_hash linkage, and SHA-256 event hashes.
func VerifyChain(events []store.AuditEvent) VerificationResult {
	expectedPrev := store.GenesisHash
	var expectedSeq int64 = 1

	for i, ev := range events {
		if ev.Seq != expectedSeq {
			return VerificationResult{
				Valid:         false,
				Checked:       i,
				FailedSeq:     ev.Seq,
				FailedEventID: ev.ID,
				Reason:        fmt.Sprintf("sequence gap or out-of-order row: expected seq %d, got %d", expectedSeq, ev.Seq),
			}
		}
		if ev.PrevHash != expectedPrev {
			return VerificationResult{
				Valid:         false,
				Checked:       i,
				FailedSeq:     ev.Seq,
				FailedEventID: ev.ID,
				Reason:        fmt.Sprintf("broken prev_hash link at seq %d", ev.Seq),
			}
		}
		computed := store.ComputeAuditHash(
			ev.PrevHash,
			ev.Seq,
			ev.CreatedAt,
			ev.TenantID,
			ev.Decision,
			ev.ErrorCode,
			ev.ArgsHash,
			ev.ResponseHash,
		)
		if ev.EventHash != computed {
			return VerificationResult{
				Valid:         false,
				Checked:       i,
				FailedSeq:     ev.Seq,
				FailedEventID: ev.ID,
				Reason:        fmt.Sprintf("event_hash mismatch at seq %d (row tampered)", ev.Seq),
			}
		}
		expectedPrev = ev.EventHash
		expectedSeq++
	}

	return VerificationResult{
		Valid:   true,
		Checked: len(events),
	}
}

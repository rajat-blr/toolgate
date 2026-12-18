package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestVerifyAndMiddleware(t *testing.T) {
	secret := []byte("super-secret-signing-key-for-tests-1234")
	v, err := NewHMACVerifier(secret, "toolgate")
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}

	tid := uuid.New()
	tok, err := MintHMACToken(secret, "toolgate", Identity{
		TenantID:  tid,
		AgentID:   "agent-alpha",
		Role:      "support-bot",
		SessionID: "sess-1",
	}, time.Minute)
	if err != nil {
		t.Fatalf("mint token: %v", err)
	}

	var got *Identity
	handler := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := FromContext(r.Context())
		if !ok {
			t.Error("expected identity in context")
		}
		got = id
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/mcp/postgres", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if got == nil || got.TenantID != tid || got.AgentID != "agent-alpha" {
		t.Fatalf("unexpected identity: %+v", got)
	}
}

func TestVerifyRejectsExpiredAndWrongSecret(t *testing.T) {
	secret := []byte("super-secret-signing-key-for-tests-1234")
	v, _ := NewHMACVerifier(secret, "toolgate")

	expired, _ := MintHMACToken(secret, "toolgate", Identity{
		TenantID: uuid.New(),
		AgentID:  "agent-1",
		Role:     "reader",
	}, -time.Minute)
	if _, err := v.Verify(expired); err == nil {
		t.Fatal("expected expired token to fail")
	}

	wrong, _ := MintHMACToken([]byte("different-secret-key-at-least-16-bytes"), "toolgate", Identity{
		TenantID: uuid.New(),
		AgentID:  "agent-1",
		Role:     "reader",
	}, time.Minute)
	if _, err := v.Verify(wrong); err == nil {
		t.Fatal("expected wrong-secret token to fail")
	}
}

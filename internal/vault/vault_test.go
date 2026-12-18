package vault

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestVaultEnvelopeEncryptionAndTenantAADBinding(t *testing.T) {
	kek := bytes.Repeat([]byte{0x42}, 32)
	v, err := NewVault(kek, 1)
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}

	tenantA := uuid.New()
	tenantB := uuid.New()
	serverID := uuid.New()
	secret := []byte("upstream-secret-token-acme")

	cred, err := v.Encrypt(tenantA, serverID, secret)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if bytes.Contains(cred.Ciphertext, secret) {
		t.Fatal("ciphertext must never contain plaintext secret")
	}

	plain, err := v.Decrypt(cred)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(plain, secret) {
		t.Fatalf("plaintext mismatch: got %q", string(plain))
	}

	// Swapping tenant_id must fail AAD authentication.
	tampered := cred
	tampered.TenantID = tenantB
	if _, err := v.Decrypt(tampered); err == nil {
		t.Fatal("expected decryption with swapped tenant_id to fail AAD check")
	}

	scrubbed := Scrub("dial failed with header Bearer "+string(secret), string(secret))
	if strings.Contains(scrubbed, string(secret)) {
		t.Fatalf("secret leaked after scrub: %s", scrubbed)
	}
}

func TestEgressGuardBlocksMetadataAndUnlistedHosts(t *testing.T) {
	guard := NewEgressGuard(true, false)

	// Allowed loopback host passes in demo mode.
	if _, err := guard.ValidateTarget("http://127.0.0.1:9101/mcp", []string{"127.0.0.1:9101"}); err != nil {
		t.Fatalf("expected allowlisted loopback to pass, got %v", err)
	}

	// Cloud metadata IP is ALWAYS blocked, even if mistakenly allowlisted.
	if _, err := guard.ValidateTarget("http://169.254.169.254/latest/meta-data/", []string{"169.254.169.254"}); !errors.Is(err, ErrEgressBlocked) {
		t.Fatalf("expected ErrEgressBlocked for metadata IP, got %v", err)
	}

	// Unlisted host blocked.
	if _, err := guard.ValidateTarget("https://evil.example.com/mcp", []string{"127.0.0.1:9101"}); !errors.Is(err, ErrEgressBlocked) {
		t.Fatalf("expected ErrEgressBlocked for unlisted host, got %v", err)
	}

	// Loopback blocked when AllowLoopback=false.
	prodGuard := NewEgressGuard(false, false)
	if _, err := prodGuard.ValidateTarget("http://127.0.0.1:9101/mcp", []string{"127.0.0.1:9101"}); !errors.Is(err, ErrEgressBlocked) {
		t.Fatalf("expected ErrEgressBlocked for loopback in prod guard, got %v", err)
	}
}

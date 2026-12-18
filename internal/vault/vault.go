package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/google/uuid"
	"github.com/rajat-blr/toolgate/internal/store"
)

// Vault performs AES-256-GCM envelope encryption bound to (tenant_id, server_id) AAD.
type Vault struct {
	kek        []byte
	keyVersion int
}

// NewVault constructs a Vault using a 32-byte master key-encryption key (KEK).
func NewVault(kek []byte, keyVersion int) (*Vault, error) {
	if len(kek) != 32 {
		return nil, errors.New("master KEK must be exactly 32 bytes")
	}
	if keyVersion <= 0 {
		keyVersion = 1
	}
	cp := make([]byte, 32)
	copy(cp, kek)
	return &Vault{kek: cp, keyVersion: keyVersion}, nil
}

func aadBytes(tenantID, serverID uuid.UUID) []byte {
	return []byte(tenantID.String() + ":" + serverID.String())
}

// Encrypt generates a fresh random DEK, encrypts plaintext, and wraps the DEK under the master KEK.
func (v *Vault) Encrypt(tenantID, serverID uuid.UUID, plaintext []byte) (store.EncryptedCredential, error) {
	if tenantID == uuid.Nil || serverID == uuid.Nil {
		return store.EncryptedCredential{}, errors.New("tenant_id and server_id are required")
	}
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return store.EncryptedCredential{}, fmt.Errorf("generate dek: %w", err)
	}
	aad := aadBytes(tenantID, serverID)

	ciphertext, payloadNonce, err := sealGCM(dek, plaintext, aad)
	if err != nil {
		return store.EncryptedCredential{}, fmt.Errorf("encrypt payload: %w", err)
	}
	encryptedDEK, dekNonce, err := sealGCM(v.kek, dek, aad)
	if err != nil {
		return store.EncryptedCredential{}, fmt.Errorf("wrap dek: %w", err)
	}
	// Zero DEK buffer after wrapping.
	for i := range dek {
		dek[i] = 0
	}

	return store.EncryptedCredential{
		ID:           uuid.New(),
		TenantID:     tenantID,
		ServerID:     serverID,
		EncryptedDEK: encryptedDEK,
		DEKNonce:     dekNonce,
		Ciphertext:   ciphertext,
		PayloadNonce: payloadNonce,
		KeyVersion:   v.keyVersion,
	}, nil
}

// Decrypt unwraps the DEK and decrypts the credential, verifying AAD binds to the exact tenant and server.
func (v *Vault) Decrypt(cred store.EncryptedCredential) ([]byte, error) {
	aad := aadBytes(cred.TenantID, cred.ServerID)
	dek, err := openGCM(v.kek, cred.DEKNonce, cred.EncryptedDEK, aad)
	if err != nil {
		return nil, fmt.Errorf("unwrap dek: %w", err)
	}
	defer func() {
		for i := range dek {
			dek[i] = 0
		}
	}()
	plaintext, err := openGCM(dek, cred.PayloadNonce, cred.Ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt payload: %w", err)
	}
	return plaintext, nil
}

// Scrub removes any occurrence of secret from a log or error message.
func Scrub(msg, secret string) string {
	if secret == "" {
		return msg
	}
	return strings.ReplaceAll(msg, secret, "[REDACTED_CREDENTIAL]")
}

func sealGCM(key, plaintext, aad []byte) (ciphertext, nonce []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nonce, nil
}

func openGCM(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid nonce length")
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}

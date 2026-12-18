package auth

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type ctxKey struct{}

// Identity holds the verified tenant and agent claims extracted from a JWT.
type Identity struct {
	TenantID  uuid.UUID
	AgentID   string
	Role      string
	SessionID string
}

// Claims represents the expected JWT payload for ToolGate callers.
type Claims struct {
	TenantID  string `json:"tenant_id"`
	AgentID   string `json:"agent_id"`
	Role      string `json:"role"`
	SessionID string `json:"session_id"`
	jwt.RegisteredClaims
}

// Verifier validates incoming bearer JWTs using HS256 or EdDSA.
type Verifier struct {
	hmacSecret []byte
	edPubKey   ed25519.PublicKey
	issuer     string
}

// NewHMACVerifier creates a JWT verifier backed by a shared HS256 secret.
func NewHMACVerifier(secret []byte, issuer string) (*Verifier, error) {
	if len(secret) < 16 {
		return nil, errors.New("hmac secret must be at least 16 bytes")
	}
	cp := make([]byte, len(secret))
	copy(cp, secret)
	return &Verifier{hmacSecret: cp, issuer: issuer}, nil
}

// NewEd25519Verifier creates a JWT verifier backed by an Ed25519 public key.
func NewEd25519Verifier(pub ed25519.PublicKey, issuer string) (*Verifier, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key")
	}
	return &Verifier{edPubKey: pub, issuer: issuer}, nil
}

// Verify parses and validates a JWT string, failing closed on any claim error.
func (v *Verifier) Verify(tokenString string) (*Identity, error) {
	if tokenString == "" {
		return nil, errors.New("empty token")
	}

	opts := []jwt.ParserOption{
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(5 * time.Second),
	}
	if v.issuer != "" {
		opts = append(opts, jwt.WithIssuer(v.issuer))
	}

	var claims Claims
	token, err := jwt.ParseWithClaims(tokenString, &claims, func(t *jwt.Token) (any, error) {
		switch t.Method.(type) {
		case *jwt.SigningMethodHMAC:
			if len(v.hmacSecret) == 0 {
				return nil, errors.New("hmac signing not enabled")
			}
			return v.hmacSecret, nil
		case *jwt.SigningMethodEd25519:
			if len(v.edPubKey) == 0 {
				return nil, errors.New("ed25519 signing not enabled")
			}
			return v.edPubKey, nil
		default:
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
	}, opts...)
	if err != nil || !token.Valid {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	tid, err := uuid.Parse(claims.TenantID)
	if err != nil {
		return nil, errors.New("invalid or missing tenant_id claim")
	}
	if strings.TrimSpace(claims.AgentID) == "" {
		return nil, errors.New("missing agent_id claim")
	}
	if strings.TrimSpace(claims.Role) == "" {
		return nil, errors.New("missing role claim")
	}

	return &Identity{
		TenantID:  tid,
		AgentID:   claims.AgentID,
		Role:      claims.Role,
		SessionID: claims.SessionID,
	}, nil
}

// MintHMACToken signs a short-lived HS256 JWT for local demos, CLI, and tests.
func MintHMACToken(secret []byte, issuer string, id Identity, ttl time.Duration) (string, error) {
	now := time.Now().UTC()
	claims := Claims{
		TenantID:  id.TenantID.String(),
		AgentID:   id.AgentID,
		Role:      id.Role,
		SessionID: id.SessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   id.AgentID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(secret)
}

// WithIdentity attaches a verified Identity to a context.
func WithIdentity(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// FromContext retrieves the verified Identity from context.
func FromContext(ctx context.Context) (*Identity, bool) {
	id, ok := ctx.Value(ctxKey{}).(*Identity)
	return id, ok && id != nil
}

// Middleware authenticates incoming HTTP requests via Bearer JWT and rejects unauthenticated calls.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get("Authorization")
		if !strings.HasPrefix(raw, "Bearer ") {
			http.Error(w, `{"error":"missing bearer token"}`, http.StatusUnauthorized)
			return
		}
		tok := strings.TrimSpace(strings.TrimPrefix(raw, "Bearer "))
		id, err := v.Verify(tok)
		if err != nil {
			http.Error(w, `{"error":"invalid token"}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
	})
}

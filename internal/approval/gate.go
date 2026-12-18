package approval

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rajat-blr/toolgate/internal/mcp"
	"github.com/rajat-blr/toolgate/internal/store"
	"github.com/redis/go-redis/v9"
)

// Gate manages pending human approvals, argument hash binding, webhooks, and single-use consumption.
type Gate struct {
	store      store.Store
	redis      *redis.Client
	ttl        time.Duration
	webhookURL string
	httpClient *http.Client

	// Local fallback pubsub when running without Redis in isolated unit tests.
	mu       sync.Mutex
	waiters  map[uuid.UUID][]chan string
}

func NewGate(st store.Store, rdb *redis.Client, ttl time.Duration, webhookURL string) *Gate {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &Gate{
		store:      st,
		redis:      rdb,
		ttl:        ttl,
		webhookURL: webhookURL,
		httpClient: &http.Client{Timeout: 5 * time.Second},
		waiters:    make(map[uuid.UUID][]chan string),
	}
}

// ComputeArgsHash computes the deterministic SHA-256 digest binding an approval to exact caller arguments.
func ComputeArgsHash(tenantID uuid.UUID, serverName, toolName string, canonicalArgs []byte) string {
	h := sha256.New()
	h.Write([]byte(tenantID.String()))
	h.Write([]byte("|"))
	h.Write([]byte(serverName))
	h.Write([]byte("|"))
	h.Write([]byte(toolName))
	h.Write([]byte("|"))
	h.Write(canonicalArgs)
	return hex.EncodeToString(h.Sum(nil))
}

func randomNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// CreatePending persists a new PENDING approval bound to canonicalized arguments and emits an async webhook.
func (g *Gate) CreatePending(ctx context.Context, tenantID uuid.UUID, agentID string, serverID uuid.UUID, serverName, toolName string, rawArgs json.RawMessage) (*store.Approval, error) {
	canon, err := mcp.CanonicalJSON(rawArgs)
	if err != nil {
		return nil, fmt.Errorf("canonicalize args: %w", err)
	}
	argsHash := ComputeArgsHash(tenantID, serverName, toolName, canon)
	now := time.Now().UTC()
	a := store.Approval{
		ID:                uuid.New(),
		TenantID:          tenantID,
		AgentID:           agentID,
		ServerID:          serverID,
		ServerName:        serverName,
		ToolName:          toolName,
		CanonicalArgsJSON: canon,
		ArgsHash:          argsHash,
		Nonce:             randomNonce(),
		Status:            store.ApprovalPending,
		ExpiresAt:         now.Add(g.ttl),
	}
	if err := g.store.CreateApproval(ctx, tenantID, a); err != nil {
		return nil, err
	}
	if g.webhookURL != "" {
		go g.sendWebhook(a)
	}
	return &a, nil
}

func (g *Gate) sendWebhook(a store.Approval) {
	payload := map[string]any{
		"text": fmt.Sprintf("[ToolGate] Approval required for %s/%s (agent=%s, approval_id=%s)", a.ServerName, a.ToolName, a.AgentID, a.ID),
		"approval": map[string]any{
			"id":         a.ID.String(),
			"tenant_id":  a.TenantID.String(),
			"agent_id":   a.AgentID,
			"server":     a.ServerName,
			"tool":       a.ToolName,
			"args":       json.RawMessage(a.CanonicalArgsJSON),
			"args_hash":  a.ArgsHash,
			"expires_at": a.ExpiresAt.Format(time.RFC3339),
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, g.webhookURL, bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.httpClient.Do(req)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

// Decide records an operator's APPROVED or DENIED decision and notifies any waiting proxy callers.
func (g *Gate) Decide(ctx context.Context, tenantID, approvalID uuid.UUID, approve bool, decidedBy, reason string) (*store.Approval, error) {
	status := store.ApprovalDenied
	if approve {
		status = store.ApprovalApproved
	}
	updated, err := g.store.DecideApproval(ctx, tenantID, approvalID, status, decidedBy, reason)
	if err != nil {
		return nil, err
	}
	g.notify(ctx, approvalID, status)
	return updated, nil
}

func (g *Gate) notify(ctx context.Context, approvalID uuid.UUID, status string) {
	if g.redis != nil {
		_ = g.redis.Publish(ctx, "approval:"+approvalID.String(), status).Err()
	}
	g.mu.Lock()
	chans := g.waiters[approvalID]
	delete(g.waiters, approvalID)
	g.mu.Unlock()
	for _, ch := range chans {
		select {
		case ch <- status:
		default:
		}
	}
}

// WaitForDecision blocks until the approval is decided, context is cancelled, or waitTimeout elapses.
func (g *Gate) WaitForDecision(ctx context.Context, tenantID, approvalID uuid.UUID, waitTimeout time.Duration) (string, error) {
	if waitTimeout <= 0 {
		waitTimeout = 30 * time.Second
	}
	waitCtx, cancel := context.WithTimeout(ctx, waitTimeout)
	defer cancel()

	// Subscribe before checking current status to avoid missing an in-flight transition.
	localCh := make(chan string, 1)
	g.mu.Lock()
	g.waiters[approvalID] = append(g.waiters[approvalID], localCh)
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		list := g.waiters[approvalID]
		for i, c := range list {
			if c == localCh {
				g.waiters[approvalID] = append(list[:i], list[i+1:]...)
				break
			}
		}
		g.mu.Unlock()
	}()

	var redisCh <-chan *redis.Message
	if g.redis != nil {
		sub := g.redis.Subscribe(waitCtx, "approval:"+approvalID.String())
		defer sub.Close()
		redisCh = sub.Channel()
	}

	// Re-check store state in case decision already happened before subscribe.
	current, err := g.store.GetApproval(waitCtx, tenantID, approvalID)
	if err != nil {
		return "", err
	}
	if current.Status != store.ApprovalPending {
		return current.Status, nil
	}

	select {
	case status := <-localCh:
		return status, nil
	case msg, ok := <-redisCh:
		if ok && msg != nil {
			return msg.Payload, nil
		}
		return store.ApprovalExpired, context.DeadlineExceeded
	case <-waitCtx.Done():
		return store.ApprovalExpired, waitCtx.Err()
	}
}

// Consume atomically verifies that approvalID belongs to tenantID, matches exact canonical arguments,
// is APPROVED and unexpired, and marks it CONSUMED so it cannot be replayed.
func (g *Gate) Consume(ctx context.Context, tenantID, approvalID uuid.UUID, serverName, toolName string, rawArgs json.RawMessage) (*store.Approval, error) {
	canon, err := mcp.CanonicalJSON(rawArgs)
	if err != nil {
		return nil, fmt.Errorf("canonicalize args: %w", err)
	}
	argsHash := ComputeArgsHash(tenantID, serverName, toolName, canon)
	return g.store.ConsumeApproval(ctx, tenantID, approvalID, argsHash, time.Now().UTC())
}

// StartReaper periodically marks expired PENDING approvals as EXPIRED until ctx is canceled.
func (g *Gate) StartReaper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				_, _ = g.store.ExpirePendingApprovals(ctx, now.UTC())
			}
		}
	}()
}

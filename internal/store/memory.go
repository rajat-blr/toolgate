package store

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
)

// MemoryStore is a thread-safe, tenant-isolated in-memory Store for unit tests and fast benchmarks.
type MemoryStore struct {
	mu          sync.RWMutex
	tenants     map[uuid.UUID]Tenant
	servers     map[uuid.UUID]map[string]MCPServer
	manifests   map[uuid.UUID]map[uuid.UUID]map[string]ToolManifest
	driftAlerts map[uuid.UUID][]DriftAlert
	policies    map[uuid.UUID]map[string]Policy
	credentials map[uuid.UUID]map[uuid.UUID]EncryptedCredential
	approvals   map[uuid.UUID]map[uuid.UUID]Approval
	audit       map[uuid.UUID][]AuditEvent
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		tenants:     make(map[uuid.UUID]Tenant),
		servers:     make(map[uuid.UUID]map[string]MCPServer),
		manifests:   make(map[uuid.UUID]map[uuid.UUID]map[string]ToolManifest),
		driftAlerts: make(map[uuid.UUID][]DriftAlert),
		policies:    make(map[uuid.UUID]map[string]Policy),
		credentials: make(map[uuid.UUID]map[uuid.UUID]EncryptedCredential),
		approvals:   make(map[uuid.UUID]map[uuid.UUID]Approval),
		audit:       make(map[uuid.UUID][]AuditEvent),
	}
}

func (m *MemoryStore) EnsureTenant(_ context.Context, t Tenant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	m.tenants[t.ID] = t
	return nil
}

func (m *MemoryStore) ListTenants(_ context.Context) ([]Tenant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Tenant, 0, len(m.tenants))
	for _, t := range m.tenants {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemoryStore) UpsertServer(_ context.Context, tenantID uuid.UUID, srv MCPServer) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if srv.ID == uuid.Nil {
		srv.ID = uuid.New()
	}
	srv.TenantID = tenantID
	if srv.CreatedAt.IsZero() {
		srv.CreatedAt = time.Now().UTC()
	}
	if m.servers[tenantID] == nil {
		m.servers[tenantID] = make(map[string]MCPServer)
	}
	if existing, ok := m.servers[tenantID][srv.Name]; ok {
		srv.ID = existing.ID
	}
	m.servers[tenantID][srv.Name] = srv
	return nil
}

func (m *MemoryStore) GetServerByName(_ context.Context, tenantID uuid.UUID, name string) (*MCPServer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	srv, ok := m.servers[tenantID][name]
	if !ok {
		return nil, ErrNotFound
	}
	return &srv, nil
}

func (m *MemoryStore) ListServers(_ context.Context, tenantID uuid.UUID) ([]MCPServer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []MCPServer
	for _, s := range m.servers[tenantID] {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemoryStore) UpsertManifest(_ context.Context, tenantID uuid.UUID, mf ToolManifest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if mf.ID == uuid.Nil {
		mf.ID = uuid.New()
	}
	mf.TenantID = tenantID
	if mf.Status == "" {
		mf.Status = "pinned"
	}
	mf.PinnedAt = time.Now().UTC()
	if m.manifests[tenantID] == nil {
		m.manifests[tenantID] = make(map[uuid.UUID]map[string]ToolManifest)
	}
	if m.manifests[tenantID][mf.ServerID] == nil {
		m.manifests[tenantID][mf.ServerID] = make(map[string]ToolManifest)
	}
	m.manifests[tenantID][mf.ServerID][mf.ToolName] = mf
	return nil
}

func (m *MemoryStore) ListManifests(_ context.Context, tenantID uuid.UUID, serverID *uuid.UUID) ([]ToolManifest, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []ToolManifest
	for sid, tools := range m.manifests[tenantID] {
		if serverID != nil && sid != *serverID {
			continue
		}
		for _, mf := range tools {
			out = append(out, mf)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ToolName < out[j].ToolName })
	return out, nil
}

func (m *MemoryStore) GetManifest(_ context.Context, tenantID uuid.UUID, serverID uuid.UUID, toolName string) (*ToolManifest, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	mf, ok := m.manifests[tenantID][serverID][toolName]
	if !ok {
		return nil, ErrNotFound
	}
	return &mf, nil
}

func (m *MemoryStore) RecordDriftAlert(_ context.Context, tenantID uuid.UUID, alert DriftAlert) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if alert.ID == uuid.Nil {
		alert.ID = uuid.New()
	}
	alert.TenantID = tenantID
	if alert.Status == "" {
		alert.Status = "open"
	}
	alert.DetectedAt = time.Now().UTC()
	m.driftAlerts[tenantID] = append([]DriftAlert{alert}, m.driftAlerts[tenantID]...)
	return nil
}

func (m *MemoryStore) ListDriftAlerts(_ context.Context, tenantID uuid.UUID) ([]DriftAlert, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]DriftAlert, len(m.driftAlerts[tenantID]))
	copy(out, m.driftAlerts[tenantID])
	return out, nil
}

func (m *MemoryStore) ResolveDriftAlert(_ context.Context, tenantID uuid.UUID, alertID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	alerts := m.driftAlerts[tenantID]
	for i := range alerts {
		if alerts[i].ID == alertID {
			alerts[i].Status = "resolved"
			m.driftAlerts[tenantID] = alerts
			return nil
		}
	}
	return ErrNotFound
}

func (m *MemoryStore) UpsertPolicy(_ context.Context, tenantID uuid.UUID, p Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.ID == uuid.Nil {
		p.ID = uuid.New()
	}
	p.TenantID = tenantID
	p.UpdatedAt = time.Now().UTC()
	if m.policies[tenantID] == nil {
		m.policies[tenantID] = make(map[string]Policy)
	}
	if prev, ok := m.policies[tenantID][p.Name]; ok {
		p.ID = prev.ID
		p.Version = prev.Version + 1
	} else {
		p.Version = 1
	}
	m.policies[tenantID][p.Name] = p
	return nil
}

func (m *MemoryStore) ListPolicies(_ context.Context, tenantID uuid.UUID) ([]Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Policy
	for _, p := range m.policies[tenantID] {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (m *MemoryStore) ListAllEnabledPolicies(_ context.Context) (map[uuid.UUID][]Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make(map[uuid.UUID][]Policy, len(m.policies))
	for tid, polMap := range m.policies {
		var list []Policy
		for _, p := range polMap {
			if p.Enabled {
				list = append(list, p)
			}
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].Priority != list[j].Priority {
				return list[i].Priority < list[j].Priority
			}
			return list[i].Name < list[j].Name
		})
		res[tid] = list
	}
	return res, nil
}

func (m *MemoryStore) UpsertCredential(_ context.Context, tenantID uuid.UUID, cred EncryptedCredential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cred.ID == uuid.Nil {
		cred.ID = uuid.New()
	}
	cred.TenantID = tenantID
	cred.RotatedAt = time.Now().UTC()
	if m.credentials[tenantID] == nil {
		m.credentials[tenantID] = make(map[uuid.UUID]EncryptedCredential)
	}
	m.credentials[tenantID][cred.ServerID] = cred
	return nil
}

func (m *MemoryStore) GetCredential(_ context.Context, tenantID uuid.UUID, serverID uuid.UUID) (*EncryptedCredential, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.credentials[tenantID][serverID]
	if !ok {
		return nil, ErrNotFound
	}
	return &c, nil
}

func (m *MemoryStore) CreateApproval(_ context.Context, tenantID uuid.UUID, a Approval) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a.ID == uuid.Nil {
		a.ID = uuid.New()
	}
	a.TenantID = tenantID
	now := time.Now().UTC()
	a.CreatedAt = now
	a.UpdatedAt = now
	if m.approvals[tenantID] == nil {
		m.approvals[tenantID] = make(map[uuid.UUID]Approval)
	}
	m.approvals[tenantID][a.ID] = a
	return nil
}

func (m *MemoryStore) GetApproval(_ context.Context, tenantID uuid.UUID, approvalID uuid.UUID) (*Approval, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.approvals[tenantID][approvalID]
	if !ok {
		return nil, ErrNotFound
	}
	return &a, nil
}

func (m *MemoryStore) ListApprovals(_ context.Context, tenantID uuid.UUID, status string) ([]Approval, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Approval
	for _, a := range m.approvals[tenantID] {
		if status != "" && a.Status != status {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) DecideApproval(_ context.Context, tenantID uuid.UUID, approvalID uuid.UUID, status, decidedBy, reason string) (*Approval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.approvals[tenantID][approvalID]
	if !ok || a.Status != ApprovalPending || !a.ExpiresAt.After(time.Now().UTC()) {
		return nil, ErrApprovalConflict
	}
	a.Status = status
	a.DecidedBy = decidedBy
	a.Reason = reason
	a.UpdatedAt = time.Now().UTC()
	m.approvals[tenantID][approvalID] = a
	return &a, nil
}

func (m *MemoryStore) ConsumeApproval(_ context.Context, tenantID uuid.UUID, approvalID uuid.UUID, argsHash string, now time.Time) (*Approval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.approvals[tenantID][approvalID]
	if !ok || a.Status != ApprovalApproved || a.ArgsHash != argsHash || !a.ExpiresAt.After(now.UTC()) {
		return nil, ErrApprovalConflict
	}
	a.Status = ApprovalConsumed
	a.UpdatedAt = now.UTC()
	m.approvals[tenantID][approvalID] = a
	return &a, nil
}

func (m *MemoryStore) ExpirePendingApprovals(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var count int64
	for tid, mapp := range m.approvals {
		for id, a := range mapp {
			if a.Status == ApprovalPending && !a.ExpiresAt.After(now.UTC()) {
				a.Status = ApprovalExpired
				a.UpdatedAt = now.UTC()
				m.approvals[tid][id] = a
				count++
			}
		}
	}
	return count, nil
}

func (m *MemoryStore) AppendAuditEvent(_ context.Context, tenantID uuid.UUID, ev AuditEvent) (*AuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ev.ID == uuid.Nil {
		ev.ID = uuid.New()
	}
	if len(ev.MetadataJSON) == 0 {
		ev.MetadataJSON = []byte(`{}`)
	}
	ev.TenantID = tenantID
	ev.CreatedAt = time.Now().UTC().Truncate(time.Microsecond)

	chain := m.audit[tenantID]
	prevHash := GenesisHash
	var prevSeq int64
	if len(chain) > 0 {
		last := chain[len(chain)-1]
		prevSeq = last.Seq
		prevHash = last.EventHash
	}
	ev.Seq = prevSeq + 1
	ev.PrevHash = prevHash
	ev.EventHash = ComputeAuditHash(ev.PrevHash, ev.Seq, ev.CreatedAt, tenantID, ev.Decision, ev.ErrorCode, ev.ArgsHash, ev.ResponseHash)
	m.audit[tenantID] = append(chain, ev)
	return &ev, nil
}

func (m *MemoryStore) ListAuditEvents(_ context.Context, tenantID uuid.UUID, filter AuditFilter) ([]AuditEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	chain := m.audit[tenantID]
	var out []AuditEvent
	for i := len(chain) - 1; i >= 0 && len(out) < limit; i-- {
		e := chain[i]
		if filter.ToolName != "" && e.ToolName != filter.ToolName {
			continue
		}
		if filter.Decision != "" && e.Decision != filter.Decision {
			continue
		}
		if filter.TraceID != "" && e.TraceID != filter.TraceID {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

func (m *MemoryStore) ListAuditChain(_ context.Context, tenantID uuid.UUID) ([]AuditEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AuditEvent, len(m.audit[tenantID]))
	copy(out, m.audit[tenantID])
	return out, nil
}

// TamperAuditForTest mutates an audit row directly in memory to test tamper detection.
func (m *MemoryStore) TamperAuditForTest(tenantID uuid.UUID, seq int64, newDecision string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.audit[tenantID] {
		if m.audit[tenantID][i].Seq == seq {
			m.audit[tenantID][i].Decision = newDecision
			return true
		}
	}
	return false
}

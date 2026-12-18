package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

var (
	ErrNotFound         = errors.New("not found")
	ErrApprovalConflict = errors.New("approval cannot be consumed: missing, expired, mismatched hash, or already used")
)

// Store defines tenant-scoped persistence operations for ToolGate.
type Store interface {
	EnsureTenant(ctx context.Context, tenant Tenant) error
	ListTenants(ctx context.Context) ([]Tenant, error)

	UpsertServer(ctx context.Context, tenantID uuid.UUID, srv MCPServer) error
	GetServerByName(ctx context.Context, tenantID uuid.UUID, name string) (*MCPServer, error)
	ListServers(ctx context.Context, tenantID uuid.UUID) ([]MCPServer, error)

	UpsertManifest(ctx context.Context, tenantID uuid.UUID, m ToolManifest) error
	ListManifests(ctx context.Context, tenantID uuid.UUID, serverID *uuid.UUID) ([]ToolManifest, error)
	GetManifest(ctx context.Context, tenantID uuid.UUID, serverID uuid.UUID, toolName string) (*ToolManifest, error)

	RecordDriftAlert(ctx context.Context, tenantID uuid.UUID, alert DriftAlert) error
	ListDriftAlerts(ctx context.Context, tenantID uuid.UUID) ([]DriftAlert, error)
	ResolveDriftAlert(ctx context.Context, tenantID uuid.UUID, alertID uuid.UUID) error

	UpsertPolicy(ctx context.Context, tenantID uuid.UUID, p Policy) error
	ListPolicies(ctx context.Context, tenantID uuid.UUID) ([]Policy, error)
	ListAllEnabledPolicies(ctx context.Context) (map[uuid.UUID][]Policy, error)

	UpsertCredential(ctx context.Context, tenantID uuid.UUID, cred EncryptedCredential) error
	GetCredential(ctx context.Context, tenantID uuid.UUID, serverID uuid.UUID) (*EncryptedCredential, error)

	CreateApproval(ctx context.Context, tenantID uuid.UUID, a Approval) error
	GetApproval(ctx context.Context, tenantID uuid.UUID, approvalID uuid.UUID) (*Approval, error)
	ListApprovals(ctx context.Context, tenantID uuid.UUID, status string) ([]Approval, error)
	DecideApproval(ctx context.Context, tenantID uuid.UUID, approvalID uuid.UUID, status, decidedBy, reason string) (*Approval, error)
	ConsumeApproval(ctx context.Context, tenantID uuid.UUID, approvalID uuid.UUID, argsHash string, now time.Time) (*Approval, error)
	ExpirePendingApprovals(ctx context.Context, now time.Time) (int64, error)

	AppendAuditEvent(ctx context.Context, tenantID uuid.UUID, ev AuditEvent) (*AuditEvent, error)
	ListAuditEvents(ctx context.Context, tenantID uuid.UUID, filter AuditFilter) ([]AuditEvent, error)
	ListAuditChain(ctx context.Context, tenantID uuid.UUID) ([]AuditEvent, error)
}

package store

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

type Tenant struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

type MCPServer struct {
	ID           uuid.UUID `json:"id"`
	TenantID     uuid.UUID `json:"tenant_id"`
	Name         string    `json:"name"`
	UpstreamURL  string    `json:"upstream_url"`
	AllowedHosts []string  `json:"allowed_hosts"`
	AuthScheme   string    `json:"auth_scheme"`
	CreatedAt    time.Time `json:"created_at"`
}

type ToolManifest struct {
	ID              uuid.UUID       `json:"id"`
	TenantID        uuid.UUID       `json:"tenant_id"`
	ServerID        uuid.UUID       `json:"server_id"`
	ToolName        string          `json:"tool_name"`
	ToolClass       string          `json:"tool_class"` // "read" or "write"
	Description     string          `json:"description"`
	InputSchemaJSON json.RawMessage `json:"input_schema_json"`
	ManifestHash    string          `json:"manifest_hash"`
	Status          string          `json:"status"` // "pinned" or "revoked"
	PinnedAt        time.Time       `json:"pinned_at"`
}

type DriftAlert struct {
	ID                  uuid.UUID       `json:"id"`
	TenantID            uuid.UUID       `json:"tenant_id"`
	ServerID            uuid.UUID       `json:"server_id"`
	ServerName          string          `json:"server_name"`
	ToolName            string          `json:"tool_name"`
	PinnedHash          string          `json:"pinned_hash"`
	ObservedHash        string          `json:"observed_hash"`
	PinnedDescription   string          `json:"pinned_description"`
	ObservedDescription string          `json:"observed_description"`
	PinnedSchemaJSON    json.RawMessage `json:"pinned_schema_json"`
	ObservedSchemaJSON  json.RawMessage `json:"observed_schema_json"`
	Status              string          `json:"status"` // "open" or "resolved"
	DetectedAt          time.Time       `json:"detected_at"`
}

type Policy struct {
	ID            uuid.UUID `json:"id"`
	TenantID      uuid.UUID `json:"tenant_id"`
	Name          string    `json:"name"`
	Priority      int       `json:"priority"`
	Effect        string    `json:"effect"` // "ALLOW", "DENY", "REQUIRE_APPROVAL"
	CELExpression string    `json:"cel_expression"`
	Enabled       bool      `json:"enabled"`
	Version       int       `json:"version"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type EncryptedCredential struct {
	ID           uuid.UUID `json:"id"`
	TenantID     uuid.UUID `json:"tenant_id"`
	ServerID     uuid.UUID `json:"server_id"`
	EncryptedDEK []byte    `json:"-"`
	DEKNonce     []byte    `json:"-"`
	Ciphertext   []byte    `json:"-"`
	PayloadNonce []byte    `json:"-"`
	KeyVersion   int       `json:"key_version"`
	RotatedAt    time.Time `json:"rotated_at"`
}

const (
	ApprovalPending  = "PENDING"
	ApprovalApproved = "APPROVED"
	ApprovalDenied   = "DENIED"
	ApprovalConsumed = "CONSUMED"
	ApprovalExpired  = "EXPIRED"
)

type Approval struct {
	ID                uuid.UUID       `json:"id"`
	TenantID          uuid.UUID       `json:"tenant_id"`
	AgentID           string          `json:"agent_id"`
	ServerID          uuid.UUID       `json:"server_id"`
	ServerName        string          `json:"server_name"`
	ToolName          string          `json:"tool_name"`
	CanonicalArgsJSON json.RawMessage `json:"canonical_args_json"`
	ArgsHash          string          `json:"args_hash"`
	Nonce             string          `json:"nonce"`
	Status            string          `json:"status"`
	DecidedBy         string          `json:"decided_by"`
	Reason            string          `json:"reason"`
	ExpiresAt         time.Time       `json:"expires_at"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

type AuditEvent struct {
	ID           uuid.UUID       `json:"id"`
	TenantID     uuid.UUID       `json:"tenant_id"`
	Seq          int64           `json:"seq"`
	TraceID      string          `json:"trace_id"`
	AgentID      string          `json:"agent_id"`
	ServerName   string          `json:"server_name"`
	ToolName     string          `json:"tool_name"`
	Decision     string          `json:"decision"`
	ErrorCode    int             `json:"error_code"`
	ArgsHash     string          `json:"args_hash"`
	ResponseHash string          `json:"response_hash"`
	MetadataJSON json.RawMessage `json:"metadata_json"`
	PrevHash     string          `json:"prev_hash"`
	EventHash    string          `json:"event_hash"`
	CreatedAt    time.Time       `json:"created_at"`
}

type AuditFilter struct {
	ToolName string
	Decision string
	TraceID  string
	Limit    int
}

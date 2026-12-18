package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// ComputeAuditHash returns the deterministic SHA-256 chain link hash for an audit row.
func ComputeAuditHash(prevHash string, seq int64, createdAt time.Time, tenantID uuid.UUID, decision string, errorCode int, argsHash, responseHash string) string {
	payload := fmt.Sprintf("%s|%d|%s|%s|%s|%d|%s|%s",
		prevHash,
		seq,
		createdAt.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
		tenantID.String(),
		decision,
		errorCode,
		argsHash,
		responseHash,
	)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// PostgresStore implements Store with PostgreSQL Row-Level Security (RLS).
type PostgresStore struct {
	pool *pgxpool.Pool
}

func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

// WithTenantTx runs fn inside a transaction with app.tenant_id pinned locally for RLS.
func (s *PostgresStore) WithTenantTx(ctx context.Context, tenantID uuid.UUID, fn func(pgx.Tx) error) error {
	if tenantID == uuid.Nil {
		return errors.New("tenant_id is required")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenantID.String()); err != nil {
		return fmt.Errorf("set tenant_id RLS context: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) EnsureTenant(ctx context.Context, tenant Tenant) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO tenants (id, name) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name`,
		tenant.ID, tenant.Name,
	)
	return err
}

func (s *PostgresStore) ListTenants(ctx context.Context) ([]Tenant, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, created_at FROM tenants ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tenant
	for rows.Next() {
		var t Tenant
		if err := rows.Scan(&t.ID, &t.Name, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpsertServer(ctx context.Context, tenantID uuid.UUID, srv MCPServer) error {
	if srv.ID == uuid.Nil {
		srv.ID = uuid.New()
	}
	if srv.AuthScheme == "" {
		srv.AuthScheme = "bearer"
	}
	return s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO mcp_servers (id, tenant_id, name, upstream_url, allowed_hosts, auth_scheme)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (tenant_id, name) DO UPDATE SET
				upstream_url = EXCLUDED.upstream_url,
				allowed_hosts = EXCLUDED.allowed_hosts,
				auth_scheme = EXCLUDED.auth_scheme`,
			srv.ID, tenantID, srv.Name, srv.UpstreamURL, srv.AllowedHosts, srv.AuthScheme,
		)
		return err
	})
}

func (s *PostgresStore) GetServerByName(ctx context.Context, tenantID uuid.UUID, name string) (*MCPServer, error) {
	var srv MCPServer
	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id, tenant_id, name, upstream_url, allowed_hosts, auth_scheme, created_at
			FROM mcp_servers WHERE name = $1`, name,
		).Scan(&srv.ID, &srv.TenantID, &srv.Name, &srv.UpstreamURL, &srv.AllowedHosts, &srv.AuthScheme, &srv.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &srv, nil
}

func (s *PostgresStore) ListServers(ctx context.Context, tenantID uuid.UUID) ([]MCPServer, error) {
	var out []MCPServer
	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, name, upstream_url, allowed_hosts, auth_scheme, created_at
			FROM mcp_servers ORDER BY name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var srv MCPServer
			if err := rows.Scan(&srv.ID, &srv.TenantID, &srv.Name, &srv.UpstreamURL, &srv.AllowedHosts, &srv.AuthScheme, &srv.CreatedAt); err != nil {
				return err
			}
			out = append(out, srv)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PostgresStore) UpsertManifest(ctx context.Context, tenantID uuid.UUID, m ToolManifest) error {
	if m.ID == uuid.Nil {
		m.ID = uuid.New()
	}
	if m.Status == "" {
		m.Status = "pinned"
	}
	return s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO tool_manifests (id, tenant_id, server_id, tool_name, tool_class, description, input_schema_json, manifest_hash, status, pinned_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
			ON CONFLICT (tenant_id, server_id, tool_name) DO UPDATE SET
				tool_class = EXCLUDED.tool_class,
				description = EXCLUDED.description,
				input_schema_json = EXCLUDED.input_schema_json,
				manifest_hash = EXCLUDED.manifest_hash,
				status = EXCLUDED.status,
				pinned_at = now()`,
			m.ID, tenantID, m.ServerID, m.ToolName, m.ToolClass, m.Description, m.InputSchemaJSON, m.ManifestHash, m.Status,
		)
		return err
	})
}

func (s *PostgresStore) ListManifests(ctx context.Context, tenantID uuid.UUID, serverID *uuid.UUID) ([]ToolManifest, error) {
	var out []ToolManifest
	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var (
			rows pgx.Rows
			err  error
		)
		if serverID != nil {
			rows, err = tx.Query(ctx, `
				SELECT id, tenant_id, server_id, tool_name, tool_class, description, input_schema_json, manifest_hash, status, pinned_at
				FROM tool_manifests WHERE server_id = $1 ORDER BY tool_name`, *serverID)
		} else {
			rows, err = tx.Query(ctx, `
				SELECT id, tenant_id, server_id, tool_name, tool_class, description, input_schema_json, manifest_hash, status, pinned_at
				FROM tool_manifests ORDER BY tool_name`)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m ToolManifest
			if err := rows.Scan(&m.ID, &m.TenantID, &m.ServerID, &m.ToolName, &m.ToolClass, &m.Description, &m.InputSchemaJSON, &m.ManifestHash, &m.Status, &m.PinnedAt); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PostgresStore) GetManifest(ctx context.Context, tenantID uuid.UUID, serverID uuid.UUID, toolName string) (*ToolManifest, error) {
	var m ToolManifest
	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id, tenant_id, server_id, tool_name, tool_class, description, input_schema_json, manifest_hash, status, pinned_at
			FROM tool_manifests WHERE server_id = $1 AND tool_name = $2`, serverID, toolName,
		).Scan(&m.ID, &m.TenantID, &m.ServerID, &m.ToolName, &m.ToolClass, &m.Description, &m.InputSchemaJSON, &m.ManifestHash, &m.Status, &m.PinnedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *PostgresStore) RecordDriftAlert(ctx context.Context, tenantID uuid.UUID, alert DriftAlert) error {
	if alert.ID == uuid.Nil {
		alert.ID = uuid.New()
	}
	if alert.Status == "" {
		alert.Status = "open"
	}
	return s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO drift_alerts (
				id, tenant_id, server_id, server_name, tool_name,
				pinned_hash, observed_hash, pinned_description, observed_description,
				pinned_schema_json, observed_schema_json, status
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			alert.ID, tenantID, alert.ServerID, alert.ServerName, alert.ToolName,
			alert.PinnedHash, alert.ObservedHash, alert.PinnedDescription, alert.ObservedDescription,
			alert.PinnedSchemaJSON, alert.ObservedSchemaJSON, alert.Status,
		)
		return err
	})
}

func (s *PostgresStore) ListDriftAlerts(ctx context.Context, tenantID uuid.UUID) ([]DriftAlert, error) {
	var out []DriftAlert
	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, server_id, server_name, tool_name,
				pinned_hash, observed_hash, pinned_description, observed_description,
				pinned_schema_json, observed_schema_json, status, detected_at
			FROM drift_alerts ORDER BY detected_at DESC LIMIT 100`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a DriftAlert
			if err := rows.Scan(
				&a.ID, &a.TenantID, &a.ServerID, &a.ServerName, &a.ToolName,
				&a.PinnedHash, &a.ObservedHash, &a.PinnedDescription, &a.ObservedDescription,
				&a.PinnedSchemaJSON, &a.ObservedSchemaJSON, &a.Status, &a.DetectedAt,
			); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PostgresStore) ResolveDriftAlert(ctx context.Context, tenantID uuid.UUID, alertID uuid.UUID) error {
	return s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE drift_alerts SET status = 'resolved' WHERE id = $1`, alertID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *PostgresStore) UpsertPolicy(ctx context.Context, tenantID uuid.UUID, p Policy) error {
	if p.ID == uuid.Nil {
		p.ID = uuid.New()
	}
	return s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO policies (id, tenant_id, name, priority, effect, cel_expression, enabled, version, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, 1, now())
			ON CONFLICT (tenant_id, name) DO UPDATE SET
				priority = EXCLUDED.priority,
				effect = EXCLUDED.effect,
				cel_expression = EXCLUDED.cel_expression,
				enabled = EXCLUDED.enabled,
				version = policies.version + 1,
				updated_at = now()`,
			p.ID, tenantID, p.Name, p.Priority, p.Effect, p.CELExpression, p.Enabled,
		)
		return err
	})
}

func (s *PostgresStore) ListPolicies(ctx context.Context, tenantID uuid.UUID) ([]Policy, error) {
	var out []Policy
	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, name, priority, effect, cel_expression, enabled, version, updated_at
			FROM policies ORDER BY priority ASC, name ASC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p Policy
			if err := rows.Scan(&p.ID, &p.TenantID, &p.Name, &p.Priority, &p.Effect, &p.CELExpression, &p.Enabled, &p.Version, &p.UpdatedAt); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PostgresStore) ListAllEnabledPolicies(ctx context.Context) (map[uuid.UUID][]Policy, error) {
	tenants, err := s.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	res := make(map[uuid.UUID][]Policy, len(tenants))
	for _, t := range tenants {
		pols, err := s.ListPolicies(ctx, t.ID)
		if err != nil {
			return nil, err
		}
		var enabled []Policy
		for _, p := range pols {
			if p.Enabled {
				enabled = append(enabled, p)
			}
		}
		res[t.ID] = enabled
	}
	return res, nil
}

func (s *PostgresStore) UpsertCredential(ctx context.Context, tenantID uuid.UUID, cred EncryptedCredential) error {
	if cred.ID == uuid.Nil {
		cred.ID = uuid.New()
	}
	if cred.KeyVersion == 0 {
		cred.KeyVersion = 1
	}
	return s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO credentials (id, tenant_id, server_id, encrypted_dek, dek_nonce, ciphertext, payload_nonce, key_version, rotated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
			ON CONFLICT (tenant_id, server_id) DO UPDATE SET
				encrypted_dek = EXCLUDED.encrypted_dek,
				dek_nonce = EXCLUDED.dek_nonce,
				ciphertext = EXCLUDED.ciphertext,
				payload_nonce = EXCLUDED.payload_nonce,
				key_version = EXCLUDED.key_version,
				rotated_at = now()`,
			cred.ID, tenantID, cred.ServerID, cred.EncryptedDEK, cred.DEKNonce, cred.Ciphertext, cred.PayloadNonce, cred.KeyVersion,
		)
		return err
	})
}

func (s *PostgresStore) GetCredential(ctx context.Context, tenantID uuid.UUID, serverID uuid.UUID) (*EncryptedCredential, error) {
	var c EncryptedCredential
	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id, tenant_id, server_id, encrypted_dek, dek_nonce, ciphertext, payload_nonce, key_version, rotated_at
			FROM credentials WHERE server_id = $1`, serverID,
		).Scan(&c.ID, &c.TenantID, &c.ServerID, &c.EncryptedDEK, &c.DEKNonce, &c.Ciphertext, &c.PayloadNonce, &c.KeyVersion, &c.RotatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *PostgresStore) CreateApproval(ctx context.Context, tenantID uuid.UUID, a Approval) error {
	if a.ID == uuid.Nil {
		a.ID = uuid.New()
	}
	return s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO approvals (
				id, tenant_id, agent_id, server_id, server_name, tool_name,
				canonical_args_json, args_hash, nonce, status, expires_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			a.ID, tenantID, a.AgentID, a.ServerID, a.ServerName, a.ToolName,
			a.CanonicalArgsJSON, a.ArgsHash, a.Nonce, a.Status, a.ExpiresAt,
		)
		return err
	})
}

func (s *PostgresStore) GetApproval(ctx context.Context, tenantID uuid.UUID, approvalID uuid.UUID) (*Approval, error) {
	var a Approval
	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id, tenant_id, agent_id, server_id, server_name, tool_name,
				canonical_args_json, args_hash, nonce, status, decided_by, reason, expires_at, created_at, updated_at
			FROM approvals WHERE id = $1`, approvalID,
		).Scan(
			&a.ID, &a.TenantID, &a.AgentID, &a.ServerID, &a.ServerName, &a.ToolName,
			&a.CanonicalArgsJSON, &a.ArgsHash, &a.Nonce, &a.Status, &a.DecidedBy, &a.Reason, &a.ExpiresAt, &a.CreatedAt, &a.UpdatedAt,
		)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *PostgresStore) ListApprovals(ctx context.Context, tenantID uuid.UUID, status string) ([]Approval, error) {
	var out []Approval
	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var (
			rows pgx.Rows
			err  error
		)
		if status != "" {
			rows, err = tx.Query(ctx, `
				SELECT id, tenant_id, agent_id, server_id, server_name, tool_name,
					canonical_args_json, args_hash, nonce, status, decided_by, reason, expires_at, created_at, updated_at
				FROM approvals WHERE status = $1 ORDER BY created_at DESC LIMIT 100`, status)
		} else {
			rows, err = tx.Query(ctx, `
				SELECT id, tenant_id, agent_id, server_id, server_name, tool_name,
					canonical_args_json, args_hash, nonce, status, decided_by, reason, expires_at, created_at, updated_at
				FROM approvals ORDER BY created_at DESC LIMIT 100`)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Approval
			if err := rows.Scan(
				&a.ID, &a.TenantID, &a.AgentID, &a.ServerID, &a.ServerName, &a.ToolName,
				&a.CanonicalArgsJSON, &a.ArgsHash, &a.Nonce, &a.Status, &a.DecidedBy, &a.Reason, &a.ExpiresAt, &a.CreatedAt, &a.UpdatedAt,
			); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PostgresStore) DecideApproval(ctx context.Context, tenantID uuid.UUID, approvalID uuid.UUID, status, decidedBy, reason string) (*Approval, error) {
	var a Approval
	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE approvals
			SET status = $2, decided_by = $3, reason = $4, updated_at = now()
			WHERE id = $1 AND status = 'PENDING' AND expires_at > now()
			RETURNING id, tenant_id, agent_id, server_id, server_name, tool_name,
				canonical_args_json, args_hash, nonce, status, decided_by, reason, expires_at, created_at, updated_at`,
			approvalID, status, decidedBy, reason,
		).Scan(
			&a.ID, &a.TenantID, &a.AgentID, &a.ServerID, &a.ServerName, &a.ToolName,
			&a.CanonicalArgsJSON, &a.ArgsHash, &a.Nonce, &a.Status, &a.DecidedBy, &a.Reason, &a.ExpiresAt, &a.CreatedAt, &a.UpdatedAt,
		)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrApprovalConflict
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *PostgresStore) ConsumeApproval(ctx context.Context, tenantID uuid.UUID, approvalID uuid.UUID, argsHash string, now time.Time) (*Approval, error) {
	var a Approval
	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE approvals
			SET status = 'CONSUMED', updated_at = $4
			WHERE id = $1 AND tenant_id = $2 AND args_hash = $3 AND status = 'APPROVED' AND expires_at > $4
			RETURNING id, tenant_id, agent_id, server_id, server_name, tool_name,
				canonical_args_json, args_hash, nonce, status, decided_by, reason, expires_at, created_at, updated_at`,
			approvalID, tenantID, argsHash, now.UTC(),
		).Scan(
			&a.ID, &a.TenantID, &a.AgentID, &a.ServerID, &a.ServerName, &a.ToolName,
			&a.CanonicalArgsJSON, &a.ArgsHash, &a.Nonce, &a.Status, &a.DecidedBy, &a.Reason, &a.ExpiresAt, &a.CreatedAt, &a.UpdatedAt,
		)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrApprovalConflict
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *PostgresStore) ExpirePendingApprovals(ctx context.Context, now time.Time) (int64, error) {
	tenants, err := s.ListTenants(ctx)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, t := range tenants {
		err := s.WithTenantTx(ctx, t.ID, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `
				UPDATE approvals SET status = 'EXPIRED', updated_at = $1
				WHERE status = 'PENDING' AND expires_at <= $1`, now.UTC())
			if err != nil {
				return err
			}
			total += tag.RowsAffected()
			return nil
		})
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func advisoryLockKey(tenantID uuid.UUID) int64 {
	h := fnv.New64a()
	_, _ = h.Write(tenantID[:])
	return int64(h.Sum64())
}

func (s *PostgresStore) AppendAuditEvent(ctx context.Context, tenantID uuid.UUID, ev AuditEvent) (*AuditEvent, error) {
	if ev.ID == uuid.Nil {
		ev.ID = uuid.New()
	}
	if len(ev.MetadataJSON) == 0 {
		ev.MetadataJSON = []byte(`{}`)
	}
	ev.TenantID = tenantID
	ev.CreatedAt = time.Now().UTC().Truncate(time.Microsecond)

	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		// Serialize hash-chain appends per tenant so seq and prev_hash remain strictly linear.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, advisoryLockKey(tenantID)); err != nil {
			return err
		}

		var prevSeq int64
		var prevHash string
		err := tx.QueryRow(ctx, `SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&prevSeq, &prevHash)
		if errors.Is(err, pgx.ErrNoRows) {
			prevSeq = 0
			prevHash = GenesisHash
		} else if err != nil {
			return err
		}

		ev.Seq = prevSeq + 1
		ev.PrevHash = prevHash
		ev.EventHash = ComputeAuditHash(ev.PrevHash, ev.Seq, ev.CreatedAt, tenantID, ev.Decision, ev.ErrorCode, ev.ArgsHash, ev.ResponseHash)

		_, err = tx.Exec(ctx, `
			INSERT INTO audit_events (
				id, tenant_id, seq, trace_id, agent_id, server_name, tool_name,
				decision, error_code, args_hash, response_hash, metadata_json,
				prev_hash, event_hash, created_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
			ev.ID, ev.TenantID, ev.Seq, ev.TraceID, ev.AgentID, ev.ServerName, ev.ToolName,
			ev.Decision, ev.ErrorCode, ev.ArgsHash, ev.ResponseHash, ev.MetadataJSON,
			ev.PrevHash, ev.EventHash, ev.CreatedAt,
		)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &ev, nil
}

func (s *PostgresStore) ListAuditEvents(ctx context.Context, tenantID uuid.UUID, filter AuditFilter) ([]AuditEvent, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []AuditEvent
	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var conds []string
		var args []any
		if filter.ToolName != "" {
			args = append(args, filter.ToolName)
			conds = append(conds, fmt.Sprintf("tool_name = $%d", len(args)))
		}
		if filter.Decision != "" {
			args = append(args, filter.Decision)
			conds = append(conds, fmt.Sprintf("decision = $%d", len(args)))
		}
		if filter.TraceID != "" {
			args = append(args, filter.TraceID)
			conds = append(conds, fmt.Sprintf("trace_id = $%d", len(args)))
		}
		q := `SELECT id, tenant_id, seq, trace_id, agent_id, server_name, tool_name,
				decision, error_code, args_hash, response_hash, metadata_json,
				prev_hash, event_hash, created_at
			FROM audit_events`
		if len(conds) > 0 {
			q += " WHERE " + strings.Join(conds, " AND ")
		}
		args = append(args, limit)
		q += fmt.Sprintf(" ORDER BY seq DESC LIMIT $%d", len(args))

		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e AuditEvent
			if err := rows.Scan(
				&e.ID, &e.TenantID, &e.Seq, &e.TraceID, &e.AgentID, &e.ServerName, &e.ToolName,
				&e.Decision, &e.ErrorCode, &e.ArgsHash, &e.ResponseHash, &e.MetadataJSON,
				&e.PrevHash, &e.EventHash, &e.CreatedAt,
			); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PostgresStore) ListAuditChain(ctx context.Context, tenantID uuid.UUID) ([]AuditEvent, error) {
	var out []AuditEvent
	err := s.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, seq, trace_id, agent_id, server_name, tool_name,
				decision, error_code, args_hash, response_hash, metadata_json,
				prev_hash, event_hash, created_at
			FROM audit_events ORDER BY seq ASC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e AuditEvent
			if err := rows.Scan(
				&e.ID, &e.TenantID, &e.Seq, &e.TraceID, &e.AgentID, &e.ServerName, &e.ToolName,
				&e.Decision, &e.ErrorCode, &e.ArgsHash, &e.ResponseHash, &e.MetadataJSON,
				&e.PrevHash, &e.EventHash, &e.CreatedAt,
			); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

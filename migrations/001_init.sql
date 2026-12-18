-- ToolGate schema with PostgreSQL Row-Level Security (RLS).
-- Run as database owner/admin (toolgate_admin). Runtime services connect as toolgate_app (non-superuser).

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'toolgate_app') THEN
        CREATE ROLE toolgate_app LOGIN PASSWORD 'toolgate_app_dev' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS tenants (
    id          UUID PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS agents (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    role        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS mcp_servers (
    id            UUID PRIMARY KEY,
    tenant_id     UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    upstream_url  TEXT NOT NULL,
    allowed_hosts TEXT[] NOT NULL DEFAULT '{}',
    auth_scheme   TEXT NOT NULL DEFAULT 'bearer',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS tool_manifests (
    id                UUID PRIMARY KEY,
    tenant_id         UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    server_id         UUID NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
    tool_name         TEXT NOT NULL,
    tool_class        TEXT NOT NULL CHECK (tool_class IN ('read', 'write')),
    description       TEXT NOT NULL,
    input_schema_json JSONB NOT NULL,
    manifest_hash     TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'pinned' CHECK (status IN ('pinned', 'revoked')),
    pinned_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, server_id, tool_name)
);

CREATE TABLE IF NOT EXISTS drift_alerts (
    id                   UUID PRIMARY KEY,
    tenant_id            UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    server_id            UUID NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
    server_name          TEXT NOT NULL,
    tool_name            TEXT NOT NULL,
    pinned_hash          TEXT NOT NULL,
    observed_hash        TEXT NOT NULL,
    pinned_description   TEXT NOT NULL,
    observed_description TEXT NOT NULL,
    pinned_schema_json   JSONB NOT NULL,
    observed_schema_json JSONB NOT NULL,
    status               TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
    detected_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS policies (
    id             UUID PRIMARY KEY,
    tenant_id      UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    priority       INT NOT NULL DEFAULT 100,
    effect         TEXT NOT NULL CHECK (effect IN ('ALLOW', 'DENY', 'REQUIRE_APPROVAL')),
    cel_expression TEXT NOT NULL,
    enabled        BOOLEAN NOT NULL DEFAULT true,
    version        INT NOT NULL DEFAULT 1,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS credentials (
    id            UUID PRIMARY KEY,
    tenant_id     UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    server_id     UUID NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
    encrypted_dek BYTEA NOT NULL,
    dek_nonce     BYTEA NOT NULL,
    ciphertext    BYTEA NOT NULL,
    payload_nonce BYTEA NOT NULL,
    key_version   INT NOT NULL DEFAULT 1,
    rotated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, server_id)
);

CREATE TABLE IF NOT EXISTS approvals (
    id                  UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    agent_id            TEXT NOT NULL,
    server_id           UUID NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
    server_name         TEXT NOT NULL,
    tool_name           TEXT NOT NULL,
    canonical_args_json JSONB NOT NULL,
    args_hash           TEXT NOT NULL,
    nonce               TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'CONSUMED', 'EXPIRED')),
    decided_by          TEXT NOT NULL DEFAULT '',
    reason              TEXT NOT NULL DEFAULT '',
    expires_at          TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status ON approvals (tenant_id, status, expires_at);

CREATE TABLE IF NOT EXISTS audit_events (
    id            UUID PRIMARY KEY,
    tenant_id     UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    seq           BIGINT NOT NULL,
    trace_id      TEXT NOT NULL DEFAULT '',
    agent_id      TEXT NOT NULL,
    server_name   TEXT NOT NULL,
    tool_name     TEXT NOT NULL,
    decision      TEXT NOT NULL,
    error_code    INT NOT NULL DEFAULT 0,
    args_hash     TEXT NOT NULL,
    response_hash TEXT NOT NULL,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash     TEXT NOT NULL,
    event_hash    TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_seq ON audit_events (tenant_id, seq DESC);

-- Enable and FORCE Row-Level Security on all tenant-scoped tables.
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'agents',
        'mcp_servers',
        'tool_manifests',
        'drift_alerts',
        'policies',
        'credentials',
        'approvals',
        'audit_events'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)',
            tbl
        );
    END LOOP;
END
$$;

-- Least-privilege runtime grants for toolgate_app.
GRANT USAGE ON SCHEMA public TO toolgate_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON tenants, agents, mcp_servers, tool_manifests, drift_alerts, policies, credentials, approvals TO toolgate_app;
-- audit_events is append-only for the runtime role: no UPDATE or DELETE.
GRANT SELECT, INSERT ON audit_events TO toolgate_app;

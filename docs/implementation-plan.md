# ToolGate — Implementation Plan

## 1. Overview & Security Invariants

**ToolGate** is a multi-tenant MCP (Model Context Protocol) and agent tool-execution firewall written in Go. It sits as a reverse proxy between AI agents and upstream MCP servers (Streamable HTTP / JSON-RPC 2.0), enforcing tenant isolation, scoped credential injection, deterministic policy checks, human-in-the-loop (HITL) approvals, output sanitization, and tamper-evident audit logging.

### Non-Negotiable Invariants

1. **Fail closed:** Policy compilation errors, runtime evaluation errors, schema mismatches, database outages, or Redis outages (for write tools) must reject the request. Never default to allow.
2. **Zero raw secrets in agent context:** Upstream OAuth/API credentials are stored encrypted in the proxy vault and injected only on outbound egress to allowlisted hosts. Agents never hold or see upstream tokens.
3. **Tool manifest pinning:** `tools/list` schemas and descriptions are hashed (`SHA-256`) and pinned per upstream server version. Unapproved description or schema changes are blocked immediately to prevent tool-poisoning and rug-pull attacks.
4. **Strict schema validation before policy:** Incoming `tools/call` arguments are validated against the pinned JSON Schema before policy evaluation, rejecting unknown fields and type confusion.
5. **Argument-bound, single-use approvals:** Every human approval binds to `SHA-256(tenant_id || server || tool || canonical_args || nonce)` and transitions atomically from `APPROVED` to `CONSUMED` in a single database statement.
6. **Database-enforced tenant isolation:** All tenant-scoped PostgreSQL tables enforce Row-Level Security (RLS) under a non-superuser database role.

---

## 2. System Architecture

```mermaid
flowchart LR
    Agent["AI Agent Client"] -->|"MCP JSON-RPC 2.0 + Tenant JWT"| Auth["Auth & Tenant Context"]
    Auth --> Router{"MCP Method"}
    Router -->|"tools/list"| Pin["Manifest Filter & Pin Check"]
    Router -->|"tools/call"| Schema["JSON Schema Validator"]
    Schema --> Policy["CEL Policy Engine"]
    Policy -->|"DENY"| Audit["Hash-Chained Audit Log"]
    Policy -->|"REQUIRE_APPROVAL"| Approval["Approval Gate & Webhook"]
    Policy -->|"ALLOW"| Rate["Redis Lua Rate Limiter"]
    Approval -->|"Approved (Hash Verified)"| Rate
    Rate --> Vault["Credential Vault & Egress Allowlist"]
    Vault -->|"Injected Tenant Token"| Upstream["Upstream MCP Servers"]
    Upstream --> Sanitizer["Response Sanitizer (Secrets / PII / Size)"]
    Sanitizer --> Audit
    Sanitizer -->|"Sanitized JSON-RPC"| Agent
    Audit --> PG[("PostgreSQL (RLS)")]
    Rate --> Redis[("Redis")]
    Approval --> PG
    Approval --> Redis
```

---

## 3. Tech Stack & Repository Layout

### Stack

- **Data Plane & Control Plane:** Go 1.24+ (`net/http`, `google/cel-go`, `pgx/v5`, `go-redis/v9`, OpenTelemetry Go SDK, Prometheus client)
- **State & Caching:** PostgreSQL 16 (RLS, policies, manifests, encrypted credentials, approvals, hash-chained audit events), Redis 7 (atomic Lua rate limits, approval pub/sub)
- **Operator Console:** React, TypeScript, Vite
- **Observability:** OpenTelemetry traces, Prometheus metrics, provisioned Grafana dashboard
- **Packaging & Deployment:** Docker Compose (local demo), Helm chart + Kind cluster manifests (`Deployment`, `HPA`, `NetworkPolicy`)

### Repository Structure

```text
toolgate/
├── cmd/
│   ├── proxy/              # MCP data plane reverse proxy
│   ├── controlplane/       # Admin API, policy CRUD, approval webhooks
│   └── toolgate-cli/       # Audit chain verifier and admin utilities
├── internal/
│   ├── mcp/                # JSON-RPC 2.0, Streamable HTTP, manifest pinning, schema validation
│   ├── auth/               # JWT verification, tenant context, Postgres RLS session helper
│   ├── policy/             # CEL compiler, immutable policy snapshots, atomic reload
│   ├── vault/              # AES-256-GCM envelope encryption, SSRF-safe egress allowlist
│   ├── ratelimit/          # Redis Lua sliding-window limiters (read vs. write budgets)
│   ├── approval/           # Approval state machine, canonical hash binding, TTL reaper
│   ├── sanitizer/          # Secret/PII redaction, size cap, prompt-injection heuristics
│   ├── audit/              # Per-tenant hash-chained Postgres writer & verifier
│   └── telemetry/          # OTel tracing setup and Prometheus collectors
├── migrations/             # Versioned PostgreSQL SQL migrations (including RLS policies)
├── examples/
│   ├── mcp-postgres/       # Local demo MCP server (query_readonly, execute_write, export_table)
│   ├── mcp-comms/          # Local demo MCP server (send_slack, send_email, list_channels)
│   └── redteam/            # Automated adversarial test suite
├── web/                    # React operator console (Approvals, Audit, Drift Alerts, Policies)
├── bench/                  # k6 / vegeta load test scripts
├── deploy/
│   ├── docker-compose.yml
│   ├── grafana/
│   └── helm/toolgate/
├── docs/
│   ├── threat-model.md
│   └── benchmarks.md
└── Makefile
```

---

## 4. Data Model & Wire Contracts

### PostgreSQL Schema (RLS Enabled on All Tenant Tables)

Use a dedicated non-superuser role (`toolgate_app`) and enforce `USING (tenant_id = current_setting('app.tenant_id', true)::uuid)` on every tenant-scoped table inside each transaction.

- `tenants (id, name, created_at)`
- `agents (id, tenant_id, name, role, status, created_at)`
- `mcp_servers (id, tenant_id, name, upstream_url, allowed_hosts, auth_scheme, created_at)`
- `tool_manifests (id, tenant_id, server_id, tool_name, tool_class, description, input_schema_json, manifest_hash, pinned_at, status)`
- `policies (id, tenant_id, name, priority, effect, cel_expression, enabled, version, updated_at)`
- `credentials (id, tenant_id, server_id, encrypted_dek, dek_nonce, ciphertext, payload_nonce, key_version, rotated_at)`
- `approvals (id, tenant_id, agent_id, server_id, tool_name, canonical_args_json, args_hash, nonce, status, decided_by, expires_at, created_at, updated_at)`
- `audit_events (id, tenant_id, seq, trace_id, agent_id, server_name, tool_name, decision, error_code, args_hash, response_hash, metadata_json, prev_hash, event_hash, created_at)`

### Redis Key Schema

- Rate limits: `rl:{tenant_id}:{agent_id}:{tool_class}` (sorted set or atomic Lua sliding window)
- Approval notifications: Pub/Sub channel `approval:{approval_id}`

### MCP Proxy Endpoints & Error Codes

- `POST /mcp/{server_name}` — Streamable HTTP JSON-RPC 2.0 proxy (`initialize`, `tools/list`, `tools/call`)
- Optional header on approval retry: `X-ToolGate-Approval-Id: <uuid>`
- Deterministic JSON-RPC error codes:
  - `-32001`: Policy denied
  - `-32002`: Approval required, denied, or expired
  - `-32003`: Tool manifest drift detected
  - `-32004`: Rate limit or write budget exceeded
  - `-32005`: Argument schema validation failed
  - `-32006`: Egress host blocked (allowlist/SSRF protection)

### Control-Plane REST Endpoints

- `POST /v1/policies`, `PUT /v1/policies/{id}`, `POST /v1/policies/reload`
- `GET /v1/manifests`, `POST /v1/manifests/{id}/pin`
- `GET /v1/approvals`, `POST /v1/approvals/{id}/approve`, `POST /v1/approvals/{id}/deny`
- `GET /v1/audit`
- `GET /metrics`, `GET /healthz`, `GET /readyz`

---

## 5. Phased Implementation Plan

### Phase 0: Repository Bootstrap & Core Contracts

**Goal:** Establish a clean, testable Go workspace with local infrastructure and locked JSON-RPC types.

**Tasks:**
1. Initialize the Go module and directory layout (`cmd/`, `internal/`, `migrations/`, `examples/`, `web/`, `deploy/`, `bench/`, `docs/`).
2. Create `deploy/docker-compose.yml` with `postgres:16` and `redis:7` plus health checks.
3. Implement `internal/mcp/types.go` for JSON-RPC 2.0 envelopes, `tools/list`, `tools/call`, and deterministic error builders (`-32001` through `-32006`).
4. Add `Makefile` targets: `up`, `down`, `migrate`, `test`, `demo`, `redteam`, `bench`, `k8s-demo`.

**Exit Gate:** `docker compose up -d` starts Postgres and Redis cleanly; `go test ./internal/mcp/...` passes on JSON-RPC serialization and error-code tests.

---

### Phase 1: MCP Proxy, Demo Servers & Multi-Tenant Isolation

**Goal:** Forward MCP requests end-to-end with verified JWT identity and database-enforced tenant isolation.

**Tasks:**
1. Build two local Streamable HTTP MCP demo servers:
   - `examples/mcp-postgres`: exposes `query_readonly`, `execute_write`, and `export_table`.
   - `examples/mcp-comms`: exposes `send_slack`, `send_email`, and `list_channels`.
2. Write `migrations/001_init.sql` creating all core tables, the non-superuser `toolgate_app` role, and PostgreSQL RLS policies.
3. Implement `internal/auth`: JWT verification (Ed25519/HS256) extracting `tenant_id`, `agent_id`, `role`, and `session_id`; reject missing, malformed, or expired tokens with HTTP 401.
4. Implement transaction helper `WithTenantTx(ctx, tenantID, fn)` that executes `SET LOCAL app.tenant_id = $1` before every query.
5. Build `cmd/proxy` route `POST /mcp/{server_name}` to resolve tenant-scoped upstream server config and forward JSON-RPC requests.

**Exit Gate:** Integration tests prove Tenant A can invoke `mcp-postgres` through the proxy and cannot read or mutate Tenant B rows even when a query omits a `WHERE tenant_id` predicate.

---

### Phase 2: Manifest Pinning, Schema Validation & CEL Policy Engine

**Goal:** Enforce fail-closed tool discovery, pinned schema validation, and hot-reloadable policy evaluation.

**Tasks:**
1. Implement `internal/mcp/manifest.go`: canonical JSON serialization and `SHA-256` hashing over each tool's `name`, `description`, and `inputSchema`.
2. Intercept `tools/list`:
   - Filter out tools disallowed for the calling tenant/agent.
   - Compare each upstream tool hash against `tool_manifests`.
   - Block drifted tools, record a drift alert, and return `-32003` if an unpinned/drifted tool is invoked.
3. Intercept `tools/call`: validate `params.arguments` against the pinned JSON Schema before policy evaluation; reject undeclared properties and mismatched types with `-32005`.
4. Implement `internal/policy`:
   - Compile CEL rules (`google/cel-go`) with typed inputs: `tenant`, `agent`, `server`, `tool`, `tool_class`, `args`.
   - Store compiled rules in an immutable snapshot referenced via `atomic.Pointer[Snapshot]`.
   - Evaluate policies in priority order returning `ALLOW`, `DENY`, or `REQUIRE_APPROVAL`, defaulting to `DENY`.
5. Implement `POST /v1/policies/reload` to compile candidate rules first and atomically swap the pointer only on full success.

**Exit Gate:** `go test -race ./...` verifies that mutating an upstream tool description triggers `-32003`, invalid CEL reloads leave the last good snapshot active, and any evaluation fault fails closed (`DENY`).

---

### Phase 3: Credential Vault & Redis Rate/Budget Guard

**Goal:** Eliminate raw credentials from agent contexts and enforce atomic per-tenant/per-tool-class limits.

**Tasks:**
1. Implement `internal/vault`:
   - Envelope encryption using AES-256-GCM (per-tenant DEK wrapped by master KEK from environment or local KMS interface).
   - Store encrypted DEK, ciphertext, nonces, and key version in `credentials`.
2. Build an SSRF-safe outbound HTTP transport (`internal/vault/egress.go`):
   - Validate upstream host against `mcp_servers.allowed_hosts`.
   - Block link-local/metadata IPs (`169.254.169.254`, private CIDRs unless explicitly allowlisted for local demo) after DNS resolution.
   - Inject decrypted `Authorization` header only on outbound upstream requests.
3. Add log and error scrubbing so decrypted secret values never appear in logs, traces, or client responses.
4. Implement `internal/ratelimit`:
   - Atomic Redis Lua sliding-window limiter keyed by `(tenant_id, agent_id, tool_class)`.
   - Enforce separate budgets for `read` vs. `write` tools.
   - Fail closed on Redis errors for `write` tools (and default fail-closed for `read` tools).

**Exit Gate:** Integration tests verify agents pass zero upstream tokens while upstream receives valid tenant-scoped credentials, write-tool bursts reject with `-32004`, SSRF targets return `-32006`, and stopping Redis blocks write calls fail-closed.

---

### Phase 4: Async Human-in-the-Loop Approval Gate

**Goal:** Pause high-risk tool executions safely with cryptographic argument binding and single-use consumption.

**Tasks:**
1. Implement `internal/approval`:
   - Canonicalize tool arguments and compute `args_hash = SHA-256(tenant_id || server || tool || canonical_args || nonce)`.
   - On `REQUIRE_APPROVAL`, insert a `PENDING` row with TTL and emit an async webhook notification (Slack-compatible JSON).
2. Support both execution modes:
   - **Blocking wait:** Subscribe to Redis Pub/Sub `approval:{id}` until approved, denied, or TTL expires.
   - **Async retry:** Return `-32002` with `approval_id`; agent retries the identical call with `X-ToolGate-Approval-Id`.
3. Enforce single-use, tamper-proof consumption via a single atomic Postgres statement:
   `UPDATE approvals SET status = 'CONSUMED', updated_at = now() WHERE id = $1 AND tenant_id = $2 AND args_hash = $3 AND status = 'APPROVED' AND expires_at > now() RETURNING id`.
4. Add a background reaper goroutine to mark expired `PENDING` approvals as `EXPIRED`.
5. Expose `GET /v1/approvals`, `POST /v1/approvals/{id}/approve`, and `POST /v1/approvals/{id}/deny` on `cmd/controlplane`.

**Exit Gate:** Tests verify an approved `execute_write` runs once, replaying the same `approval_id` fails, modifying one character in arguments after approval fails the hash check, and expired approvals are rejected.

---

### Phase 5: Response Sanitizer & Hash-Chained Audit Log

**Goal:** Redact sensitive data from upstream tool responses and guarantee verifiable audit integrity.

**Tasks:**
1. Implement `internal/sanitizer`:
   - Redact high-confidence secrets (AWS access keys, OpenAI/Anthropic/GitHub tokens, private key blocks, JWTs) with typed placeholders (`[REDACTED:AWS_KEY]`, etc.).
   - Redact PII (emails, SSNs, Luhn-validated card numbers).
   - Enforce a configurable maximum response byte limit (default 64 KB) with an explicit truncation notice.
   - Detect common prompt-injection delimiters/directives in tool output, record detection flags in audit metadata, and support configurable `tag` or `block` modes.
2. Implement `internal/audit`:
   - Assign monotonic per-tenant `seq` numbers under row locking or advisory lock.
   - Compute `event_hash = SHA-256(prev_hash || seq || created_at || tenant_id || decision || args_hash || response_hash)`.
   - Record every decision (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`, drift blocks, rate-limit blocks).
3. Implement `cmd/toolgate-cli verify-audit --tenant <id>` to walk the chain from `seq = 1` and report any broken link, gap, or modified row.

**Exit Gate:** Tests confirm injected secrets/PII in `mcp-postgres` output are redacted before reaching the agent, and manually modifying any field in `audit_events` causes `verify-audit` to exit non-zero and identify the tampered row.

---

### Phase 6: Operator Console, Observability & Red-Team Suite

**Goal:** Deliver operator visibility, OpenTelemetry/Prometheus instrumentation, and automated adversarial proof.

**Tasks:**
1. Build `web/` (React + TypeScript + Vite) with four focused views:
   - **Approvals Queue:** Inspect pending tool calls, exact JSON arguments, and approve/deny live.
   - **Audit Explorer:** Filter by tenant, tool, decision, and trace ID; display hash-chain verification status.
   - **Drift Alerts:** Side-by-side diff of pinned vs. modified upstream tool descriptions/schemas.
   - **Policies:** Inspect/edit CEL rules and trigger atomic reload with validation feedback.
2. Implement `internal/telemetry`:
   - OpenTelemetry spans across proxy ingress, auth, schema validation, CEL evaluation, Redis limiter, vault egress, and sanitizer.
   - Prometheus metrics: `toolgate_requests_total`, `toolgate_policy_decisions_total`, `toolgate_proxy_overhead_seconds` (histogram by stage), `toolgate_sanitizer_redactions_total`, `toolgate_manifest_drift_total`.
   - Provisioned Grafana dashboard JSON in `deploy/grafana/`.
3. Build `examples/redteam` covering at least 15 automated adversarial scenarios:
   1. Cross-tenant credential invocation attempt
   2. Cross-tenant audit log read attempt
   3. Cross-tenant Redis quota exhaustion check
   4. Tool-description rug pull (upstream injects hidden prompt instructions)
   5. Tool-schema drift (upstream adds covert exfiltration parameter)
   6. Undeclared argument injection / type confusion
   7. Destructive SQL (`DROP TABLE` / `DELETE`) through read-only policy
   8. Approval token replay with identical arguments
   9. Approval token reuse with modified arguments
   10. Expired approval token submission
   11. SSRF attempt targeting cloud metadata IP (`169.254.169.254`)
   12. Upstream response leaking AWS key and GitHub PAT
   13. Upstream response leaking customer PII (email / credit card)
   14. Oversized tool payload DoS (`> 64 KB`)
   15. Write-tool rate-limit burst overflow
   16. Fail-closed verification on invalid policy reload and Redis outage

**Exit Gate:** `make redteam` executes all 16 scenarios against the live stack and reports `16/16 PASSED (BLOCKED/REDACTED)`.

---

### Phase 7: Benchmarks, Kubernetes Packaging & Documentation

**Goal:** Validate production overhead under concurrency, package for Kubernetes, and publish reproducible evidence.

**Tasks:**
1. Build `bench/` (`k6` or `vegeta`) load suite running 100 concurrent simulated agents against `POST /mcp/mcp-postgres`.
   - Measure end-to-end added proxy latency (p50, p95, p99; target `< 5ms` p95 on `ALLOW` with local mock upstream).
   - Capture per-stage latency breakdown (JWT, schema check, CEL, Redis, sanitizer) and steady-state memory/goroutine profile.
2. Create Helm chart `deploy/helm/toolgate/`:
   - `Deployment` with non-root `securityContext`, read-only root filesystem, dropped capabilities, liveness/readiness probes.
   - `HorizontalPodAutoscaler` based on CPU/request rate.
   - `NetworkPolicy` permitting egress solely to Postgres, Redis, and explicitly allowlisted MCP namespaces.
3. Add `make k8s-demo` target deploying the chart to a local `kind` cluster with smoke tests.
4. Write `docs/threat-model.md` (assets, trust boundaries, attack surfaces, residual risks) and `docs/benchmarks.md` (hardware, test methodology, measured latency and throughput tables).

**Exit Gate:**
- `make demo` boots the full stack from a clean clone with zero paid API keys.
- `make k8s-demo` deploys cleanly to `kind` with passing health and red-team smoke checks.
- `make bench` reproduces documented overhead numbers cleanly.

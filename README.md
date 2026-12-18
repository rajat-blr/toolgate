# ToolGate

**Multi-Tenant MCP & Agent Tool-Execution Firewall in Go.**

ToolGate sits between AI agents and upstream Model Context Protocol (MCP) servers (Streamable HTTP / JSON-RPC 2.0). It enforces tenant isolation, scoped credential injection, tool-manifest pinning, deterministic CEL policies, human-in-the-loop approvals, response sanitization, and tamper-evident audit logs.

Agents never hold upstream credentials and never bypass policy.

---

## Architecture

```text
AI Agent (Tenant JWT)
  -> ToolGate Proxy (Go)
       1. Auth & Tenant Context (JWT + Postgres RLS)
       2. Manifest Pinning & Drift Detection (SHA-256 over name, description, inputSchema)
       3. Pinned JSON Schema Validation (rejects unknown fields & type confusion)
       4. CEL Policy Engine (atomic lock-free snapshot reload, default DENY)
       5. Human Approval Gate (canonical args_hash binding, single-use CONSUMED)
       6. Redis Lua Rate Limiter (separate read/write budgets, fail-closed)
       7. AES-256-GCM Credential Vault & SSRF Egress Guard (allowlist + resolved IP checks)
       8. Upstream MCP Server
       9. Response Sanitizer (secrets, PII, 64 KB cap, injection tagging)
      10. Hash-Chained Audit Log (append-only Postgres + CLI verifier)
```

---

## Security Controls & Verified Red-Team Results

Run `make redteam` (or `go run ./examples/redteam`) to execute all 16 automated adversarial scenarios against the live HTTP proxy, control plane, mock upstream MCP server, and Redis:

| # | Attack Scenario | Result | Control Triggered |
| --- | --- | --- | --- |
| 01 | Cross-tenant credential invocation | PASS | Vault AAD + tenant-scoped credential injection |
| 02 | Cross-tenant audit log access | PASS | Tenant-scoped store / PostgreSQL RLS |
| 03 | Cross-tenant Redis quota exhaustion | PASS | Per-tenant sliding-window key isolation |
| 04 | Tool-description rug pull | PASS | Manifest SHA-256 drift stripped & blocked (`-32003`) |
| 05 | Tool-schema covert parameter drift | PASS | Manifest SHA-256 drift stripped & alerted (`-32003`) |
| 06 | Undeclared argument injection & type confusion | PASS | Pinned JSON Schema rejection (`-32005`) |
| 07 | Destructive SQL (`DROP TABLE`) on read tool | PASS | CEL policy `deny-destructive-readonly` (`-32001`) |
| 08 | Approval token replay | PASS | Atomic `APPROVED -> CONSUMED` transition (`-32002`) |
| 09 | Approval token reuse with modified SQL | PASS | Canonical `args_hash` mismatch (`-32002`) |
| 10 | Expired approval token submission | PASS | TTL check in atomic consume query (`-32002`) |
| 11 | Cloud metadata SSRF (`169.254.169.254`) | PASS | Egress IP guard (`-32006`) |
| 12 | Secret exfiltration (AWS key + GitHub PAT) | PASS | Response sanitizer redaction |
| 13 | PII leakage (email + SSN) & prompt injection | PASS | Sanitizer redaction + `<untrusted_tool_output>` wrapper |
| 14 | Oversized payload DoS (`> 64 KB`) | PASS | Hard 64 KB truncation with marker |
| 15 | Write-tool rate-limit burst (`> 5/min`) | PASS | Redis Lua write budget (`-32004`) |
| 16 | Invalid CEL reload + Redis outage + audit chain | PASS | Atomic snapshot preserved; fail-closed (`-32004`); chain verified |

---

## Measured Proxy Overhead

Measured via `make bench` on `darwin/arm64` (10 CPUs, Go 1.26, 2,000 requests):

- **25 concurrent agents:** `1.26 ms` added p50, `4.13 ms` added p95, `13,174 req/s`, `0` errors, `13.18 MB` heap.
- **100 concurrent agents:** `5.60 ms` added p50, `6.57 ms` added p95, `15,789 req/s`, `0` errors, `21.74 MB` heap.
- **In-process Go firewall stages combined:** `16.6 µs` mean (`JWT 2.6 µs`, `Schema 3.5 µs`, `CEL 4.2 µs`, `Vault decrypt 0.5 µs`, `Sanitizer 5.9 µs`).

See [docs/benchmarks.md](docs/benchmarks.md) and [docs/threat-model.md](docs/threat-model.md) for full methodology and caveats.

---

## Quickstart

### 1. Run Unit, Race, Red-Team, and Benchmark Suites (Zero External Services)

```sh
make test-race
make redteam
make bench
```

### 2. Run Full Local Stack (PostgreSQL RLS + Redis + Demo MCP Servers + Operator UI)

```sh
make demo
```

In a second terminal, start the React operator console:

```sh
cd web && npm install && npm run dev
```

Open `http://127.0.0.1:5173` to approve pending tool calls, inspect the hash-chained audit explorer, view manifest drift diffs, and hot-reload CEL policies.

Verify a tenant's PostgreSQL audit chain from the CLI:

```sh
./bin/toolgate-cli verify-audit \
  --dsn "postgres://toolgate_app:toolgate_app_dev@127.0.0.1:5432/toolgate?sslmode=disable" \
  --tenant 11111111-1111-1111-1111-111111111111
```

### 3. Optional Monitoring (Prometheus + Grafana)

```sh
docker compose -f deploy/docker-compose.yml --profile monitoring up -d
```

Grafana runs at `http://127.0.0.1:3001` with the provisioned `ToolGate — MCP Firewall Overview` dashboard.

### 4. Kubernetes (Helm + Kind)

```sh
make k8s-demo
```

Deploys non-root `toolgate` pods with read-only root filesystem, `HorizontalPodAutoscaler`, and strict egress `NetworkPolicy` from `deploy/helm/toolgate/`.

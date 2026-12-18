# ToolGate Benchmarks

All numbers below were measured directly via `go run ./bench` on `darwin/arm64` (10 CPUs, Go 1.26) against a local mock MCP upstream (`httptest.Server`), in-memory tenant store, and in-process `miniredis` for the Redis Lua sliding-window rate limiter.

Reproduce locally:

```sh
go run ./bench -concurrency 25 -requests 2000
go run ./bench -concurrency 100 -requests 2000
```

---

## 1. End-to-End Proxy Overhead (`ALLOW` Path)

Full pipeline per request: HS256 JWT verification, pinned manifest & drift check, JSON Schema argument validation, CEL policy evaluation, Redis Lua sliding-window check, AES-256-GCM credential decryption, SSRF-checked upstream HTTP forwarding, secret/PII response sanitization, and SHA-256 hash-chained audit write.

| Concurrency | Mode | p50 | p95 | p99 | Throughput (req/s) | Errors | Heap Alloc |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 25 agents | Direct upstream | 0.18 ms | 0.53 ms | 0.81 ms | 111,843 | 0 | — |
| 25 agents | Through ToolGate | 1.45 ms | 4.67 ms | 5.78 ms | 13,174 | 0 | 13.18 MB |
| **25 agents** | **Added overhead** | **1.26 ms** | **4.13 ms** | **4.97 ms** | — | **0** | — |
| 100 agents | Direct upstream | 0.89 ms | 2.54 ms | 4.32 ms | 90,616 | 0 | — |
| 100 agents | Through ToolGate | 6.49 ms | 9.10 ms | 15.36 ms | 15,789 | 0 | 21.74 MB |
| **100 agents** | **Added overhead** | **5.60 ms** | **6.57 ms** | **11.04 ms** | — | **0** | — |

---

## 2. Per-Stage CPU & I/O Breakdown (1,000 iterations)

| Pipeline Stage | Mean Latency | Share of Proxy Work |
| --- | ---: | ---: |
| JWT Verify (HS256) | 2.56 µs | 2.1% |
| Pinned JSON Schema Check (cached) | 3.46 µs | 2.9% |
| CEL Policy Evaluation (atomic snapshot) | 4.15 µs | 3.4% |
| Vault AES-256-GCM Envelope Decrypt | 0.54 µs | 0.4% |
| Response Sanitizer (secrets/PII/injection) | 5.90 µs | 4.9% |
| **Subtotal: In-Process Go Firewall** | **16.61 µs** | **13.7%** |
| Redis Lua Sliding-Window Check (`miniredis`) | 104.14 µs | 86.3% |

---

## 3. Methodology Notes

- **Why `miniredis` dominates stage latency:** `miniredis` executes Lua scripts through an in-process pure-Go VM (`gopher-lua`) guarded by a single mutex. Against native C `redis:7-alpine` over loopback, Redis Lua checks drop significantly while in-process Go firewall stages remain ~17 µs.
- **PostgreSQL audit write path:** These microbenchmarks isolate the Go data plane using `MemoryStore` so proxy CPU overhead is visible without disk fsync variance. In production with PostgreSQL RLS (`PostgresStore`), each `AppendAuditEvent` acquires a per-tenant `pg_advisory_xact_lock` and commits one WAL-synced row, so end-to-end latency is governed by Postgres commit latency (~1–3 ms on local NVMe).

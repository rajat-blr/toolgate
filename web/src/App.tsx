import { useCallback, useEffect, useState } from 'react'

type Tenant = { id: string; name: string }
type Approval = {
  id: string
  agent_id: string
  server_name: string
  tool_name: string
  canonical_args_json: unknown
  args_hash: string
  status: string
  decided_by: string
  expires_at: string
  created_at: string
}
type AuditEvent = {
  id: string
  seq: number
  trace_id: string
  agent_id: string
  server_name: string
  tool_name: string
  decision: string
  error_code: number
  args_hash: string
  event_hash: string
  metadata_json: Record<string, unknown>
  created_at: string
}
type DriftAlert = {
  id: string
  server_name: string
  tool_name: string
  pinned_hash: string
  observed_hash: string
  pinned_description: string
  observed_description: string
  pinned_schema_json: unknown
  observed_schema_json: unknown
  status: string
  detected_at: string
}
type Policy = {
  id: string
  name: string
  priority: number
  effect: 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL'
  cel_expression: string
  enabled: boolean
  version: number
}
type ChainCheck = { valid: boolean; checked: number; failed_seq?: number; reason?: string }

const API = import.meta.env.VITE_CONTROLPLANE_URL || 'http://127.0.0.1:8081'

export default function App() {
  const [tab, setTab] = useState<'approvals' | 'audit' | 'drift' | 'policies'>('approvals')
  const [tenants, setTenants] = useState<Tenant[]>([])
  const [tenantId, setTenantId] = useState('')
  const [approvals, setApprovals] = useState<Approval[]>([])
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [chain, setChain] = useState<ChainCheck | null>(null)
  const [alerts, setAlerts] = useState<DriftAlert[]>([])
  const [policies, setPolicies] = useState<Policy[]>([])
  const [error, setError] = useState('')
  const [decisionFilter, setDecisionFilter] = useState('')

  // Policy form state
  const [polName, setPolName] = useState('')
  const [polPriority, setPolPriority] = useState(25)
  const [polEffect, setPolEffect] = useState<'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL'>('DENY')
  const [polExpr, setPolExpr] = useState('tool == "export_table" && has(args.rows) && args.rows > 500')

  const headers = useCallback(
    () => ({ 'Content-Type': 'application/json', 'X-Tenant-Id': tenantId }),
    [tenantId],
  )

  useEffect(() => {
    fetch(`${API}/v1/tenants`)
      .then((r) => r.json())
      .then((d) => {
        const list: Tenant[] = d.tenants || []
        setTenants(list)
        if (list.length > 0 && !tenantId) setTenantId(list[0].id)
      })
      .catch(() => setError('Cannot reach ToolGate control plane at ' + API))
  }, [tenantId])

  const refresh = useCallback(async () => {
    if (!tenantId) return
    setError('')
    try {
      const [appR, audR, verR, drR, polR] = await Promise.all([
        fetch(`${API}/v1/approvals`, { headers: headers() }),
        fetch(`${API}/v1/audit${decisionFilter ? `?decision=${decisionFilter}` : ''}`, { headers: headers() }),
        fetch(`${API}/v1/audit/verify`, { headers: headers() }),
        fetch(`${API}/v1/drift-alerts`, { headers: headers() }),
        fetch(`${API}/v1/policies`, { headers: headers() }),
      ])
      setApprovals((await appR.json()).approvals || [])
      setEvents((await audR.json()).events || [])
      setChain(await verR.json())
      setAlerts((await drR.json()).drift_alerts || [])
      setPolicies((await polR.json()).policies || [])
    } catch (e) {
      setError(String(e))
    }
  }, [tenantId, decisionFilter, headers])

  useEffect(() => {
    refresh()
  }, [refresh])

  async function decideApproval(id: string, approve: boolean) {
    const res = await fetch(`${API}/v1/approvals/${id}/${approve ? 'approve' : 'deny'}`, {
      method: 'POST',
      headers: headers(),
      body: JSON.stringify({ decided_by: 'operator@console', reason: approve ? 'approved via console' : 'denied via console' }),
    })
    if (!res.ok) setError((await res.json()).error || 'decision failed')
    await refresh()
  }

  async function resolveDrift(id: string) {
    await fetch(`${API}/v1/drift-alerts/${id}/resolve`, { method: 'POST', headers: headers() })
    await refresh()
  }

  async function savePolicy(e: React.FormEvent) {
    e.preventDefault()
    setError('')
    const res = await fetch(`${API}/v1/policies`, {
      method: 'POST',
      headers: headers(),
      body: JSON.stringify({
        name: polName.trim(),
        priority: Number(polPriority),
        effect: polEffect,
        cel_expression: polExpr,
        enabled: true,
      }),
    })
    if (!res.ok) {
      setError((await res.json()).error || 'failed to compile/save CEL policy')
      return
    }
    setPolName('')
    await refresh()
  }

  async function reloadPolicies() {
    const res = await fetch(`${API}/v1/policies/reload`, { method: 'POST', headers: headers() })
    if (!res.ok) setError((await res.json()).error || 'reload failed')
    await refresh()
  }

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <h1>ToolGate</h1>
          <span>MCP &amp; Agent Tool-Execution Firewall</span>
        </div>
        <div className="controls">
          <label className="mono" htmlFor="tenant-select">Tenant:</label>
          <select id="tenant-select" value={tenantId} onChange={(e) => setTenantId(e.target.value)}>
            {tenants.map((t) => (
              <option key={t.id} value={t.id}>{t.name} ({t.id.slice(0, 8)})</option>
            ))}
          </select>
          <button className="btn" onClick={refresh}>Refresh</button>
        </div>
      </header>

      <nav className="tabs">
        <button className={`tab ${tab === 'approvals' ? 'active' : ''}`} onClick={() => setTab('approvals')}>
          Approvals ({approvals.filter((a) => a.status === 'PENDING').length})
        </button>
        <button className={`tab ${tab === 'audit' ? 'active' : ''}`} onClick={() => setTab('audit')}>
          Audit Log ({events.length})
        </button>
        <button className={`tab ${tab === 'drift' ? 'active' : ''}`} onClick={() => setTab('drift')}>
          Drift Alerts ({alerts.filter((a) => a.status === 'open').length})
        </button>
        <button className={`tab ${tab === 'policies' ? 'active' : ''}`} onClick={() => setTab('policies')}>
          CEL Policies ({policies.length})
        </button>
      </nav>

      {error && <div className="error-banner">{error}</div>}

      {tab === 'approvals' && (
        <section>
          {approvals.length === 0 ? (
            <div className="card mono">No approval requests for this tenant yet.</div>
          ) : (
            approvals.map((a) => (
              <div className="card" key={a.id}>
                <div className="card-head">
                  <div>
                    <strong>{a.server_name} / {a.tool_name}</strong>{' '}
                    <span className="mono">agent={a.agent_id}</span>
                  </div>
                  <span className={`badge ${a.status === 'APPROVED' || a.status === 'CONSUMED' ? 'ok' : a.status === 'PENDING' ? 'warn' : 'err'}`}>
                    {a.status}
                  </span>
                </div>
                <div className="mono">args_hash: {a.args_hash}</div>
                <pre>{JSON.stringify(a.canonical_args_json, null, 2)}</pre>
                {a.status === 'PENDING' && (
                  <div className="controls">
                    <button className="btn primary" onClick={() => decideApproval(a.id, true)}>Approve Once</button>
                    <button className="btn danger" onClick={() => decideApproval(a.id, false)}>Deny</button>
                  </div>
                )}
              </div>
            ))
          )}
        </section>
      )}

      {tab === 'audit' && (
        <section>
          <div className="card-head">
            <div className="controls">
              <label className="mono">Decision:</label>
              <select value={decisionFilter} onChange={(e) => setDecisionFilter(e.target.value)}>
                <option value="">All</option>
                <option value="ALLOW">ALLOW</option>
                <option value="DENY">DENY</option>
                <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                <option value="MANIFEST_DRIFT">MANIFEST_DRIFT</option>
                <option value="RATE_LIMITED">RATE_LIMITED</option>
                <option value="EGRESS_BLOCKED">EGRESS_BLOCKED</option>
              </select>
            </div>
            {chain && (
              <span className={`badge ${chain.valid ? 'ok' : 'err'}`}>
                Hash Chain: {chain.valid ? `VERIFIED (${chain.checked} events)` : `TAMPERED at seq ${chain.failed_seq}`}
              </span>
            )}
          </div>
          <table>
            <thead>
              <tr>
                <th>Seq</th>
                <th>Server / Tool</th>
                <th>Agent</th>
                <th>Decision</th>
                <th>Event Hash</th>
                <th>Metadata</th>
              </tr>
            </thead>
            <tbody>
              {events.map((ev) => (
                <tr key={ev.id}>
                  <td className="mono">#{ev.seq}</td>
                  <td className="mono">{ev.server_name}/{ev.tool_name || '-'}</td>
                  <td className="mono">{ev.agent_id}</td>
                  <td>
                    <span className={`badge ${ev.decision === 'ALLOW' ? 'ok' : ev.decision === 'REQUIRE_APPROVAL' ? 'warn' : 'err'}`}>
                      {ev.decision}
                    </span>
                  </td>
                  <td className="mono">{ev.event_hash.slice(0, 14)}…</td>
                  <td className="mono">{JSON.stringify(ev.metadata_json)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {tab === 'drift' && (
        <section>
          {alerts.length === 0 ? (
            <div className="card mono">No manifest drift alerts detected. All pinned tool hashes match upstream.</div>
          ) : (
            alerts.map((al) => (
              <div className="card" key={al.id}>
                <div className="card-head">
                  <strong>{al.server_name} / {al.tool_name}</strong>
                  <div className="controls">
                    <span className={`badge ${al.status === 'open' ? 'err' : 'ok'}`}>{al.status}</span>
                    {al.status === 'open' && (
                      <button className="btn" onClick={() => resolveDrift(al.id)}>Resolve</button>
                    )}
                  </div>
                </div>
                <div className="diff-grid">
                  <div>
                    <div className="mono">Pinned ({al.pinned_hash.slice(0, 12)})</div>
                    <pre>{al.pinned_description}</pre>
                  </div>
                  <div>
                    <div className="mono">Observed ({al.observed_hash.slice(0, 12)})</div>
                    <pre>{al.observed_description}</pre>
                  </div>
                </div>
              </div>
            ))
          )}
        </section>
      )}

      {tab === 'policies' && (
        <section>
          <form className="card" onSubmit={savePolicy}>
            <div className="card-head">
              <strong>Add or Update CEL Policy</strong>
              <button type="button" className="btn" onClick={reloadPolicies}>Atomic Reload</button>
            </div>
            <div className="form-grid">
              <input placeholder="policy-name" value={polName} onChange={(e) => setPolName(e.target.value)} required />
              <input type="number" value={polPriority} onChange={(e) => setPolPriority(Number(e.target.value))} />
              <select value={polEffect} onChange={(e) => setPolEffect(e.target.value as Policy['effect'])}>
                <option value="DENY">DENY</option>
                <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                <option value="ALLOW">ALLOW</option>
              </select>
            </div>
            <textarea
              className="mono"
              rows={2}
              style={{ width: '100%', marginBottom: 10 }}
              value={polExpr}
              onChange={(e) => setPolExpr(e.target.value)}
              required
            />
            <button className="btn primary" type="submit">Validate, Save &amp; Reload</button>
          </form>

          <table>
            <thead>
              <tr>
                <th>Priority</th>
                <th>Name</th>
                <th>Effect</th>
                <th>CEL Expression</th>
                <th>Version</th>
              </tr>
            </thead>
            <tbody>
              {policies.map((p) => (
                <tr key={p.id}>
                  <td className="mono">{p.priority}</td>
                  <td className="mono">{p.name}</td>
                  <td>
                    <span className={`badge ${p.effect === 'ALLOW' ? 'ok' : p.effect === 'REQUIRE_APPROVAL' ? 'warn' : 'err'}`}>
                      {p.effect}
                    </span>
                  </td>
                  <td className="mono">{p.cel_expression}</td>
                  <td className="mono">v{p.version}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  )
}

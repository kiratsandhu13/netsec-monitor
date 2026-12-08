import { useCallback, useEffect, useState } from 'react'
import { api } from './api.js'

const SEVERITIES = ['critical', 'high', 'medium', 'low']
const STATUSES = ['open', 'investigating', 'resolved', 'false_positive']
const fmt = (d) => new Date(d).toLocaleString()

function Badge({ kind, value }) {
  return <span className={`badge ${kind}-${value}`}>{value.replace('_', ' ')}</span>
}

function Bar({ label, value, max, cls }) {
  return (
    <div className="bar-row">
      <span className="bar-label">{label}</span>
      <div className="bar-track"><div className={`bar-fill ${cls || ''}`} style={{ width: `${max ? (value / max) * 100 : 0}%` }} /></div>
      <span className="bar-value">{value}</span>
    </div>
  )
}

function Overview({ stats }) {
  if (!stats) return null
  const sevMax = Math.max(1, ...Object.values(stats.by_severity))
  const tacMax = Math.max(1, ...Object.values(stats.by_tactic))
  const srcMax = Math.max(1, ...stats.top_sources.map((s) => s.count))
  return (
    <>
      <div className="tiles">
        <div className="tile"><span>Total incidents</span><b>{stats.total}</b></div>
        <div className="tile"><span>Open</span><b>{stats.open}</b></div>
        <div className="tile crit"><span>Critical</span><b>{stats.by_severity.critical || 0}</b></div>
        <div className="tile"><span>Techniques seen</span><b>{stats.by_technique.length}</b></div>
      </div>
      <div className="grid3">
        <section className="card"><h3>By severity</h3>
          {SEVERITIES.map((s) => <Bar key={s} label={s} value={stats.by_severity[s] || 0} max={sevMax} cls={`sev-${s}`} />)}
        </section>
        <section className="card"><h3>MITRE ATT&CK tactics</h3>
          {Object.entries(stats.by_tactic).sort((a, b) => b[1] - a[1]).map(([t, c]) => <Bar key={t} label={t} value={c} max={tacMax} />)}
        </section>
        <section className="card"><h3>Top source IPs</h3>
          {stats.top_sources.map((s) => <Bar key={s.ip} label={s.ip} value={s.count} max={srcMax} />)}
        </section>
      </div>
    </>
  )
}

function Upload({ onDone }) {
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState('')
  const [year, setYear] = useState(new Date().getFullYear())
  const submit = async (e) => {
    const file = e.target.files[0]
    if (!file) return
    setBusy(true); setMsg('')
    try {
      const r = await api.upload(file, year)
      setMsg(`${r.scan.filename}: ${r.scan.events_parsed} events parsed, ${r.incidents.length} incidents. SHA-256 ${r.scan.file_sha256.slice(0, 16)}…`)
      onDone()
    } catch (err) { setMsg(`Error: ${err.message}`) }
    setBusy(false); e.target.value = ''
  }
  return (
    <section className="card upload">
      <h3>Analyze a file</h3>
      <p className="muted">SSH auth log (auth.log / secure) or PCAP capture.</p>
      <div className="row">
        <label className="btn">{busy ? 'Analyzing…' : 'Choose file'}<input type="file" hidden disabled={busy} onChange={submit} /></label>
        <label className="muted">Log year <input type="number" value={year} onChange={(e) => setYear(e.target.value)} style={{ width: 80 }} /></label>
      </div>
      {msg && <p className="msg">{msg}</p>}
    </section>
  )
}

function IncidentDetail({ id, onClose, onChanged }) {
  const [inc, setInc] = useState(null)
  const [verify, setVerify] = useState(null)
  const [notes, setNotes] = useState('')
  useEffect(() => { api.incident(id).then((i) => { setInc(i); setNotes(i.notes) }); setVerify(null) }, [id])
  if (!inc) return <aside className="drawer"><p>Loading…</p></aside>
  const save = async (patch) => { const i = await api.update(id, patch); setInc(i); onChanged() }
  return (
    <aside className="drawer">
      <button className="close" onClick={onClose}>×</button>
      <h2>#{inc.id} {inc.title}</h2>
      <p><Badge kind="sev" value={inc.severity} /> <Badge kind="st" value={inc.status} /></p>
      <p>{inc.description}</p>
      <dl>
        <dt>MITRE ATT&CK</dt><dd><a href={inc.mitre_url} target="_blank" rel="noreferrer">{inc.mitre_technique_id} {inc.mitre_technique}</a> · {inc.mitre_tactic}</dd>
        <dt>Source → target</dt><dd>{inc.source_ip} → {inc.target}</dd>
        <dt>Window</dt><dd>{fmt(inc.first_seen)} – {fmt(inc.last_seen)} ({inc.event_count} events)</dd>
        <dt>File SHA-256</dt><dd className="mono">{inc.file_sha256}</dd>
        <dt>Evidence SHA-256</dt><dd className="mono">{inc.evidence_sha256}</dd>
      </dl>
      <div className="row">
        <button className="btn" onClick={async () => setVerify(await api.verify(id))}>Verify evidence integrity</button>
        {verify && <span className={verify.intact ? 'ok' : 'bad'}>{verify.intact ? '✓ Evidence intact' : '✗ Hash mismatch: evidence altered'}</span>}
      </div>
      <h3>Status</h3>
      <div className="row">{STATUSES.map((s) => (
        <button key={s} className={`btn small ${inc.status === s ? 'active' : ''}`} onClick={() => save({ status: s })}>{s.replace('_', ' ')}</button>
      ))}</div>
      <h3>Analyst notes</h3>
      <textarea rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} />
      <button className="btn small" onClick={() => save({ notes })}>Save notes</button>
      {Object.keys(inc.details).length > 0 && <><h3>Details</h3><pre>{JSON.stringify(inc.details, null, 2)}</pre></>}
      <h3>Evidence</h3>
      <pre className="evidence">{inc.evidence.join('\n')}</pre>
    </aside>
  )
}

export default function App() {
  const [stats, setStats] = useState(null)
  const [incidents, setIncidents] = useState([])
  const [scans, setScans] = useState([])
  const [filters, setFilters] = useState({ severity: '', status: '', q: '' })
  const [selected, setSelected] = useState(null)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      const [s, i, sc] = await Promise.all([api.stats(), api.incidents(filters), api.scans()])
      setStats(s); setIncidents(i); setScans(sc); setError('')
    } catch (e) { setError(`Cannot reach API: ${e.message}`) }
  }, [filters])
  useEffect(() => { load() }, [load])

  const setF = (k) => (e) => setFilters((f) => ({ ...f, [k]: e.target.value }))

  return (
    <div className="app">
      <header><h1>Network &amp; Login Security Monitor</h1>
        <div className="row">
          {['md', 'csv', 'json'].map((f) => <a key={f} className="btn small" href={api.reportUrl(f, filters)}>Report .{f}</a>)}
        </div>
      </header>
      {error && <p className="bad">{error}</p>}
      <Overview stats={stats} />
      <div className="grid2">
        <Upload onDone={load} />
        <section className="card"><h3>Scans</h3>
          <table><thead><tr><th>File</th><th>Type</th><th>Events</th><th>Alerts</th><th>SHA-256</th><th /></tr></thead>
            <tbody>{scans.map((s) => (
              <tr key={s.id}><td>{s.filename}</td><td>{s.source_type}</td><td>{s.events_parsed}</td><td>{s.alert_count}</td>
                <td className="mono" title={s.file_sha256}>{s.file_sha256.slice(0, 12)}…</td>
                <td><button className="link" onClick={async () => { if (confirm(`Delete ${s.filename} and its incidents?`)) { await api.deleteScan(s.id); load() } }}>delete</button></td></tr>
            ))}</tbody></table>
        </section>
      </div>
      <section className="card">
        <div className="row spread"><h3>Incidents</h3>
          <div className="row">
            <input placeholder="Search IP, target, title" value={filters.q} onChange={setF('q')} />
            <select value={filters.severity} onChange={setF('severity')}><option value="">All severities</option>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
            <select value={filters.status} onChange={setF('status')}><option value="">All statuses</option>{STATUSES.map((s) => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}</select>
          </div>
        </div>
        <table className="incidents">
          <thead><tr><th>#</th><th>Severity</th><th>Title</th><th>Technique</th><th>Source</th><th>First seen</th><th>Events</th><th>Status</th></tr></thead>
          <tbody>{incidents.map((i) => (
            <tr key={i.id} onClick={() => setSelected(i.id)} className={selected === i.id ? 'sel' : ''}>
              <td>{i.id}</td><td><Badge kind="sev" value={i.severity} /></td><td>{i.title}</td>
              <td title={i.mitre_tactic}>{i.mitre_technique_id}</td><td className="mono">{i.source_ip}</td>
              <td>{fmt(i.first_seen)}</td><td>{i.event_count}</td><td><Badge kind="st" value={i.status} /></td>
            </tr>
          ))}
          {incidents.length === 0 && <tr><td colSpan={8} className="muted">No incidents yet. Upload samples/auth.log or samples/attack.pcap.</td></tr>}
          </tbody>
        </table>
      </section>
      {selected && <IncidentDetail id={selected} onClose={() => setSelected(null)} onChanged={load} />}
    </div>
  )
}

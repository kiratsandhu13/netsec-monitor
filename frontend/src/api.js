async function req(path, opts = {}) {
  const r = await fetch(`/api${path}`, opts)
  if (!r.ok) {
    const body = await r.json().catch(() => ({}))
    throw new Error(body.detail || `${r.status} ${r.statusText}`)
  }
  return r.status === 204 ? null : r.json()
}
export const api = {
  stats: () => req('/stats'),
  incidents: (params) => req('/incidents?' + new URLSearchParams(Object.entries(params).filter(([, v]) => v))),
  incident: (id) => req(`/incidents/${id}`),
  update: (id, body) => req(`/incidents/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  verify: (id) => req(`/incidents/${id}/verify`),
  scans: () => req('/scans'),
  deleteScan: (id) => req(`/scans/${id}`, { method: 'DELETE' }),
  upload: (file, year) => {
    const fd = new FormData(); fd.append('file', file)
    return req(`/scans${year ? `?year=${year}` : ''}`, { method: 'POST', body: fd })
  },
  reportUrl: (fmt, params = {}) => `/api/reports?` + new URLSearchParams({ format: fmt, ...Object.fromEntries(Object.entries(params).filter(([, v]) => v)) }),
}

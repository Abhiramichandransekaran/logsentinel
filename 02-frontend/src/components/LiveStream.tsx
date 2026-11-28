import { useEffect, useMemo, useRef, useState } from 'react'
import { Activity } from 'lucide-react'
import { api, type Anomalies, type EventRow } from '../lib/api'
import { usePoll } from '../lib/hooks'
import { fmtTime, recomputeHash, short, str, streamColor } from '../lib/util'
import { sevClass } from './Overview'

export function LiveStream({ streams, anomalies }: { streams: string[]; anomalies: Anomalies | null }) {
  const [stream, setStream] = useState('')
  const [paused, setPaused] = useState(false)
  const [q, setQ] = useState('')
  const [sel, setSel] = useState<EventRow | null>(null)
  const ev = usePoll(() => api.events(stream, 200), paused ? 0 : 2000, [stream, paused])
  const seen = useRef<Set<string>>(new Set())
  const [fresh, setFresh] = useState<Set<string>>(new Set())

  useEffect(() => {
    if (!ev.data) return
    const ids = ev.data.map((e) => `${e.stream_id}:${e.seq_no}`)
    const first = seen.current.size === 0
    const nw = new Set(ids.filter((id) => !seen.current.has(id)))
    ids.forEach((id) => seen.current.add(id))
    if (!first) setFresh(nw)
  }, [ev.data])

  // Evidence index: rows that belong to a detected incident are flagged.
  const flagged = useMemo(() => {
    const m = new Map<string, string>()
    anomalies?.incidents.forEach((i) => i.evidence.forEach((r) => m.set(`${r.stream_id}:${r.seq_no}`, i.title)))
    return m
  }, [anomalies])
  const spikes = useMemo(() => anomalies?.spikes.map((s) => [new Date(s.start).getTime(), new Date(s.end).getTime()]) ?? [], [anomalies])

  const rows = (ev.data ?? []).filter((e) => {
    if (!q) return true
    const hay = `${e.actor} ${e.action} ${e.severity} ${str(e.payload.source_ip)} ${e.event_id}`.toLowerCase()
    return hay.includes(q.toLowerCase())
  })

  return (
    <div className="card">
      <div className="card-h">
        <span className="ic"><Activity size={16} /></span>
        <div>
          <h2 className="row" style={{ gap: 8 }}>Live security event stream {!paused && <span className="badge st-good">live</span>}</h2>
          <p>Newest first, updated every 2 seconds. Red rows belong to a detected attack; ⏱ marks events during a failed-login spike.</p>
        </div>
        <span className="spacer" />
        <input className="input" placeholder="Filter actor, action, IP…" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 200 }} />
        <select className="input" value={stream} onChange={(e) => setStream(e.target.value)}>
          <option value="">All streams</option>
          {streams.map((s) => <option key={s}>{s}</option>)}
        </select>
        <button className="btn" onClick={() => setPaused(!paused)}>{paused ? 'Resume' : 'Pause'}</button>
      </div>
      <div className="card-b">
        {ev.error && <div className="err">{ev.error}</div>}
        {rows.length === 0 ? <div className="empty">{ev.loading ? 'Loading…' : 'No events yet.'}</div> : (
          <div className="table-wrap">
            <table className="t">
              <thead><tr><th>Occurred</th><th>Stream</th><th className="num">Seq</th><th>Actor</th><th>Action</th><th>Outcome</th><th>Severity</th><th>Source IP</th><th>Fingerprint</th></tr></thead>
              <tbody>
                {rows.map((e) => {
                  const k = `${e.stream_id}:${e.seq_no}`
                  const t = new Date(e.occurred_at).getTime()
                  const inSpike = spikes.some(([a, b]) => t >= a && t <= b)
                  const outcome = str(e.payload.outcome)
                  return (
                    <tr key={k} className={`click ${flagged.has(k) ? 'flag' : ''} ${fresh.has(k) ? 'fresh' : ''}`} onClick={() => setSel(e)} title={flagged.get(k)}>
                      <td>{inSpike && <span title="inside a spike window" aria-label="inside spike window">⏱ </span>}{fmtTime(e.occurred_at)}</td>
                      <td><span className="chip"><i style={{ background: streamColor(streams, e.stream_id) }} />{e.stream_id}</span></td>
                      <td className="num mono">{e.seq_no}</td>
                      <td>{e.actor}</td>
                      <td className="mono">{e.action}</td>
                      <td>{outcome === 'failure' ? <span className="badge st-critical plain">failure</span> : outcome ? <span className="sub">{outcome}</span> : ''}</td>
                      <td><span className={`badge ${sevClass(e.severity)}`}>{e.severity}</span></td>
                      <td className="mono">{str(e.payload.source_ip)}</td>
                      <td className="hash">{short(e.entry_hash, 12)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {sel && <EventDrawer e={sel} onClose={() => setSel(null)} />}
    </div>
  )
}

function EventDrawer({ e, onClose }: { e: EventRow; onClose: () => void }) {
  const [calc, setCalc] = useState<string | null>(null)
  useEffect(() => {
    setCalc(null)
    recomputeHash(e).then(setCalc)
  }, [e])
  useEffect(() => {
    const k = (ev: KeyboardEvent) => ev.key === 'Escape' && onClose()
    window.addEventListener('keydown', k)
    return () => window.removeEventListener('keydown', k)
  }, [onClose])
  const match = calc === e.entry_hash
  return (
    <>
      <div className="scrim" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-label="Event detail">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <h2>{e.stream_id} #{e.seq_no}</h2>
          <button className="btn sm" onClick={onClose}>Close</button>
        </div>
        <dl className="kv">
          <dt>Event ID</dt><dd className="mono">{e.event_id}</dd>
          <dt>Occurred</dt><dd>{e.occurred_at}</dd>
          <dt>Ingested</dt><dd>{e.ingested_at}</dd>
          <dt>Actor / action</dt><dd>{e.actor} · <span className="mono">{e.action}</span> · {e.severity}</dd>
          <dt>Previous fingerprint</dt><dd className="hash">{e.prev_hash}</dd>
          <dt>Fingerprint</dt><dd className="hash">{e.entry_hash}</dd>
        </dl>
        <div className={`verdict ${calc == null ? '' : match ? 'ok' : 'bad'}`} style={calc == null ? { borderColor: 'var(--border)' } : undefined}>
          <div>
            <div style={{ fontWeight: 650 }}>{calc == null ? 'Checking this record…' : match ? 'Verified: this record has not been altered' : 'Warning: this record has been altered'}</div>
            <div className="sub">Your browser recalculated this record's fingerprint from its contents and the record before it, independently of the server, and compared it with the stored one.</div>
            {calc && <div className="hash" style={{ marginTop: 6 }}>{calc}</div>}
          </div>
        </div>
        <div>
          <h3 style={{ marginBottom: 6 }}>Recorded data (exactly as sealed)</h3>
          <pre className="code">{e.payload_canonical}</pre>
        </div>
        <div>
          <h3 style={{ marginBottom: 6 }}>Details</h3>
          <pre className="code">{JSON.stringify(e.payload, null, 2)}</pre>
        </div>
      </aside>
    </>
  )
}

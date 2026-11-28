import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Copy, Database, Gauge, Link2, ShieldX, Siren, Lightbulb, ShieldAlert, LineChart, DoorClosed } from 'lucide-react'
import { api, type Anomalies, type Incident, type Stats } from '../lib/api'
import { usePoll } from '../lib/hooks'
import { ago, fmtNum, fmtTime } from '../lib/util'
import { SeriesTable, SpikeChart } from './SpikeChart'

export function useWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null)
  const [w, setW] = useState(800)
  useEffect(() => {
    if (!ref.current) return
    const ro = new ResizeObserver(([e]) => setW(Math.floor(e.contentRect.width)))
    ro.observe(ref.current)
    return () => ro.disconnect()
  }, [])
  return [ref, w] as const
}

export const sevClass = (s: string) =>
  s === 'critical' ? 'st-critical' : s === 'high' ? 'st-serious' : s === 'medium' ? 'st-warning' : s === 'low' ? 'st-neutral' : 'st-neutral'

export const GATE_LABEL: Record<string, string> = {
  bad_signature: "Forged or altered request",
  replayed_nonce: "Replayed (copied) request",
  stale_timestamp: "Expired request",
  insufficient_scope: "Not permitted for this credential",
  signature_required: "Unsigned write attempt",
  unknown_key: "Unknown credential",
  missing_auth: "No credentials",
  bad_timestamp: "Malformed request",
  idempotency_conflict: "Reused request ID, different data",
  login_failed: "Wrong password",
  login_rate_limited: "Sign-in locked (too many attempts)",
  csrf_header_missing: "Blocked cross-site request",
}
const gate = (c: string) => GATE_LABEL[c] ?? c.replace(/_/g, " ")

const RULE_LABEL: Record<string, string> = {
  brute_force: 'Brute force',
  password_spray: 'Password spray',
  ip_hopping: 'IP hopping',
  privilege_escalation_then_data_access: 'Priv-esc → data access',
}

export function Kpis({ stats, anomalies, integrity, canAudit = true }: { stats: Stats | null; anomalies: Anomalies | null; integrity: { ok: number; bad: number; total: number } | null; canAudit?: boolean }) {
  const m = stats?.metrics
  const crit = anomalies?.incidents.filter((i) => i.severity === 'critical').length ?? 0
  const inc = anomalies?.incidents.length ?? 0
  const Tile = ({ icon, label, value, foot, tone, color }: { icon: ReactNode; label: string; value: ReactNode; foot: ReactNode; tone?: 'tone-alert' | 'tone-ok'; color?: string }) => (
    <div className={`card kpi ${tone ?? ''}`}>
      <div className="top"><span className="ki">{icon}</span><span className="label">{label}</span></div>
      <div className="value" style={color ? { color } : undefined}>{value}</div>
      <div className="foot">{foot}</div>
    </div>
  )
  return (
    <div className="kpis">
      <Tile icon={<Database size={15} />} label="Events protected" value={stats ? fmtNum(stats.totals.events) : '—'} foot={`from ${stats?.totals.streams ?? 0} systems`} />
      <Tile icon={<Link2 size={15} />} label="Chain integrity" tone={integrity ? (integrity.bad ? 'tone-alert' : 'tone-ok') : undefined}
        color={integrity ? (integrity.bad ? 'var(--critical)' : 'var(--good)') : undefined}
        value={integrity ? (integrity.bad ? `${integrity.bad} broken` : 'Intact') : canAudit ? 'Verifying…' : '—'}
        foot={integrity ? `${integrity.ok}/${integrity.total} streams verified` : canAudit ? 'checking every record…' : 'available to auditors'} />
      <Tile icon={<Siren size={15} />} label="Open incidents" tone={crit ? 'tone-alert' : inc ? undefined : 'tone-ok'} value={anomalies ? inc : '—'}
        foot={crit > 0 ? <span className="badge st-critical">{crit} critical</span> : 'none critical'} />
      <Tile icon={<ShieldX size={15} />} label="Blocked at the gate" value={m ? fmtNum(m.rejected_total) : '—'} foot="forged, replayed or unauthorised" />
      <Tile icon={<Copy size={15} />} label="Duplicates prevented" value={m ? fmtNum(m.events_duplicate + m.idempotent_replays) : '—'} foot={"safe retries, never stored twice"} />
      <Tile icon={<Gauge size={15} />} label="Processing time" value={m && m.ingest_batches ? `${fmtNum(m.ingest_latency_p95_ms, 1)} ms` : '—'}
        foot={m && m.ingest_batches ? "95% of batches faster than this" : 'no batches since restart'} />
    </div>
  )
}

export function IncidentCard({ inc }: { inc: Incident }) {
  return (
    <div className={`incident sev-${inc.severity}`}>
      <div className="row" style={{ justifyContent: 'space-between' }}>
        <span className="ttl">{inc.title}</span>
        <span className="row" style={{ gap: 6 }}>
          <span className="badge st-neutral plain">{RULE_LABEL[inc.rule] ?? inc.rule}</span>
          <span className={`badge ${sevClass(inc.severity)}`}>{inc.severity}</span>
        </span>
      </div>
      <div className="sum">{inc.summary}</div>
      <div className="meta">
        <span>{fmtTime(inc.start)} → {fmtTime(inc.end)}</span>
        {inc.source_ips && inc.source_ips.length > 0 && <span className="mono">{inc.source_ips.slice(0, 4).join(', ')}{inc.source_ips.length > 4 ? ` +${inc.source_ips.length - 4}` : ''}</span>}
      </div>
      <details>
        <summary>{inc.evidence.length} supporting log record(s)</summary>
        <ul className="ev-list">
          {inc.evidence.map((e) => (
            <li key={`${e.stream_id}:${e.seq_no}`}>{fmtTime(e.occurred_at)}  {e.stream_id}#{e.seq_no}  {e.actor}  {e.action}  {e.source_ip ?? ''}</li>
          ))}
        </ul>
      </details>
    </div>
  )
}

export function Overview({ anomalies, reloadAnomalies, params, setParams, stats, onGo, canLab }: {
  canLab: boolean
  anomalies: ReturnType<typeof usePoll<Anomalies>>
  reloadAnomalies: () => void
  params: { minutes: number; window: string; threshold: number }
  setParams: (p: { minutes: number; window: string; threshold: number }) => void
  stats: Stats | null
  onGo: (tab: string) => void
}) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const [view, setView] = useState<'chart' | 'table'>('chart')
  const a = anomalies.data
  const m = stats?.metrics

  return (
    <>
      <div className="grid-2">
        <div className="card">
          <div className="card-h">
            <span className="ic"><LineChart size={16} /></span>
            <div>
              <h2>Failed-authentication spike timeline</h2>
              <p>{a ? `${fmtNum(a.events_analyzed)} events from ${a.streams.length} systems, analysed in ${fmtNum(a.duration_ms, 1)} ms` : 'loading…'}</p>
            </div>
            <span className="spacer" />
            <div className="seg" role="group" aria-label="Range">
              {[30, 60, 180, 1440].map((n) => (
                <button key={n} aria-pressed={params.minutes === n} onClick={() => setParams({ ...params, minutes: n })}>{n < 60 ? `${n}m` : `${n / 60}h`}</button>
              ))}
            </div>
            <div className="seg" role="group" aria-label="View">
              <button aria-pressed={view === 'chart'} onClick={() => setView('chart')}>Chart</button>
              <button aria-pressed={view === 'table'} onClick={() => setView('table')}>Table</button>
            </div>
          </div>
          <div className="card-b">
            <div className="row" style={{ marginBottom: 10 }}>
              <label className="sub">Sliding window</label>
              <select className="input" value={params.window} onChange={(e) => setParams({ ...params, window: e.target.value })}>
                {['2m', '5m', '10m', '15m'].map((w) => <option key={w}>{w}</option>)}
              </select>
              <label className="sub">Threshold</label>
              <input className="input" type="number" min={1} style={{ width: 72 }} value={params.threshold}
                onChange={(e) => setParams({ ...params, threshold: Math.max(1, Number(e.target.value) || 1) })} />
              <span className="spacer" />
              <button className="btn sm ghost" onClick={reloadAnomalies}>Refresh</button>
            </div>
            <div ref={ref}>
              {anomalies.error && <div className="err">{anomalies.error}</div>}
              {a && a.events_analyzed === 0 && (
                <div className="empty">
                  No events in this time range.<br /><br />
                  {canLab ? <button className="btn primary" onClick={() => onGo("lab")}>Open the Forensics Lab and run the attack simulation</button> : <span>Try a wider range above.</span>}
                </div>
              )}
              {a && a.events_analyzed > 0 && (view === 'chart' ? <SpikeChart data={a} width={width} /> : <SeriesTable data={a} />)}
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-h"><span className="ic"><Lightbulb size={16} /></span><div><h2>Root-cause hints</h2><p>What was happening when each attack started: deployments, maintenance and active sessions</p></div></div>
          <div className="card-b">
            {!a || a.correlations.length === 0 ? <div className="empty">No incident overlaps an operational window.</div> : (
              <div style={{ maxHeight: 330, overflow: 'auto' }}>
                {a.correlations.map((c, i) => (
                  <div className="hint" key={i}>
                    <span className={`badge plain ${c.context.kind === 'deploy' ? 'st-neutral' : 'st-neutral'}`} style={{ textTransform: 'none' }}>{c.context.kind}</span>
                    <b style={{ fontSize: 13 }}>{c.incident}</b>
                    <span />
                    <span className="sub">{c.hint}. Overlap {fmtTime(c.overlap_from, false)}–{fmtTime(c.overlap_to, false)}.</span>
                  </div>
                ))}
              </div>
            )}
            {a && a.incident_windows.length > 0 && (
              <p className="sub" style={{ marginTop: 12 }}>
                {a.incidents.length} incidents collapse into {a.incident_windows.length} attack period(s):{' '}
                {a.incident_windows.map((w) => `${fmtTime(w.start, false)}–${fmtTime(w.end, false)}`).join(', ')}
              </p>
            )}
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-h"><span className="ic"><ShieldAlert size={16} /></span><div><h2>Detected incidents</h2><p>Most serious first. Each alert includes the exact log records behind it.</p></div></div>
          <div className="card-b">
            {!a || a.incidents.length === 0 ? <div className="empty">No incidents in the last {params.minutes >= 60 ? `${params.minutes / 60} h` : `${params.minutes} min`}.{params.minutes < 1440 && <><br /><button className="btn sm" style={{ marginTop: 10 }} onClick={() => setParams({ ...params, minutes: 1440 })}>Search the last 24 h</button></>}</div> : (
              <div className="incidents">{a.incidents.map((i) => <IncidentCard key={i.id} inc={i} />)}</div>
            )}
          </div>
        </div>

        <div className="card">
          <div className="card-h"><span className="ic"><DoorClosed size={16} /></span><div><h2>Security gate</h2><p>Forged, replayed or unauthorised requests that were refused</p></div></div>
          <div className="card-b">
            {m && Object.keys(m.rejected_by_code).length > 0 ? (
              <div className="tscroll"><table className="t" style={{ marginBottom: 12 }}>
                <tbody>
                  {Object.entries(m.rejected_by_code).sort((x, y) => y[1] - x[1]).map(([code, n]) => (
                    <tr key={code}><td>{gate(code)}</td><td className="num"><b>{n}</b></td></tr>
                  ))}
                </tbody>
              </table></div>
            ) : <div className="empty">Nothing has been blocked yet.</div>}
            {m && m.recent_rejections.length > 0 && (
              <>
                <h3 style={{ margin: '4px 0 6px' }}>Most recent</h3>
                <div style={{ maxHeight: 260, overflow: 'auto' }}>
                  {m.recent_rejections.slice(0, 12).map((r, i) => (
                    <div key={i} className="row" style={{ padding: '5px 0', borderBottom: '1px solid var(--border)', fontSize: 12.5, flexWrap: 'nowrap' }}>
                      <span className="status-code" style={{ color: r.status === 403 ? 'var(--serious)' : 'var(--critical)' }}>{r.status}</span>
                      <span style={{ minWidth: 200 }}>{gate(r.code)}</span>
                      <span className="sub" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: 1 }}>{r.key_id || 'unknown'} · {r.remote_ip}</span>
                      <span className="sub">{ago(r.at)}</span>
                    </div>
                  ))}
                </div>
              </>
            )}
            
          </div>
        </div>
      </div>
    </>
  )
}

export const loadAnomalies = (p: { minutes: number; window: string; threshold: number }) =>
  api.anomalies({ minutes: p.minutes, window: p.window, bucket: p.minutes > 300 ? '10m' : '1m', threshold: p.threshold })

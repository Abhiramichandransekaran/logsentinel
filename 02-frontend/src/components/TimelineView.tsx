import { useMemo, useState } from 'react'
import { GitBranch } from 'lucide-react'
import { api, type Anomalies } from '../lib/api'
import { usePoll } from '../lib/hooks'
import { fmtNum, fmtTime, str, streamColor } from '../lib/util'

export function TimelineView({ streams, anomalies }: { streams: string[]; anomalies: Anomalies | null }) {
  const [minutes, setMinutes] = useState(180)
  const [onlyFlagged, setOnlyFlagged] = useState(false)
  const tl = usePoll(() => api.timeline(minutes, 600), 10000, [minutes])
  const flagged = useMemo(() => {
    const m = new Map<string, string>()
    anomalies?.incidents.forEach((i) => i.evidence.forEach((r) => m.set(`${r.stream_id}:${r.seq_no}`, i.title)))
    return m
  }, [anomalies])
  const evs = (tl.data?.events ?? []).filter((e) => !onlyFlagged || flagged.has(`${e.stream_id}:${e.seq_no}`)).slice().reverse()

  return (
    <div className="card">
      <div className="card-h">
        <span className="ic"><GitBranch size={16} /></span><div>
          <h2>Incident timeline</h2>
          <p>{tl.data ? `${fmtNum(tl.data.merged_total)} events from ${tl.data.streams.length} systems, newest first.` : 'loading…'}</p>
        </div>
        <span className="spacer" />
        <label className="row sub" style={{ gap: 6 }}><input type="checkbox" checked={onlyFlagged} onChange={(e) => setOnlyFlagged(e.target.checked)} /> Incident evidence only</label>
        <div className="seg" role="group">
          {[30, 60, 180].map((n) => <button key={n} aria-pressed={minutes === n} onClick={() => setMinutes(n)}>{n < 60 ? `${n}m` : `${n / 60}h`}</button>)}
        </div>
      </div>
      <div className="card-b">
        <div className="legend">
          {streams.map((s) => <span key={s}><i style={{ background: streamColor(streams, s) }} />{s}</span>)}
        </div>
        {tl.error && <div className="err">{tl.error}</div>}
        {evs.length === 0 ? <div className="empty">No events in range.</div> : (
          <div className="tl" style={{ maxHeight: 640, overflow: 'auto' }}>
            {evs.map((e) => {
              const k = `${e.stream_id}:${e.seq_no}`
              const why = flagged.get(k)
              return (
                <div key={k} className={`tl-item ${why ? 'flag' : ''}`} style={{ ['--dot' as string]: streamColor(streams, e.stream_id) }}>
                  <span className="mono sub">{fmtTime(e.occurred_at)}</span>
                  <span className="mono" style={{ fontSize: 12 }}>{e.stream_id}#{e.seq_no}</span>
                  <span>
                    <b>{e.actor}</b> <span className="mono what">{e.action}</span>{' '}
                    <span className="sub">{[str(e.payload.outcome), str(e.payload.source_ip), str(e.payload.table), str(e.payload.role), str(e.payload.service)].filter(Boolean).join(' · ')}</span>
                    {why && <span className="badge st-critical" style={{ marginLeft: 8 }}>{why}</span>}
                  </span>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}

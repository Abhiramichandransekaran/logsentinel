import { useMemo, useRef, useState } from 'react'
import type { Anomalies, Point, Window } from '../lib/api'
import { fmtTime } from '../lib/util'

// Failed logins per bucket (bars) + failures in the trailing window (line,
// computed server-side with a rolling sum; the per-window peak comes from the
// monotonic-deque Sliding Window Maximum). One count axis: both are counts.
// Context windows (deploy / maintenance / token) are shaded bands so spikes can
// be read against what was happening operationally.

const H = 260
const M = { t: 14, r: 12, b: 26, l: 36 }

const bandFill: Record<string, string> = {
  deploy: 'var(--band-deploy)',
  maintenance: 'var(--band-maint)',
  token: 'var(--band-token)',
}

export function SpikeChart({ data, width }: { data: Anomalies; width: number }) {
  const [hover, setHover] = useState<number | null>(null)
  const ref = useRef<SVGSVGElement>(null)
  const s = data.series
  const W = Math.max(320, width)
  const iw = W - M.l - M.r
  const ih = H - M.t - M.b
  const t0 = new Date(data.from).getTime()
  const t1 = new Date(data.to).getTime()
  const x = (t: number) => M.l + ((t - t0) / (t1 - t0)) * iw
  const yMax = useMemo(() => niceMax(Math.max(data.params.fail_threshold + 2, ...s.map((p) => Math.max(p.failed, p.window_sum)))), [s, data.params.fail_threshold])
  const y = (v: number) => M.t + ih - (v / yMax) * ih
  const bucketW = s.length > 1 ? x(new Date(s[1].t).getTime()) - x(new Date(s[0].t).getTime()) : iw
  const barW = Math.max(1, bucketW - 2) // 2px surface gap between adjacent bars

  const ticks = useMemo(() => yTicks(yMax), [yMax])
  const xticks = useMemo(() => {
    const n = Math.max(2, Math.floor(iw / 90))
    return Array.from({ length: n + 1 }, (_, i) => t0 + ((t1 - t0) * i) / n)
  }, [iw, t0, t1])

  const line = s.map((p, i) => `${i ? 'L' : 'M'}${x(new Date(p.t).getTime()) + bucketW / 2},${y(p.window_sum)}`).join('')
  const bands = data.context_windows.filter((w) => bandFill[w.kind])

  function onMove(ev: React.MouseEvent) {
    const r = ref.current!.getBoundingClientRect()
    const px = ((ev.clientX - r.left) / r.width) * W
    const i = Math.floor(((px - M.l) / iw) * s.length)
    setHover(i >= 0 && i < s.length ? i : null)
  }

  const hp: Point | null = hover != null ? s[hover] : null
  const hx = hp ? x(new Date(hp.t).getTime()) + bucketW / 2 : 0
  const activeBands: Window[] = hp ? data.context_windows.filter((w) => new Date(w.start) <= new Date(hp.t) && new Date(hp.t) <= new Date(w.end)) : []

  return (
    <div className="chart">
      <div className="legend" aria-hidden="true">
        <span><i style={{ background: 'var(--s1)' }} />Failed logins / {data.params.bucket}</span>
        <span><i style={{ background: 'var(--critical)' }} />Bucket inside a spike</span>
        <span><i className="line" style={{ background: 'var(--s2)' }} />Failures in trailing {data.params.window}</span>
        <span><i className="dash" />Threshold ({data.params.fail_threshold})</span>
        <span><i style={{ background: 'var(--band-deploy)' }} />Deploy</span>
        <span><i style={{ background: 'var(--band-maint)' }} />Maintenance</span>
        <span><i style={{ background: 'var(--band-token)' }} />Token lifetime</span>
      </div>
      <svg ref={ref} viewBox={`0 0 ${W} ${H}`} height={H} role="img" aria-label={`Failed logins per ${data.params.bucket}; ${data.spikes.length} spike window(s)`}
        onMouseMove={onMove} onMouseLeave={() => setHover(null)}>
        {bands.map((w, i) => (
          <rect key={i} x={x(Math.max(t0, new Date(w.start).getTime()))} y={M.t} height={ih}
            width={Math.max(2, x(Math.min(t1, new Date(w.end).getTime())) - x(Math.max(t0, new Date(w.start).getTime())))} fill={bandFill[w.kind]} />
        ))}
        <g className="axis">
          {ticks.map((v) => (
            <g key={v}>
              <line x1={M.l} x2={W - M.r} y1={y(v)} y2={y(v)} stroke="var(--grid)" />
              <text x={M.l - 8} y={y(v) + 4} textAnchor="end">{v}</text>
            </g>
          ))}
          {xticks.map((t, i) => (
            <text key={i} x={x(t)} y={H - 6} textAnchor={i === 0 ? 'start' : i === xticks.length - 1 ? 'end' : 'middle'}>{fmtTime(new Date(t).toISOString(), false)}</text>
          ))}
        </g>
        {s.map((p, i) => p.failed > 0 && (
          <path key={i} d={roundedTop(x(new Date(p.t).getTime()) + 1, y(p.failed), barW, y(0) - y(p.failed))}
            fill={p.spike ? 'var(--critical)' : 'var(--s1)'} opacity={hover == null || hover === i ? 1 : 0.55} />
        ))}
        <line x1={M.l} x2={W - M.r} y1={y(data.params.fail_threshold)} y2={y(data.params.fail_threshold)} stroke="var(--text-3)" strokeDasharray="5 4" strokeWidth={1.5} />
        <path d={line} fill="none" stroke="var(--s2)" strokeWidth={2} strokeLinejoin="round" />
        {hp && (
          <g>
            <line x1={hx} x2={hx} y1={M.t} y2={M.t + ih} stroke="var(--text-3)" strokeWidth={1} />
            <circle cx={hx} cy={y(hp.window_sum)} r={4.5} fill="var(--s2)" stroke="var(--surface-1)" strokeWidth={2} />
          </g>
        )}
        <line x1={M.l} x2={W - M.r} y1={y(0)} y2={y(0)} stroke="var(--border-strong)" />
      </svg>
      {hp && (
        <div className="tooltip" style={{ left: `min(calc(${(hx / W) * 100}% + 12px), calc(100% - 200px))`, top: 34 }}>
          <div className="tt-h">{fmtTime(hp.t, false)} – {fmtTime(new Date(new Date(hp.t).getTime() + bucketMs(data)).toISOString(), false)}</div>
          <div className="tt-r">Failed logins <b>{hp.failed}</b></div>
          <div className="tt-r">All events <b>{hp.total}</b></div>
          <div className="tt-r">Trailing {data.params.window} <b>{hp.window_sum}</b></div>
          <div className="tt-r">Peak bucket in window <b>{hp.window_peak}</b></div>
          {hp.spike && <div style={{ marginTop: 5 }}><span className="badge st-critical">spike ≥ {data.params.fail_threshold}</span></div>}
          {activeBands.map((b, i) => <div key={i} className="tt-r" style={{ marginTop: 3 }}>{b.kind}<b>{b.label}</b></div>)}
        </div>
      )}
    </div>
  )
}

function bucketMs(d: Anomalies) {
  return d.series.length > 1 ? new Date(d.series[1].t).getTime() - new Date(d.series[0].t).getTime() : 60000
}

// 4px rounded data-end, square at the baseline.
function roundedTop(x: number, y: number, w: number, h: number) {
  const r = Math.min(4, w / 2, h)
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`
}

function niceMax(v: number) {
  if (v <= 5) return 5
  const p = Math.pow(10, Math.floor(Math.log10(v)))
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p
  return 10 * p
}

function yTicks(max: number) {
  const step = max / 5
  return Array.from({ length: 6 }, (_, i) => Math.round(i * step * 10) / 10)
}

/** Accessible table view of the same series. */
export function SeriesTable({ data }: { data: Anomalies }) {
  const rows = data.series.filter((p) => p.total > 0)
  return (
    <div className="table-wrap" style={{ maxHeight: 280 }}>
      <table className="t">
        <thead><tr><th>Bucket</th><th className="num">Events</th><th className="num">Failed</th><th className="num">Trailing {data.params.window}</th><th className="num">Window peak</th><th>State</th></tr></thead>
        <tbody>
          {rows.map((p) => (
            <tr key={p.t}><td>{fmtTime(p.t, false)}</td><td className="num">{p.total}</td><td className="num">{p.failed}</td><td className="num">{p.window_sum}</td><td className="num">{p.window_peak}</td>
              <td>{p.spike ? <span className="badge st-critical">spike</span> : <span className="sub">normal</span>}</td></tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

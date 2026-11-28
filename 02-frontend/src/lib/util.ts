import type { EventRow } from './api'

export const GENESIS = '0'.repeat(64)

// Must match canon.Time on the server: UTC, fixed microseconds.
// JS Dates only carry milliseconds, so we take the fraction from the ISO string the API returns.
export function canonTime(iso: string): string {
  const m = iso.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$/)
  if (!m) return iso
  if (m[3] !== 'Z') {
    // normalise offset to UTC (rare: the API always returns Z)
    const d = new Date(iso)
    const frac = (m[2] ?? '').padEnd(6, '0').slice(0, 6)
    return d.toISOString().slice(0, 19) + '.' + frac + 'Z'
  }
  return `${m[1]}.${(m[2] ?? '').padEnd(6, '0').slice(0, 6)}Z`
}

/** Independently recompute an entry hash in the browser (WebCrypto). */
export async function recomputeHash(e: EventRow): Promise<string> {
  const pre = [e.prev_hash, e.stream_id, e.event_id, canonTime(e.occurred_at), e.actor, e.action, e.severity, e.payload_canonical].join('|')
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(pre))
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

export const short = (h: string, n = 10) => (h ? `${h.slice(0, n)}…` : '')

export function fmtTime(iso: string, withSeconds = true): string {
  const d = new Date(iso)
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', ...(withSeconds ? { second: '2-digit' } : {}), hour12: false })
}

export function fmtNum(n: number, digits = 0): string {
  return n.toLocaleString(undefined, { maximumFractionDigits: digits, minimumFractionDigits: digits })
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`
  return `${(n / 1024 / 1024).toFixed(2)} MiB`
}

export function ago(iso: string): string {
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000)
  if (s < 60) return `${Math.round(s)}s ago`
  if (s < 3600) return `${Math.round(s / 60)}m ago`
  return `${Math.round(s / 3600)}h ago`
}

export const str = (v: unknown) => (typeof v === 'string' ? v : v == null ? '' : String(v))

// Stream identity colours: fixed categorical order, assigned by sorted stream
// name so a stream keeps its colour no matter which filters are applied.
const SLOTS = ['var(--s1)', 'var(--s2)', 'var(--s3)', 'var(--s4)', 'var(--s5)', 'var(--s6)', 'var(--s7)', 'var(--s8)']
export function streamColor(all: string[], id: string): string {
  const i = [...all].sort().indexOf(id)
  return i < 0 || i >= SLOTS.length ? 'var(--text-3)' : SLOTS[i]
}

export const SEV_ORDER = ['debug', 'info', 'low', 'medium', 'high', 'critical']

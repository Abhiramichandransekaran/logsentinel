import { useId } from 'react'

/** LogSentinel mark: a shield whose interior is three chained blocks. */
export function Logo({ size = 30 }: { size?: number }) {
  const gid = 'lsg' + useId().replace(/:/g, '')
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" aria-hidden="true" style={{ flex: 'none' }}>
      <defs>
        <linearGradient id={gid} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#7c8cff" />
          <stop offset="1" stopColor="#36d1dc" />
        </linearGradient>
      </defs>
      <path d="M20 2.5 5 8v11.2c0 9.3 6.3 16.4 15 18.3 8.7-1.9 15-9 15-18.3V8z" fill={`url(#${gid})`} />
      <g fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
        <rect x="11.5" y="12" width="6" height="6" rx="1.6" />
        <rect x="22.5" y="12" width="6" height="6" rx="1.6" />
        <rect x="17" y="22.5" width="6" height="6" rx="1.6" />
        <path d="M17.5 15h5M15.5 18.5l2.5 4M24.5 18.5l-2.5 4" />
      </g>
    </svg>
  )
}

export function Wordmark() {
  return <span className="word">Log<span>Sentinel</span></span>
}

export const initials = (name: string) =>
  name.split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((p) => p[0]!.toUpperCase()).join('') || '?'

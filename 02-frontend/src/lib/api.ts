// Typed client for the LogSentinel API.
// People sign in with username + password; the server sets an HttpOnly,
// SameSite=Strict session cookie that JavaScript cannot read. Every request
// also sends X-LS-CSRF, a header a cross-site form cannot add. Machines (or
// power users) may instead present an API key as a bearer token.

const KEY = 'ls.apikey'

export const apiKey = {
  get: (): string => sessionStorage.getItem(KEY) ?? '',
  set: (t: string) => sessionStorage.setItem(KEY, t),
  clear: () => sessionStorage.removeItem(KEY),
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message)
  }
}

async function req<T>(method: string, path: string, body?: unknown): Promise<T> {
  const k = apiKey.get()
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers: { 'X-LS-CSRF': '1', ...(k ? { Authorization: `Bearer ${k}` } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  })
  const text = await res.text()
  const data = text ? JSON.parse(text) : {}
  if (!res.ok) throw new ApiError(res.status, data?.error?.code ?? 'http_error', data?.error?.message ?? res.statusText)
  return data as T
}

// ---- types (mirror the Go structs) -------------------------------------------

export interface Me { username: string; display_name: string; role: string; scopes: string[]; method: string; last_login_at?: string | null }
export interface DemoAccount { username: string; password: string; display_name: string; role: string; blurb: string }
export interface Meta { name: string; version: string; lab_enabled: boolean; skew_seconds: number; hash_formula: string; signature: string; demo_accounts: DemoAccount[] }
export interface UserRow { username: string; display_name: string; role: string; disabled: boolean; created_by: string; created_at: string; last_login_at: string | null; active_sessions: number }
export interface ApiKeyInfo { id: string; scopes: string[]; bearer: boolean }

export interface Rejection { at: string; code: string; status: number; key_id?: string; remote_ip: string; path: string; message: string }
export interface Stats {
  totals: { streams: number; events: number; idempotency_keys: number }
  metrics: {
    uptime_seconds: number; ingest_batches: number; events_accepted: number; events_duplicate: number
    idempotent_replays: number; rejected_total: number; rejected_by_code: Record<string, number>
    ingest_latency_p50_ms: number; ingest_latency_p95_ms: number; ingest_latency_p99_ms: number
    recent_rejections: Rejection[]; live_nonces: number
  }
}

export interface SegmentInfo { file: string; base_seq: number; records: number; bytes: number; sealed: boolean; index_entries: number }
export interface StreamInfo { stream_id: string; head_seq: number; head_hash: string; created_at: string; updated_at: string; segment_head_seq: number; segments: SegmentInfo[] }

export interface EventRow {
  stream_id: string; seq_no: number; event_id: string; occurred_at: string; ingested_at: string
  actor: string; action: string; severity: string; payload: Record<string, unknown>; payload_canonical: string
  prev_hash: string; entry_hash: string
}

export interface Break { seq_no: number; event_id?: string; kind: string; reason: string }
export interface LinkStatus { seq_no: number; entry_hash: string; prev_hash: string; status: 'ok' | 'broken' | 'untrusted' }
export interface SourceReport { source: string; valid: boolean; verified_count: number; scanned_count: number; first_broken?: Break; trail: LinkStatus[]; duration_ms: number }
export interface VerifyReport {
  stream_id: string; valid: boolean; verified_count: number; first_broken_seq: number | null; first_broken?: Break
  head_seq: number; head_hash: string; database: SourceReport; segments: SourceReport
  cross_check: { compared: number; first_divergence_seq: number | null }
  segment_files: SegmentInfo[]; duration_ms: number; verified_at: string
}

export interface Ref { stream_id: string; seq_no: number; event_id: string; action: string; actor: string; source_ip?: string; occurred_at: string }
export interface Incident {
  id: string; rule: string; severity: string; title: string; summary: string; actor?: string; source_ips?: string[]
  start: string; end: string; count: number; peak: number; technique: string; evidence: Ref[]
}
export interface Point { t: string; total: number; failed: number; window_sum: number; window_peak: number; spike: boolean }
export interface Window { kind: string; label: string; start: string; end: string; open?: boolean }
export interface Correlation { incident_id: string; incident: string; context: Window; overlap_from: string; overlap_to: string; hint: string }
export interface Anomalies {
  from: string; to: string; events_analyzed: number; streams: string[]
  params: { window: string; bucket: string; fail_threshold: number; ip_window: string; ip_distinct: number; escalation_window: string }
  series: Point[]; spikes: Window[]; incidents: Incident[]; incident_windows: Window[]; context_windows: Window[]
  correlations: Correlation[]; duration_ms: number
}
export interface Timeline { streams: string[]; merged_total: number; events: EventRow[]; algorithm: string; duration_ms: number }

export interface Step { label: string; request: string; expect: string; status: number; code?: string; ok: boolean; detail?: string; ms: number }
export interface ScenarioResult { name: string; title: string; defends: string; stream_id: string; passed: boolean; steps: Step[]; summary?: Record<string, unknown>; duration_ms: number }
export interface TamperResult { mode: string; seq_no: number; before: string; after: string; where: string }

// ---- endpoints -----------------------------------------------------------------

export const api = {
  meta: () => req<Meta>('GET', '/v1/meta'),
  me: () => req<Me>('GET', '/v1/auth/me'),
  login: (username: string, password: string) => req<Me>('POST', '/v1/auth/login', { username, password }),
  logout: () => req<{ ok: boolean }>('POST', '/v1/auth/logout'),
  users: () => req<{ users: UserRow[]; api_keys: ApiKeyInfo[] }>('GET', '/v1/admin/users'),
  createUser: (u: { username: string; display_name: string; role: string; password: string }) => req<UserRow>('POST', '/v1/admin/users', u),
  setDisabled: (username: string, disabled: boolean) => req<unknown>('POST', `/v1/admin/users/${encodeURIComponent(username)}/status`, { disabled }),
  stats: () => req<Stats>('GET', '/v1/stats'),
  streams: () => req<{ streams: StreamInfo[] }>('GET', '/v1/streams').then((r) => r.streams),
  events: (stream = '', limit = 150) =>
    req<{ events: EventRow[] }>('GET', `/v1/events?limit=${limit}${stream ? `&stream_id=${encodeURIComponent(stream)}` : ''}`).then((r) => r.events),
  verify: (stream: string) => req<VerifyReport>('GET', `/v1/forensics/verify?stream_id=${encodeURIComponent(stream)}&trail=48`),
  anomalies: (q: { minutes: number; window: string; bucket: string; threshold: number; streams?: string[] }) =>
    req<Anomalies>('GET', `/v1/forensics/anomalies?minutes=${q.minutes}&window=${q.window}&bucket=${q.bucket}&threshold=${q.threshold}${q.streams?.length ? `&streams=${q.streams.join(',')}` : ''}`),
  timeline: (minutes: number, limit = 400) => req<Timeline>('GET', `/v1/forensics/timeline?minutes=${minutes}&limit=${limit}`),
  scenario: (name: string, fresh = false, stream_id?: string) => req<ScenarioResult>('POST', '/v1/lab/scenario', { name, fresh, stream_id }),
  tamper: (stream_id: string, mode: string, seq_no?: number) =>
    req<{ tamper: TamperResult; verify: VerifyReport }>('POST', '/v1/lab/tamper', { stream_id, mode, seq_no }),
  reset: (body: { stream_id?: string; all_demo?: boolean }) => req<{ reset: string[] }>('POST', '/v1/lab/reset', body),
}

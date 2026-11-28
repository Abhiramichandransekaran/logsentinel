import { useState } from 'react'
import { Crosshair, FileWarning, Link2, ListChecks, Zap } from 'lucide-react'
import { api, type ScenarioResult, type StreamInfo, type TamperResult, type VerifyReport } from '../lib/api'
import { fmtNum } from '../lib/util'
import { VerifyView } from './Integrity'

const SCENARIOS: { name: string; title: string; text: string; group: 'gate' | 'data' }[] = [
  { name: 'duplicate_retry', title: 'Duplicate retry', group: 'data', text: 'Client times out and retries with the same Idempotency-Key, then re-sends the events under a new key. Nothing is stored twice.' },
  { name: 'idempotency_conflict', title: 'Key reuse, different body', group: 'data', text: 'An Idempotency-Key cannot be recycled to smuggle in a different payload (422).' },
  { name: 'replay_attack', title: 'Replay a captured request', group: 'gate', text: 'An attacker captures a genuine request and sends it again. LogSentinel recognises the copy and refuses it.' },
  { name: 'stale_timestamp', title: 'Stale / future timestamp', group: 'gate', text: 'Requests dated 10 minutes in the past or future are refused, so old requests cannot be reused.' },
  { name: 'invalid_signature', title: 'Forged signature', group: 'gate', text: 'A request signed with a guessed secret key is refused.' },
  { name: 'body_tamper', title: 'Body altered in transit', group: 'gate', text: 'Someone intercepts a request and downgrades "critical" to "info". The tampered request is refused.' },
  { name: 'scope_violation', title: 'Credential scope abuse', group: 'gate', text: 'Credentials try to do more than they are allowed to: read with a write-only key, or write with a read-only key.' },
  { name: 'concurrent_burst', title: 'Concurrent burst', group: 'data', text: '200 requests arrive at once, some of them duplicates. Every event is stored exactly once and the chain stays intact.' },
]

const MODES = [
  { id: 'db_actor', title: 'Rewrite the actor in PostgreSQL', text: 'UPDATE events SET actor = \'mallory\': an insider covering their tracks.' },
  { id: 'db_payload', title: 'Edit the JSONB payload', text: 'Flip outcome to "success" in the searchable copy only.' },
  { id: 'db_delete', title: 'Delete a row', text: 'DELETE one event from the ledger.' },
  { id: 'segment', title: 'Edit the segment file on disk', text: 'Change a single character in the sealed backup copy on disk.' },
]

export function Lab({ streams, onChanged }: { streams: StreamInfo[]; onChanged: () => void }) {
  const [running, setRunning] = useState<string | null>(null)
  const [results, setResults] = useState<Record<string, ScenarioResult>>({})
  const [last, setLast] = useState<ScenarioResult | null>(null)
  const [err, setErr] = useState<string | null>(null)

  const demo = streams.filter((s) => s.stream_id.startsWith('demo-'))
  const [tStream, setTStream] = useState('')
  const [tSeq, setTSeq] = useState('')
  const [mode, setMode] = useState('db_actor')
  const [tamper, setTamper] = useState<{ tamper: TamperResult; verify: VerifyReport } | null>(null)
  const tStreamEff = tStream || demo.find((s) => s.stream_id === 'demo-auth')?.stream_id || demo[0]?.stream_id || ''

  async function run(name: string, fresh = false) {
    setRunning(name)
    setErr(null)
    try {
      const r = await api.scenario(name, fresh)
      setResults((x) => ({ ...x, [name]: r }))
      setLast(r)
      onChanged()
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setRunning(null)
    }
  }

  async function doTamper() {
    setRunning('tamper')
    setErr(null)
    try {
      const r = await api.tamper(tStreamEff, mode, tSeq ? Number(tSeq) : undefined)
      setTamper(r)
      onChanged()
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setRunning(null)
    }
  }

  async function reset(all: boolean) {
    if (!confirm(all ? 'Delete ALL demo- streams (Postgres rows + segment files)? Non-demo streams are never touched.' : `Delete stream ${tStreamEff}?`)) return
    setRunning('reset')
    try {
      await api.reset(all ? { all_demo: true } : { stream_id: tStreamEff })
      setTamper(null)
      setResults({})
      setLast(null)
      onChanged()
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setRunning(null)
    }
  }

  const sim = results['attack_simulation']

  return (
    <>
      {err && <div className="card card-b err" style={{ paddingTop: 14 }}>{err}</div>}

      <div className="card">
        <div className="card-h">
          <span className="ic"><Crosshair size={16} /></span><div>
            <h2>1 · Seed an attack</h2>
            <p>A simulated agent signs and ships ~180 events across demo-auth, demo-iam, demo-data and demo-ops. Hidden in normal traffic: a brute force that succeeds, privilege escalation followed by a data export, a hijacked session token and a password spray.</p>
          </div>
          <span className="spacer" />
          <button className="btn primary" disabled={!!running} onClick={() => run('attack_simulation', true)}>
            {running === 'attack_simulation' ? <span className="spin" /> : null} Run attack simulation
          </button>
        </div>
        {sim && (
          <div className="card-b">
            <span className={`badge ${sim.passed ? 'st-good' : 'st-critical'}`}>{sim.passed ? 'ingested' : 'failed'}</span>{' '}
            <span className="sub">{fmtNum(Number(sim.summary?.events ?? 0))} events in {sim.steps.length} signed batches, {fmtNum(sim.duration_ms)} ms. Open Overview to see the detections.</span>
          </div>
        )}
      </div>

      <div className="grid-2e">
        <div className="card">
          <div className="card-h"><span className="ic"><Zap size={16} /></span><div><h2>2 · Attack the API</h2><p>Each scenario sends real attack requests to this server and shows how it responded.</p></div></div>
          <div className="card-b">
            <div className="scen-grid">
              {SCENARIOS.map((s) => {
                const r = results[s.name]
                return (
                  <div className="scen" key={s.name}>
                    <div className="row" style={{ justifyContent: 'space-between' }}>
                      <b>{s.title}</b>
                      <span className="badge st-neutral plain">{s.group === 'gate' ? 'auth gate' : 'idempotency'}</span>
                    </div>
                    <p>{s.text}</p>
                    <div className="foot">
                      {r ? <span className={`badge ${r.passed ? 'st-good' : 'st-critical'}`}>{r.passed ? 'defended' : 'FAILED'}</span> : <span />}
                      <button className="btn sm" disabled={!!running} onClick={() => run(s.name)}>{running === s.name ? <span className="spin" /> : null} Run</button>
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-h"><span className="ic"><ListChecks size={16} /></span><div><h2>{last ? last.title : "Scenario result"}</h2><p>{last ? last.defends : 'Run a scenario to see each request and the server\'s response.'}</p></div>
            {last && <><span className="spacer" /><span className={`badge ${last.passed ? 'st-good' : 'st-critical'}`}>{last.passed ? 'all checks passed' : 'check failed'}</span></>}</div>
          <div className="card-b">
            {!last ? <div className="empty">Results appear here.</div> : (
              <div className="steps">
                {last.steps.map((s, i) => (
                  <div className="stepr" key={i}>
                    <span className={`ic ${s.ok ? 'ok' : 'no'}`} aria-label={s.ok ? 'as expected' : 'unexpected'}>{s.ok ? '✓' : '✗'}</span>
                    <div><b style={{ fontSize: 13 }}>{s.label}</b><div className="rq">{s.request}</div></div>
                    <div style={{ textAlign: 'right' }}>
                      <span className="status-code" style={{ color: s.status >= 400 ? 'var(--critical)' : 'var(--good)' }}>{s.status || '—'}</span>
                      {s.code && <div className="rq">{s.code}</div>}
                    </div>
                    <div className="dt">Expected: {s.expect}{s.detail ? ` · ${s.detail}` : ''}{s.ms ? ` · ${fmtNum(s.ms, 1)} ms` : ''}</div>
                  </div>
                ))}
                {last.summary && last.name === 'concurrent_burst' && (
                  <div className="src-cards" style={{ marginTop: 6 }}>
                    <div className="src"><div className="k">Throughput</div><div className="v">{fmtNum(Number(last.summary.events_per_sec))} <span className="sub">events/s</span></div></div>
                    <div className="src"><div className="k">Client latency p50 / p95</div><div className="v">{fmtNum(Number(last.summary.p50_ms), 0)} / {fmtNum(Number(last.summary.p95_ms), 0)} <span className="sub">ms</span></div></div>
                    <div className="src"><div className="k">Idempotent replays</div><div className="v">{String(last.summary.idempotent_replays)}</div></div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="grid-2" style={{ gridTemplateColumns: 'minmax(300px, 420px) minmax(0, 1fr)' }}>
        <div className="card">
          <div className="card-h"><span className="ic"><FileWarning size={16} /></span><div><h2>3 · Tamper with stored logs</h2><p>Simulates an attacker with direct database or disk access. Allowed on demo- streams only.</p></div></div>
          <div className="card-b" style={{ display: 'grid', gap: 12 }}>
            {demo.length === 0 ? <div className="empty">Run the attack simulation first.</div> : (
              <>
                <div className="row">
                  <select className="input" value={tStreamEff} onChange={(e) => setTStream(e.target.value)} style={{ flex: 1 }}>
                    {demo.map((s) => <option key={s.stream_id} value={s.stream_id}>{s.stream_id} ({s.head_seq} records)</option>)}
                  </select>
                  <input className="input" style={{ width: 110 }} placeholder="seq (mid)" inputMode="numeric" value={tSeq} onChange={(e) => setTSeq(e.target.value.replace(/\D/g, ''))} />
                </div>
                <div className="modes" role="radiogroup">
                  {MODES.map((m) => (
                    <label className="mode" key={m.id}>
                      <input type="radio" name="mode" checked={mode === m.id} onChange={() => setMode(m.id)} />
                      <b>{m.title}</b><span>{m.text}</span>
                    </label>
                  ))}
                </div>
                <div className="row">
                  <button className="btn danger" disabled={!!running} onClick={doTamper}>{running === 'tamper' ? <span className="spin" /> : null} Tamper and verify</button>
                  <span className="spacer" />
                  <button className="btn sm ghost" disabled={!!running} onClick={() => reset(false)}>Reset stream</button>
                  <button className="btn sm ghost" disabled={!!running} onClick={() => reset(true)}>Reset all demo</button>
                </div>
              </>
            )}
          </div>
        </div>
        <div className="card">
          <div className="card-h"><span className="ic"><Link2 size={16} /></span><div><h2>Verification after tampering</h2><p>The verifier runs automatically after each tamper</p></div></div>
          <div className="card-b" style={{ display: 'grid', gap: 14 }}>
            {!tamper ? <div className="empty">Pick a mode and press "Tamper and verify".</div> : (
              <>
                <div className="diff">
                  <span className="sub">Where</span><span>{tamper.tamper.where} · seq {tamper.tamper.seq_no}</span>
                  <span className="sub">Before</span><span className="del">{tamper.tamper.before}</span>
                  <span className="sub">After</span><span className="add">{tamper.tamper.after}</span>
                </div>
                <VerifyView rep={tamper.verify} />
              </>
            )}
          </div>
        </div>
      </div>
    </>
  )
}

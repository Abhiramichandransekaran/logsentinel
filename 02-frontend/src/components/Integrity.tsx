import { useEffect, useState } from 'react'
import { Database, ShieldCheck } from 'lucide-react'
import { api, type LinkStatus, type StreamInfo, type VerifyReport } from '../lib/api'
import { ago, fmtBytes, fmtNum, short } from '../lib/util'

export function ChainViz({ trail }: { trail: LinkStatus[] }) {
  if (trail.length === 0) return <div className="sub">No records.</div>
  return (
    <div className="chainviz" aria-label="hash chain links">
      {trail.map((l, i) => (
        <div key={`${l.seq_no}-${i}`} className={`blk ${l.status}`} title={`seq ${l.seq_no}\nprev  ${l.prev_hash}\nentry ${l.entry_hash}\nstatus ${l.status}`}>
          <div className="b">#{l.seq_no}<small>{l.entry_hash.slice(0, 6)}</small></div>
          {i < trail.length - 1 && <div className="ln" />}
        </div>
      ))}
    </div>
  )
}

const KIND_TEXT: Record<string, string> = {
  hash_mismatch: 'Record contents altered',
  link_broken: 'Chain link broken',
  seq_gap: 'Record deleted / reordered',
  payload_mismatch: 'Searchable payload altered',
  storage_corrupt: 'Segment frame corrupt',
  head_mismatch: 'Tail truncated / head rewritten',
  divergence: 'Postgres and segments disagree',
}

export function VerifyView({ rep }: { rep: VerifyReport }) {
  return (
    <div style={{ display: 'grid', gap: 14 }}>
      <div className={`verdict ${rep.valid ? 'ok' : 'bad'}`}>
        <div className="icon" aria-hidden="true">{rep.valid ? '✓' : '!'}</div>
        <div style={{ flex: 1 }}>
          <div className="big">{rep.valid ? 'Chain intact' : `Tampering detected at seq ${rep.first_broken_seq}`}</div>
          <div className="sub" style={{ color: 'var(--text-2)' }}>
            {rep.valid
              ? `All ${fmtNum(rep.verified_count)} records checked in both copies. Nothing has been edited, deleted or reordered.`
              : `${KIND_TEXT[rep.first_broken?.kind ?? ''] ?? rep.first_broken?.kind}: ${rep.first_broken?.reason}. ${fmtNum(rep.verified_count)} of ${fmtNum(rep.head_seq)} records verified before the break; everything after it is untrusted.`}
          </div>
        </div>
        <div className="sub" style={{ textAlign: 'right' }}>{fmtNum(rep.duration_ms, 1)} ms</div>
      </div>

      <div className="src-cards">
        {[rep.database, rep.segments].map((s) => (
          <div className="src" key={s.source}>
            <div className="row" style={{ justifyContent: 'space-between' }}>
              <span className="k">{s.source === 'postgres' ? 'Main database' : 'Sealed backup copy'}</span>
              <span className={`badge ${s.valid ? 'st-good' : 'st-critical'}`}>{s.valid ? 'valid' : 'broken'}</span>
            </div>
            <div className="v">{fmtNum(s.verified_count)} <span className="sub">/ {fmtNum(s.scanned_count)} verified</span></div>
            <div className="sub">{s.first_broken ? `first break: seq ${s.first_broken.seq_no} (${s.first_broken.kind})` : 'no breaks'} · {fmtNum(s.duration_ms, 1)} ms</div>
          </div>
        ))}
        <div className="src">
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <span className="k">Both copies match</span>
            <span className={`badge ${rep.cross_check.first_divergence_seq == null ? 'st-good' : 'st-critical'}`}>{rep.cross_check.first_divergence_seq == null ? 'agree' : 'diverged'}</span>
          </div>
          <div className="v">{fmtNum(rep.cross_check.compared)} <span className="sub">records compared</span></div>
          <div className="sub">{rep.cross_check.first_divergence_seq == null ? 'identical in both copies' : `first divergence at seq ${rep.cross_check.first_divergence_seq}`}</div>
        </div>
      </div>

      <div>
        <h3 style={{ marginBottom: 4 }}>Hash chain {rep.valid ? '(most recent links)' : '(around the break)'}</h3>
        <div className="sub">Each record is sealed to the one before it. Green links are verified; red marks where the chain was broken.</div>
        <ChainViz trail={rep.database.valid && !rep.segments.valid ? rep.segments.trail : rep.database.trail} />
      </div>

      {rep.segment_files.length > 0 && (
        <div>
          <h3 style={{ marginBottom: 6 }}>Backup files on disk</h3>
          <div className="tscroll"><table className="t">
            <thead><tr><th>File</th><th>State</th><th className="num">Base seq</th><th className="num">Records</th><th className="num">Size</th><th className="num">Sparse index entries</th></tr></thead>
            <tbody>
              {rep.segment_files.map((f) => (
                <tr key={f.file}>
                  <td className="mono">{f.file}</td>
                  <td>{f.sealed ? <span className="badge st-neutral">sealed · read-only</span> : <span className="badge st-good">active</span>}</td>
                  <td className="num">{f.base_seq}</td><td className="num">{f.records}</td><td className="num">{fmtBytes(f.bytes)}</td><td className="num">{f.index_entries}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        </div>
      )}
    </div>
  )
}

export function Integrity({ streams, known, onIntegrity }: { streams: StreamInfo[]; known: Record<string, boolean>; onIntegrity: (r: Record<string, boolean>) => void }) {
  const [sel, setSel] = useState<string>('')
  const [rep, setRep] = useState<VerifyReport | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [all, setAll] = useState<Record<string, VerifyReport>>({})

  // Open on the first broken stream (if the background sweep found one) and verify it immediately.
  useEffect(() => {
    if (sel || !streams.length) return
    const ids = streams.map((s) => s.stream_id)
    const broken = ids.find((id) => known[id] === false)
    verify(broken ?? ids[0])
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [streams, sel])

  async function verify(id: string) {
    setSel(id)
    setBusy(true)
    setErr(null)
    try {
      const r = await api.verify(id)
      setRep(r)
      setAll((a) => ({ ...a, [id]: r }))
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  async function verifyAll() {
    setBusy(true)
    setErr(null)
    const out: Record<string, VerifyReport> = {}
    try {
      for (const s of streams) out[s.stream_id] = await api.verify(s.stream_id)
      setAll(out)
      onIntegrity(Object.fromEntries(Object.entries(out).map(([k, v]) => [k, v.valid])))
      if (sel && out[sel]) setRep(out[sel])
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid-2" style={{ gridTemplateColumns: 'minmax(260px, 340px) minmax(0, 1fr)' }}>
      <div className="card">
        <div className="card-h"><span className="ic"><Database size={16} /></span><div><h2>Streams</h2><p>Each system keeps its own sealed chain</p></div><span className="spacer" />
          <button className="btn sm primary" disabled={busy || !streams.length} onClick={verifyAll}>Verify all</button></div>
        <div className="card-b">
          <div className="stream-list">
            {streams.length === 0 && <div className="empty">No streams yet.</div>}
            {streams.map((s) => {
              const r = all[s.stream_id]
              return (
                <button key={s.stream_id} className="stream-item" aria-pressed={sel === s.stream_id} onClick={() => verify(s.stream_id)}>
                  <b className="mono" style={{ fontSize: 13 }}>{s.stream_id}</b>
                  <span>{r ? <span className={`badge ${r.valid ? 'st-good' : 'st-critical'}`}>{r.valid ? 'intact' : 'tampered'}</span> : <span className="sub">not verified</span>}</span>
                  <span className="sub">{fmtNum(s.head_seq)} records · {s.segments.length} segment(s) · {ago(s.updated_at)}</span>
                  <span className="hash" style={{ fontSize: 11 }}>{short(s.head_hash, 8)}</span>
                </button>
              )
            })}
          </div>
        </div>
      </div>
      <div className="card">
        <div className="card-h">
          <span className="ic"><ShieldCheck size={16} /></span><div><h2>Chain Integrity Verifier</h2><p>Re-checks every record in the main database and in the sealed backup copy, and confirms both match</p></div>
          <span className="spacer" />
          <button className="btn primary" disabled={busy || !sel} onClick={() => verify(sel)}>{busy ? <span className="spin" /> : null} Verify {sel || 'stream'}</button>
        </div>
        <div className="card-b">
          {err && <div className="err">{err}</div>}
          {rep ? <VerifyView rep={rep} /> : <div className="empty">Choose a stream and press Verify.</div>}
        </div>
      </div>
    </div>
  )
}

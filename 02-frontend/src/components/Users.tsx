import { useState } from 'react'
import { KeyRound, RefreshCw, ShieldCheck, UserPlus, Users as UsersIcon } from 'lucide-react'
import { api, ApiError, type Me } from '../lib/api'
import { usePoll } from '../lib/hooks'
import { ago } from '../lib/util'
import { initials } from './Brand'

const ROLE_BADGE: Record<string, string> = { admin: 'st-critical', auditor: 'st-accent', analyst: 'st-neutral' }

function genPassword() {
  const a = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+'
  const b = new Uint32Array(14)
  crypto.getRandomValues(b)
  return [...b].map((x) => a[x % a.length]).join('')
}

export function Users({ me }: { me: Me }) {
  const data = usePoll(() => api.users(), 10000)
  const [form, setForm] = useState({ username: '', display_name: '', role: 'analyst', password: genPassword() })
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState(false)

  async function create(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    setMsg(null)
    try {
      const u = await api.createUser({ ...form, username: form.username.trim().toLowerCase() })
      setMsg({ ok: true, text: `Created ${u.username} (${u.role}). Share the temporary password through a secure channel.` })
      setForm({ username: '', display_name: '', role: 'analyst', password: genPassword() })
      data.refresh()
    } catch (err) {
      setMsg({ ok: false, text: err instanceof ApiError ? err.message : String(err) })
    } finally {
      setBusy(false)
    }
  }

  async function toggle(username: string, disabled: boolean) {
    try {
      await api.setDisabled(username, disabled)
      data.refresh()
    } catch (err) {
      setMsg({ ok: false, text: err instanceof ApiError ? err.message : String(err) })
    }
  }

  return (
    <>
      <div className="grid-2">
        <div className="card">
          <div className="card-h"><span className="ic"><UsersIcon size={16} /></span><div><h2>Workbench users</h2><p>People who can sign in. Disabling an account revokes its sessions immediately.</p></div></div>
          <div className="card-b">
            {data.error && <div className="err">{data.error}</div>}
            <div className="table-wrap">
              <table className="t">
                <thead><tr><th>User</th><th>Role</th><th>Status</th><th>Last sign-in</th><th className="num">Sessions</th><th className="hide-narrow">Created by</th><th></th></tr></thead>
                <tbody>
                  {(data.data?.users ?? []).map((u) => (
                    <tr key={u.username}>
                      <td><div className="person"><span className="avatar" style={{ width: 30, height: 30, fontSize: 12, opacity: u.disabled ? .4 : 1 }}>{initials(u.display_name)}</span><div><b>{u.display_name}</b><span>{u.username}</span></div></div></td>
                      <td><span className={`badge plain ${ROLE_BADGE[u.role]}`}>{u.role}</span></td>
                      <td>{u.disabled ? <span className="badge st-critical">disabled</span> : <span className="badge st-good">active</span>}</td>
                      <td className="sub">{u.last_login_at ? ago(u.last_login_at) : 'never'}</td>
                      <td className="num">{u.active_sessions}</td>
                      <td className="sub mono hide-narrow">{u.created_by}</td>
                      <td className="num">
                        {u.username !== me.username && (
                          <button className={`btn sm ${u.disabled ? '' : 'ghost'}`} onClick={() => toggle(u.username, !u.disabled)}>{u.disabled ? 'Enable' : 'Disable'}</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-h"><span className="ic"><UserPlus size={16} /></span><div><h2>Add a user</h2><p>There is no public sign-up: access to audit logs is itself controlled.</p></div></div>
          <form className="card-b" style={{ display: 'grid', gap: 12 }} onSubmit={create}>
            <div className="form-grid">
              <div className="field"><label>Username</label><input className="input" required value={form.username} placeholder="firstname.role" onChange={(e) => setForm({ ...form, username: e.target.value })} />
                {form.username && form.username.trim().toLowerCase() !== form.username && <span className="hint">Usernames are not case-sensitive. Saved as: <b className="mono">{form.username.trim().toLowerCase()}</b></span>}</div>
              <div className="field"><label>Display name</label><input className="input" value={form.display_name} placeholder="Full name" onChange={(e) => setForm({ ...form, display_name: e.target.value })} /></div>
            </div>
            <div className="field"><label>Role</label>
              <div className="seg" role="group">
                {['analyst', 'auditor', 'admin'].map((r) => <button type="button" key={r} aria-pressed={form.role === r} onClick={() => setForm({ ...form, role: r })} style={{ textTransform: 'capitalize' }}>{r}</button>)}
              </div>
            </div>
            <div className="field"><label>Temporary password</label>
              <div className="row" style={{ flexWrap: 'nowrap' }}>
                <input className="input mono" style={{ flex: 1 }} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} minLength={10} />
                <button type="button" className="btn" onClick={() => setForm({ ...form, password: genPassword() })}><RefreshCw size={14} /> Generate</button>
              </div>
            </div>
            {msg && <div className={msg.ok ? 'badge st-good plain' : 'alert'} style={msg.ok ? { height: 'auto', padding: '8px 12px', whiteSpace: 'normal', textTransform: 'none' } : undefined}>{msg.text}</div>}
            <div><button className="btn primary" disabled={busy || !form.username}>{busy ? <span className="spin" /> : <UserPlus size={15} />} Create user</button></div>
            <p className="sub" style={{ margin: 0 }}>Passwords are never stored in readable form. Every account change is recorded in the tamper-proof audit log.</p>
          </form>
        </div>
      </div>

      <div className="grid-2e">
        <div className="card">
          <div className="card-h"><span className="ic"><ShieldCheck size={16} /></span><div><h2>Role permissions</h2><p>What each role can do</p></div></div>
          <div className="card-b">
            <div className="tscroll"><table className="t matrix">
              <thead><tr><th>Capability</th><th>Analyst</th><th>Auditor</th><th>Admin</th></tr></thead>
              <tbody>
                <tr><td>Live stream, incidents, timeline</td><td>✓</td><td>✓</td><td>✓</td></tr>
                <tr><td>Hash-chain verification</td><td>–</td><td>✓</td><td>✓</td></tr>
                <tr><td>Forensics Lab (attack &amp; tamper demo streams)</td><td>–</td><td>–</td><td>✓</td></tr>
                <tr><td>Manage users</td><td>–</td><td>–</td><td>✓</td></tr>
                <tr><td>Write events</td><td colSpan={3} className="sub">never: only trusted systems can add events</td></tr>
              </tbody>
            </table></div>
          </div>
        </div>
        <div className="card">
          <div className="card-h"><span className="ic"><KeyRound size={16} /></span><div><h2>System credentials</h2><p>Used by your applications to send events. Secret values are never shown.</p></div></div>
          <div className="card-b">
            <div className="tscroll"><table className="t">
              <thead><tr><th>Key id</th><th>Scopes</th><th>Auth</th></tr></thead>
              <tbody>
                {(data.data?.api_keys ?? []).map((k) => (
                  <tr key={k.id}><td className="mono">{k.id}</td><td>{k.scopes.map((s) => <span key={s} className="tag" style={{ marginRight: 4 }}>{s}</span>)}</td><td className="sub">{k.bearer ? 'Signed requests or access key' : 'Signed requests only'}</td></tr>
                ))}
              </tbody>
            </table></div>
          </div>
        </div>
      </div>
    </>
  )
}

import { useEffect, useState } from 'react'
import { AlertTriangle, ArrowRight, BellRing, Eye, EyeOff, Inbox, KeyRound, Lock, ShieldCheck } from 'lucide-react'
import { api, apiKey, ApiError, type DemoAccount, type Me } from '../lib/api'
import { Logo, Wordmark, initials } from './Brand'

const ROLE_ACCESS: Record<string, string> = {
  analyst: 'View & investigate',
  auditor: 'Investigate & verify logs',
  admin: 'Full access',
}

/** A calm, readable picture of what the product does. */
function HowProtected() {
  const steps = [
    { icon: <Inbox size={20} />, title: 'Collect', text: 'Logins, permission changes and data exports arrive from your systems. Only trusted sources can add events.' },
    { icon: <Lock size={20} />, title: 'Seal', text: 'Every event is sealed to the one before it, like links in a chain, and kept in two places. Any later change is detectable.' },
    { icon: <BellRing size={20} />, title: 'Detect', text: 'Attack patterns are spotted automatically, with the evidence and a likely cause attached.' },
  ]
  return (
    <div className="protect">
      {steps.map((s, i) => (
        <div className="protect-step" key={s.title}>
          <div className="protect-icon">{s.icon}</div>
          {i < steps.length - 1 && <div className="protect-line" />}
          <div><b>{s.title}</b><p>{s.text}</p></div>
        </div>
      ))}
    </div>
  )
}

export function Login({ onSignedIn, notice }: { onSignedIn: (me: Me) => void; notice?: string }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [show, setShow] = useState(false)
  const [busy, setBusy] = useState<string | null>(null)
  const [err, setErr] = useState(notice ?? '')
  const [demo, setDemo] = useState<DemoAccount[]>([])
  const [keyMode, setKeyMode] = useState(false)
  const [caps, setCaps] = useState(false)
  const capsCheck = (e: React.KeyboardEvent) => setCaps(e.getModifierState('CapsLock'))
  const [key, setKey] = useState('')

  useEffect(() => {
    api.meta().then((m) => setDemo(m.demo_accounts ?? [])).catch(() => {})
  }, [])

  async function signIn(u: string, p: string, tag = 'form') {
    setBusy(tag)
    setErr('')
    try {
      apiKey.clear()
      onSignedIn(await api.login(u, p))
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : 'Unable to reach the server.')
    } finally {
      setBusy(null)
    }
  }

  async function useKey() {
    setBusy('key')
    setErr('')
    apiKey.set(key.trim())
    try {
      onSignedIn(await api.me())
    } catch (e) {
      apiKey.clear()
      setErr(e instanceof ApiError ? e.message : 'Unable to reach the server.')
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="auth">
      <section className="auth-art">
        <div className="brand"><Logo size={34} /><Wordmark /></div>
        <div className="auth-hero">
          <span className="eyebrow"><ShieldCheck size={14} /> Security log protection &amp; investigation</span>
          <h1>Logs you can trust.<br /><span>Attacks you can prove.</span></h1>
          <p>LogSentinel keeps a tamper-proof record of every security event across your systems and tells you, in plain language, when something suspicious happens.</p>
          <HowProtected />
        </div>
        <div className="auth-foot">© 2026 LogSentinel · Protected workspace. Unauthorised access is monitored and recorded.</div>
      </section>

      <section className="auth-panel">
        <div className="auth-card">
          <div>
            <h2>Sign in</h2>
            <p className="lead">Access the LogSentinel Forensics Workbench.</p>
          </div>

          {err && <div className="alert" role="alert"><AlertTriangle size={16} style={{ flex: 'none', marginTop: 1 }} /><span>{err}</span></div>}

          {!keyMode ? (
            <form style={{ display: 'grid', gap: 12 }} onSubmit={(e) => { e.preventDefault(); signIn(username, password) }}>
              <div className="field">
                <label htmlFor="u">Username</label>
                <input id="u" className="input" autoComplete="username" autoFocus value={username} onChange={(e) => setUsername(e.target.value)} placeholder="e.g. priya.analyst" />
              </div>
              <div className="field">
                <label htmlFor="p">Password</label>
                <div className="pw">
                  <input id="p" className="input" type={show ? 'text' : 'password'} autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} onKeyDown={capsCheck} onKeyUp={capsCheck} onBlur={() => setCaps(false)} placeholder="••••••••••" />
                  <button type="button" className="icon-btn" onClick={() => setShow(!show)} aria-label={show ? 'Hide password' : 'Show password'}>{show ? <EyeOff size={16} /> : <Eye size={16} />}</button>
                </div>
                {caps && <span className="caps"><AlertTriangle size={13} /> Caps Lock is on</span>}
              </div>
              <button className="btn primary block" type="submit" disabled={!username || !password || !!busy}>
                {busy === 'form' ? <span className="spin" /> : <Lock size={15} />} Sign in securely
              </button>
            </form>
          ) : (
            <form style={{ display: 'grid', gap: 12 }} onSubmit={(e) => { e.preventDefault(); useKey() }}>
              <div className="field">
                <label htmlFor="k">API key</label>
                <input id="k" className="input" type="password" value={key} onChange={(e) => setKey(e.target.value)} placeholder="analyst or lab-admin key" autoFocus />
              </div>
              <button className="btn primary block" type="submit" disabled={!key || !!busy}>{busy === 'key' ? <span className="spin" /> : <KeyRound size={15} />} Continue with API key</button>
            </form>
          )}

          {demo.length > 0 && !keyMode && (
            <>
              <div className="divider">Demo accounts</div>
              <div className="demo-accts">
                {demo.map((d) => (
                  <button key={d.username} className="demo-acct" disabled={!!busy} onClick={() => signIn(d.username, d.password, d.username)}>
                    <span className="avatar">{initials(d.display_name)}</span>
                    <span>
                      <span className="row" style={{ gap: 8 }}><b>{d.display_name}</b><span className="badge st-accent plain">{d.role}</span></span>
                      <span className="bl">{d.blurb} · {ROLE_ACCESS[d.role]}</span>
                    </span>
                    <span className="go">{busy === d.username ? <span className="spin" /> : <ArrowRight size={16} />}</span>
                  </button>
                ))}
              </div>
            </>
          )}

          <div className="fine"><ShieldCheck size={15} style={{ flex: 'none', marginTop: 1 }} />
            <span>Accounts are provisioned by your security administrator. Sessions expire automatically after 8 hours, and every sign-in attempt is recorded in the tamper-proof audit log.</span>
          </div>
          <button className="linkish" onClick={() => { setKeyMode(!keyMode); setErr('') }}>{keyMode ? '← Back to username sign-in' : 'Use an API key instead'}</button>
        </div>
      </section>
    </div>
  )
}

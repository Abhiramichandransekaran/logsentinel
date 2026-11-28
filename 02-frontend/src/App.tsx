import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { Activity, ChevronRight, LifeBuoy, Menu, PanelLeftClose, PanelLeftOpen, FlaskConical, GitBranch, LayoutDashboard, Link2, LogOut, Moon, Sun, Users as UsersIcon } from 'lucide-react'
import { api, apiKey, ApiError, type Me } from './lib/api'
import { usePoll } from './lib/hooks'
import { Logo, Wordmark, initials } from './components/Brand'
import { Guide } from './components/Guide'
import { Integrity } from './components/Integrity'
import { Lab } from './components/Lab'
import { LiveStream } from './components/LiveStream'
import { Login } from './components/Login'
import { Kpis, Overview, loadAnomalies } from './components/Overview'
import { TimelineView } from './components/TimelineView'
import { Users } from './components/Users'

type Page = { id: string; label: string; icon: ReactNode; group: string; scope?: string; title: string; desc: string }

const PAGES: Page[] = [
  { id: 'overview', label: 'Overview', icon: <LayoutDashboard size={17} />, group: 'Monitor', title: 'Security Overview', desc: 'Detected attacks, failed-login trends and their likely causes across all your systems.' },
  { id: 'stream', label: 'Live Stream', icon: <Activity size={17} />, group: 'Monitor', title: 'Live Event Stream', desc: 'Every security event as it arrives. Open any record to see its details and confirm it is untouched.' },
  { id: 'timeline', label: 'Timeline', icon: <GitBranch size={17} />, group: 'Monitor', title: 'Incident Timeline', desc: 'Events from every system in one chronological story.' },
  { id: 'integrity', label: 'Chain Integrity', icon: <Link2 size={17} />, group: 'Assure', scope: 'audit', title: 'Chain Integrity', desc: 'Prove that no stored log has been edited, deleted or reordered.' },
  { id: 'lab', label: 'Forensics Lab', icon: <FlaskConical size={17} />, group: 'Respond', scope: 'lab', title: 'Forensics Lab', desc: 'A safe practice area: simulate attacks and log tampering and watch LogSentinel catch them.' },
  { id: 'users', label: 'Users & Access', icon: <UsersIcon size={17} />, group: 'Admin', scope: 'admin', title: 'Users & Access', desc: 'Who can sign in, and what each role is allowed to do.' },
  { id: 'guide', label: 'Help & Guide', icon: <LifeBuoy size={17} />, group: 'Help', title: 'Help & Guide', desc: 'How LogSentinel protects your logs, what each alert means, and what to do next.' },
]

export default function App() {
  const [me, setMe] = useState<Me | null>(null)
  const [checked, setChecked] = useState(false)
  const [notice, setNotice] = useState<string | undefined>()
  const [page, setPage] = useState(() => location.hash.slice(1) || 'overview')
  const [theme, setTheme] = useState(() => localStorage.getItem('ls.theme') ?? 'dark')
  const [params, setParams] = useState({ minutes: 180, window: '5m', threshold: 8 })
  const [integrity, setIntegrity] = useState<Record<string, boolean>>({})
  const isPhone = () => window.matchMedia('(max-width: 760px)').matches
  // Laptop: expanded/collapsed sidebar is remembered. Phone: menu always starts closed.
  const [navOpen, setNavOpen] = useState(() => !isPhone() && localStorage.getItem('ls.nav') === 'open')
  useEffect(() => { if (!isPhone()) localStorage.setItem('ls.nav', navOpen ? 'open' : 'rail') }, [navOpen])

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    localStorage.setItem('ls.theme', theme)
  }, [theme])
  useEffect(() => { if (me) location.hash = page }, [page, me])

  useEffect(() => {
    api.me().then(setMe).catch(() => setMe(null)).finally(() => setChecked(true))
  }, [])

  const expire = useCallback((e: unknown) => {
    if (e instanceof ApiError && e.status === 401) {
      setNotice('Your session has ended. Please sign in again.')
      setMe(null)
    }
    throw e
  }, [])

  const live = me != null
  const can = (scope?: string) => !scope || (me?.scopes ?? []).includes(scope)
  const stats = usePoll(() => (live ? api.stats().catch(expire) : Promise.resolve(null)), live ? 3000 : 0, [live])
  const streams = usePoll(() => (live ? api.streams() : Promise.resolve([])), live ? 4000 : 0, [live])
  const anomalies = usePoll(() => (live ? loadAnomalies(params) : Promise.reject(new Error('signed out'))), live ? 10000 : 0, [live, params.minutes, params.window, params.threshold])

  // Background integrity sweep for the KPI and sidebar (auditors and admins).
  useEffect(() => {
    if (!live || !can('audit')) return
    let stop = false
    const sweep = async () => {
      const list = await api.streams().catch(() => [])
      // verify all streams in parallel so the tile fills in within a second or two
      const res = await Promise.all(list.map((s) => api.verify(s.stream_id).then((r) => [s.stream_id, r.valid] as const).catch(() => [s.stream_id, true] as const)))
      if (!stop) setIntegrity(Object.fromEntries(res))
    }
    sweep()
    const id = setInterval(sweep, 15000)
    return () => { stop = true; clearInterval(id) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live, me?.role])

  async function signOut() {
    await api.logout().catch(() => {})
    apiKey.clear()
    setNotice(undefined)
    setMe(null)
  }

  if (!checked) return null
  if (!me) return <Login notice={notice} onSignedIn={(m) => { setNotice(undefined); setMe(m) }} />

  const visible = PAGES.filter((p) => can(p.scope))
  const current = visible.find((p) => p.id === page) ?? visible[0]
  const streamIds = (streams.data ?? []).map((s) => s.stream_id)
  const vals = Object.values(integrity)
  const integ = vals.length ? { ok: vals.filter(Boolean).length, bad: vals.filter((v) => !v).length, total: vals.length } : null
  const incCount = anomalies.data?.incidents.length ?? 0
  const rejected = stats.data?.metrics.rejected_total ?? 0
  const groups = [...new Set(visible.map((p) => p.group))]
  const refreshAll = () => { stats.refresh(); streams.refresh(); anomalies.refresh() }

  return (
    <div className={`shell ${navOpen ? 'nav-open' : ''}`}>
      <div className={`nav-scrim ${navOpen ? 'show' : ''}`} onClick={() => setNavOpen(false)} />
      <aside className={`sidebar ${navOpen ? 'open' : ''}`} aria-label="Main navigation">
        <div className="brand"><Logo /><Wordmark />{me.scopes.includes('lab') && <span className="env">DEMO</span>}
          <button className="rail-toggle" onClick={() => setNavOpen(!navOpen)} aria-label={navOpen ? 'Collapse menu' : 'Expand menu'} title={navOpen ? 'Collapse menu' : 'Expand menu'}>{navOpen ? <PanelLeftClose size={17} /> : <PanelLeftOpen size={17} />}</button>
        </div>
        {groups.map((g) => (
          <div key={g}>
            <div className="nav-group">{g}</div>
            {visible.filter((p) => p.group === g).map((p) => (
              <button key={p.id} className="nav-item" title={p.label} aria-label={p.label} aria-current={current.id === p.id ? 'page' : undefined} onClick={() => { setPage(p.id); if (isPhone()) setNavOpen(false) }}>
                {p.icon}<span className="lbl">{p.label}</span>
                {p.id === 'overview' && incCount > 0 && <span className="count">{incCount}</span>}
                {p.id === 'integrity' && integ?.bad ? <span className="count">{integ.bad}</span> : null}
              </button>
            ))}
          </div>
        ))}
        <div className="side-spacer" />
        <div className="sys">
          <div className="h">System status</div>
          <div className="r"><span className={`dot ${stats.error ? 'bad' : 'live'}`} />Event collection<b>{stats.error ? 'down' : 'online'}</b></div>
          <div className="r"><span className={`dot ${integ == null ? '' : integ.bad ? 'bad' : 'ok'}`} />Log integrity<b>{integ == null ? (can('audit') ? '…' : 'n/a') : integ.bad ? `${integ.bad} broken` : 'intact'}</b></div>
          <div className="r"><span className={`dot ${rejected ? 'bad' : 'ok'}`} />Blocked attempts<b>{rejected}</b></div>
          <div className="r"><span className={`dot ${incCount ? 'bad' : 'ok'}`} />Open incidents<b>{incCount}</b></div>
        </div>
        <div className="usercard">
          <span className="avatar">{initials(me.display_name)}</span>
          <div className="who"><b>{me.display_name}</b><span>{me.role}{me.method === 'bearer' ? ' · API key' : ''}</span></div>
          <button className="icon-btn" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')} aria-label="Toggle theme" title="Toggle theme">{theme === 'dark' ? <Sun size={16} /> : <Moon size={16} />}</button>
          <button className="icon-btn" onClick={signOut} aria-label="Sign out" title="Sign out"><LogOut size={16} /></button>
        </div>
      </aside>

      <div className="content">
        <div className="mobilebar">
          <button className="icon-btn" onClick={() => setNavOpen(true)} aria-label="Open menu"><Menu size={20} /></button>
          <Logo size={26} />
          <span className="ttl">{current.title}</span>
          {incCount > 0 && <span className="badge st-critical" style={{ marginLeft: 'auto' }}>{incCount}</span>}
        </div>
        <header className="page-head">
          <div className="t">
            <div className="crumb">Workbench <ChevronRight size={12} /> {current.group}</div>
            <h1>{current.title}</h1>
            <p>{current.desc}</p>
          </div>
          <span className="live-pill"><span className="dot live" /> Live · refreshing every 3 s</span>
        </header>
        <main className="main">
          {current.id !== 'guide' && current.id !== 'users' && <Kpis stats={stats.data} anomalies={anomalies.data} integrity={integ} canAudit={can('audit')} />}
          {current.id === 'overview' && <Overview anomalies={anomalies} reloadAnomalies={anomalies.refresh} params={params} setParams={setParams} stats={stats.data} onGo={setPage} canLab={can('lab')} />}
          {current.id === 'stream' && <LiveStream streams={streamIds} anomalies={anomalies.data} />}
          {current.id === 'integrity' && <Integrity streams={streams.data ?? []} known={integrity} onIntegrity={(r) => setIntegrity((x) => ({ ...x, ...r }))} />}
          {current.id === 'timeline' && <TimelineView streams={streamIds} anomalies={anomalies.data} />}
          {current.id === 'lab' && <Lab streams={streams.data ?? []} onChanged={() => { refreshAll(); setIntegrity({}) }} />}
          {current.id === 'users' && <Users me={me} />}
          {current.id === 'guide' && <Guide me={me} />}
        </main>
      </div>
    </div>
  )
}

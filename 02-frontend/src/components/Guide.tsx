import type { ReactNode } from 'react'
import { Activity, AlertTriangle, BellRing, CheckCircle2, FlaskConical, GitBranch, HelpCircle, Inbox, LayoutDashboard, Link2, Lock, ShieldCheck, UserCog, Users as UsersIcon } from 'lucide-react'
import type { Me } from '../lib/api'

// End-user help, written for security analysts and managers, not developers.

const ROLE_TEXT: Record<string, { title: string; can: string[]; cannot: string[] }> = {
  analyst: {
    title: 'Analyst',
    can: ['Watch the live event stream', 'Investigate incidents and their evidence', 'Review the incident timeline'],
    cannot: ['Run integrity checks', 'Use the Forensics Lab', 'Manage users'],
  },
  auditor: {
    title: 'Auditor',
    can: ['Everything an analyst can do', 'Prove that stored logs have not been altered (Chain Integrity)'],
    cannot: ['Use the Forensics Lab', 'Manage users'],
  },
  admin: {
    title: 'Administrator',
    can: ['Everything an auditor can do', 'Run attack and tamper simulations in the Forensics Lab', 'Add, disable and re-enable users'],
    cannot: [],
  },
}

const SCREENS: { icon: ReactNode; name: string; text: string; scope?: string }[] = [
  { icon: <LayoutDashboard size={18} />, name: 'Overview', text: 'Your starting point. It shows how many attacks were detected, the failed-login trend, and likely causes such as "this started during a deployment".' },
  { icon: <Activity size={18} />, name: 'Live Stream', text: 'Every security event as it arrives. Red rows belong to a detected attack. Click any row to see full details and confirm it has not been altered.' },
  { icon: <GitBranch size={18} />, name: 'Timeline', text: 'Events from every system in one chronological story, which is useful for explaining what happened, in order, during an incident.' },
  { icon: <Link2 size={18} />, name: 'Chain Integrity', scope: 'audit', text: 'Proves that no stored log has been edited, deleted or reordered. If something was changed, it shows exactly which record.' },
  { icon: <FlaskConical size={18} />, name: 'Forensics Lab', scope: 'lab', text: 'A safe practice area. Generate a realistic attack, try to break in, or tamper with demo logs and watch LogSentinel catch it.' },
  { icon: <UsersIcon size={18} />, name: 'Users & Access', scope: 'admin', text: 'Add people, choose their role, and switch off access instantly when someone leaves.' },
]

const PLAYBOOK: { sev: string; cls: string; name: string; means: string; act: string[] }[] = [
  {
    sev: 'Critical', cls: 'st-critical', name: 'Brute force',
    means: 'Someone tried many passwords against one account in a short time. If it ends with a successful login, assume the account is compromised.',
    act: ['Reset the account password and sign out its sessions', 'Block the source IP addresses', 'Enable multi-factor authentication for the account'],
  },
  {
    sev: 'Critical', cls: 'st-critical', name: 'Privilege escalation, then data access',
    means: 'An account gave itself more power and then immediately exported or downloaded sensitive data. This is the classic pattern of a data breach.',
    act: ['Revoke the new permissions immediately', 'Identify what data left and notify your data-protection lead', 'Preserve the evidence: do not delete any logs'],
  },
  {
    sev: 'High', cls: 'st-serious', name: 'Password spray',
    means: 'One address tried a common password against many different accounts, which is how attackers avoid account lockouts.',
    act: ['Block the source address', 'Check whether any of the targeted accounts later signed in successfully', 'Remind users to avoid common passwords'],
  },
  {
    sev: 'Medium', cls: 'st-warning', name: 'Rapid location changes',
    means: 'The same account was used from several distant internet addresses within minutes, which suggests a stolen session or token.',
    act: ['Revoke the account\'s active sessions or tokens', 'Confirm with the user whether it was them', 'Watch the account for further activity'],
  },
]

const FAQ: { q: string; a: string }[] = [
  { q: 'Can someone delete or edit a log without it being noticed?', a: 'No. Every log entry is sealed to the one before it, like links in a chain, and a second sealed copy is kept separately. Changing, removing or reordering any entry breaks the chain at that exact point, and Chain Integrity shows where.' },
  { q: 'What does "chain broken" mean, and what should I do?', a: 'It means stored logs were altered after they were recorded. Treat it as a security incident: note the record number shown, do not modify anything further, and escalate to your security lead. Entries before the break are still trustworthy.' },
  { q: 'Why can I not see some pages?', a: 'Access is based on your role. Analysts investigate, auditors can also prove log integrity, and administrators can also run simulations and manage users. Ask your administrator if you need more access.' },
  { q: 'Can a stolen system password be used to wipe the logs?', a: 'No. The credentials systems use to send logs can only add new entries. They cannot read, change or delete anything.' },
  { q: 'Is my own activity recorded?', a: 'Yes. Every sign-in attempt and every account change is recorded in the same tamper-proof way, so the workbench is accountable too.' },
]

export function Guide({ me }: { me: Me }) {
  const role = ROLE_TEXT[me.role] ?? ROLE_TEXT.analyst
  const can = (s?: string) => !s || me.scopes.includes(s)
  return (
    <>
      <div className="card">
        <div className="card-h"><span className="ic"><ShieldCheck size={16} /></span><div><h2>What LogSentinel does</h2><p>Three steps protect every security event your systems produce.</p></div></div>
        <div className="card-b">
          <div className="flow">
            <div className="flow-step"><span className="n"><Inbox size={20} /></span><b>1 · Collect</b><p>Your applications send security events such as logins, permission changes and data exports. Only trusted, verified systems can add events.</p></div>
            <div className="flow-step"><span className="n"><Lock size={20} /></span><b>2 · Seal</b><p>Each event is sealed to the one before it, like links in a chain, and stored twice. Any later change is detectable.</p></div>
            <div className="flow-step"><span className="n"><BellRing size={20} /></span><b>3 · Detect</b><p>Events are watched continuously for attack patterns. You get a clear alert, the evidence behind it, and a likely cause.</p></div>
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-h"><span className="ic"><HelpCircle size={16} /></span><div><h2>Your screens</h2><p>What each page in the menu is for</p></div></div>
          <div className="card-b guide-list">
            {SCREENS.filter((s) => can(s.scope)).map((s) => (
              <div className="guide-item" key={s.name}><span className="gi">{s.icon}</span><div><b>{s.name}</b><p>{s.text}</p></div></div>
            ))}
          </div>
        </div>
        <div className="card">
          <div className="card-h"><span className="ic"><UserCog size={16} /></span><div><h2>Your access</h2><p>Signed in as {me.display_name}</p></div></div>
          <div className="card-b" style={{ display: 'grid', gap: 12 }}>
            <div><span className="badge st-accent plain" style={{ fontSize: 13, height: 26 }}>{role.title}</span></div>
            <div className="guide-checks">
              {role.can.map((c) => <div key={c}><CheckCircle2 size={16} color="var(--good)" />{c}</div>)}
              {role.cannot.map((c) => <div key={c} className="no"><span className="x">–</span>{c}</div>)}
            </div>
            <p className="sub" style={{ margin: 0 }}>Need different access? Contact your LogSentinel administrator.</p>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-h"><span className="ic"><AlertTriangle size={16} /></span><div><h2>Alert playbook</h2><p>What each alert means and what to do next</p></div></div>
        <div className="card-b playbook">
          {PLAYBOOK.map((p) => (
            <div className="play" key={p.name}>
              <div className="row" style={{ justifyContent: 'space-between' }}><b>{p.name}</b><span className={`badge ${p.cls}`}>{p.sev}</span></div>
              <p>{p.means}</p>
              <div className="sub" style={{ fontWeight: 600, marginTop: 4 }}>Recommended actions</div>
              <ol>{p.act.map((a) => <li key={a}>{a}</li>)}</ol>
            </div>
          ))}
        </div>
      </div>

      <div className="card">
        <div className="card-h"><span className="ic"><HelpCircle size={16} /></span><div><h2>Frequently asked questions</h2></div></div>
        <div className="card-b faq">
          {FAQ.map((f) => (
            <details key={f.q}><summary>{f.q}</summary><p>{f.a}</p></details>
          ))}
        </div>
      </div>
    </>
  )
}

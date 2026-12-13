import { ArrowLeft, FilePlus2, FolderPlus } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { AlertStatusBadge, PriorityBadge } from '../components/alerts/AlertBadges'
import { IncidentStatusBadge, Section, textareaClass } from '../components/cases/shared'
import { SeverityBadge } from '../components/soc/badges'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Field, Input, Select } from '../components/ui/Field'
import { MentorNote } from '../components/ui/MentorNote'
import { Modal } from '../components/ui/Modal'
import { Spinner } from '../components/ui/Spinner'
import { INCIDENT_ACTION, SEVERITIES } from '../config/cases'
import { VERDICT_LABEL } from '../config/investigation'
import { api } from '../lib/api'
import { formatDateTime, timeAgo } from '../lib/format'
import type { AnalystRef, IncidentDetail, IncidentStatus, Severity } from '../lib/types'

const UPDATE_LABEL: Record<string, string> = { created: 'Incident raised', status: 'Status change', containment: 'Containment action', note: 'Note', owner: 'Owner' }

export function IncidentDetailPage() {
  const { incidentId = '' } = useParams()
  const { user } = useAuth()
  const navigate = useNavigate()
  const [inc, setInc] = useState<IncidentDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [transition, setTransition] = useState<IncidentStatus | null>(null)
  const [analysts, setAnalysts] = useState<AnalystRef[]>([])
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => { api.incident(incidentId).then(setInc, (e: Error) => setError(e.message)) }, [incidentId])
  useEffect(load, [load])
  const canManage = !!user?.permissions.includes('incidents:manage')
  useEffect(() => { if (canManage) api.analysts().then(setAnalysts, () => setAnalysts([])) }, [canManage])

  if (!user) return null
  if (error && !inc) return <div className="mx-auto max-w-[1500px] px-6 py-6"><Callout tone="error" title="Incident unavailable">{error}</Callout></div>
  if (!inc) return <div className="flex justify-center p-16"><Spinner /></div>
  const closed = inc.status === 'closed'
  const run = async (fn: () => Promise<IncidentDetail | void>) => {
    setBusy(true)
    setError(null)
    try { const r = await fn(); if (r) setInc(r) } catch (e) { setError(e instanceof Error ? e.message : 'Action failed.') } finally { setBusy(false) }
  }

  return (
    <div className="mx-auto max-w-[1500px] space-y-4 px-6 py-6">
      <Link to="/incidents" className="inline-flex items-center gap-1 text-xs text-fg-muted hover:text-fg"><ArrowLeft className="size-3.5" aria-hidden /> Incidents</Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm text-fg-subtle">{inc.public_id}</span>
            <SeverityBadge severity={inc.severity} /><IncidentStatusBadge status={inc.status} />
          </div>
          <h2 className="mt-1.5 text-xl font-semibold">{inc.title}</h2>
          <p className="mt-1 text-xs text-fg-subtle">
            Raised {formatDateTime(inc.created_at, user.timezone)} ({timeAgo(inc.created_at)}) by {inc.created_by?.full_name ?? 'system'} ·
            activity first detected {formatDateTime(inc.detected_at, user.timezone)} · owner {inc.owner?.full_name ?? 'unassigned'}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {canManage && inc.transitions.map((t) => (
            <Button key={t} variant={t === 'active' ? 'ghost' : 'secondary'} onClick={() => setTransition(t)}>{INCIDENT_ACTION[t].label}</Button>
          ))}
          {user.permissions.includes('cases:manage') && (
            <Button variant="secondary" onClick={() => navigate(`/cases?new=1&incident=${inc.public_id}`)}><FolderPlus className="size-4" aria-hidden /> Open case</Button>
          )}
          {user.permissions.includes('reports:create') && (
            <Button variant="secondary" loading={busy} onClick={() => run(async () => { const r = await api.createReport({ incident_id: inc.public_id }); navigate(`/reports/${r.public_id}`) })}>
              <FilePlus2 className="size-4" aria-hidden /> Write report
            </Button>
          )}
        </div>
      </div>
      {error && <Callout tone="error">{error}</Callout>}

      <div className="grid gap-4 xl:grid-cols-[1fr_400px]">
        <div className="space-y-4">
          <Section title="Summary">
            <dl className="grid gap-3 text-sm md:grid-cols-2">
              <div className="md:col-span-2"><dt className="text-xs text-fg-subtle">Escalation reason / description</dt><dd className="mt-0.5 whitespace-pre-wrap">{inc.description || '–'}</dd></div>
              <div><dt className="text-xs text-fg-subtle">Affected accounts</dt><dd className="mt-0.5 font-mono text-xs">{inc.affected_users.join(', ') || '–'}</dd></div>
              <div><dt className="text-xs text-fg-subtle">Affected hosts</dt><dd className="mt-0.5 font-mono text-xs">{inc.affected_hosts.join(', ') || '–'}</dd></div>
              <div className="md:col-span-2"><dt className="text-xs text-fg-subtle">Impact</dt><dd className="mt-0.5 whitespace-pre-wrap">{inc.impact || <span className="text-fg-subtle">Not assessed yet.</span>}</dd></div>
              {inc.resolution_summary && <div className="md:col-span-2"><dt className="text-xs text-fg-subtle">Resolution</dt><dd className="mt-0.5 whitespace-pre-wrap">{inc.resolution_summary}</dd></div>}
              <div><dt className="text-xs text-fg-subtle">Contained</dt><dd className="mt-0.5 text-xs">{formatDateTime(inc.contained_at, user.timezone)}</dd></div>
              <div><dt className="text-xs text-fg-subtle">Resolved</dt><dd className="mt-0.5 text-xs">{formatDateTime(inc.resolved_at, user.timezone)}</dd></div>
            </dl>
          </Section>
          {canManage && !closed && <HandlingForm inc={inc} analysts={analysts} onSaved={setInc} />}
          <Section title="Alerts">
            <ul className="divide-y divide-line/60">
              {inc.alerts.map((a) => (
                <li key={a.public_id} className="flex flex-wrap items-center gap-2 py-2 text-sm">
                  <PriorityBadge priority={a.priority} /><Link to={`/alerts/${a.public_id}`} className="font-mono text-xs text-accent hover:underline">{a.public_id}</Link>
                  <span className="min-w-0 flex-1 truncate">{a.title}</span><AlertStatusBadge status={a.status} />
                </li>
              ))}
            </ul>
            {inc.investigation && (
              <p className="mt-2 text-xs text-fg-muted">From investigation <Link to={`/investigations/${inc.investigation.public_id}`} className="font-mono text-accent hover:underline">{inc.investigation.public_id}</Link>
                {' '}by {inc.investigation.analyst?.full_name}{inc.investigation.verdict && <> · {VERDICT_LABEL[inc.investigation.verdict]}</>}</p>
            )}
          </Section>
          {inc.techniques.length > 0 && (
            <Section title="ATT&CK techniques">
              <ul className="space-y-1 text-sm">{inc.techniques.map((t) => <li key={t.id}><span className="font-mono text-xs">{t.id}</span> {t.name} <span className="text-xs text-fg-subtle">· {t.tactics.map((x) => x.name).join(', ')}</span></li>)}</ul>
            </Section>
          )}
        </div>
        <div className="space-y-4">
          <Section title="Incident timeline">
            <ol className="space-y-3">
              {inc.updates.map((u, i) => (
                <li key={i} className="border-l-2 border-line pl-3 text-sm">
                  <div className="text-[11px] text-fg-subtle">{formatDateTime(u.created_at, user.timezone)} · {u.actor?.full_name ?? 'system'}</div>
                  <div className="font-medium">{UPDATE_LABEL[u.kind] ?? u.kind}{u.kind === 'status' && `: ${u.from_status} → ${u.to_status}`}</div>
                  {u.note && <p className="whitespace-pre-wrap text-xs text-fg-muted">{u.note}</p>}
                </li>
              ))}
            </ol>
            {!closed && <UpdateForm canContain={canManage} onSubmit={(kind, text) => run(() => api.incidentUpdate(inc.public_id, kind, text))} />}
          </Section>
          {(inc.cases.length > 0 || inc.reports.length > 0) && (
            <Section title="Documentation">
              <ul className="space-y-1 text-sm">
                {inc.cases.map((c) => <li key={c.public_id}>Case <Link to={`/cases/${c.public_id}`} className="font-mono text-xs text-accent hover:underline">{c.public_id}</Link> {c.title}</li>)}
                {inc.reports.map((r) => <li key={r.public_id}>Report <Link to={`/reports/${r.public_id}`} className="font-mono text-xs text-accent hover:underline">{r.public_id}</Link> ({r.status})</li>)}
              </ul>
            </Section>
          )}
          <MentorNote defaultLanguage={user.explanation_language}
            az="Incident həyat dövrü: Active → Contained → Resolved → Closed. 'Contained' o deməkdir ki, təhdid artıq yayıla bilmir (host izolyasiya olunub, hesab bloklanıb). 'Resolved' isə kökün təmizləndiyini və bərpanın bitdiyini göstərir. Hər addımı qısa, faktlara əsaslanan qeydlə sənədləşdir: sonradan hesabat bu qeydlərdən qurulur."
            en="Incident lifecycle: Active → Contained → Resolved → Closed. Contained means the threat can no longer spread (host isolated, account disabled). Resolved means eradication and recovery are complete. Document each step with a short factual note; the report is built from these records." />
        </div>
      </div>

      <Modal open={transition !== null} onClose={() => setTransition(null)} title={transition ? `${INCIDENT_ACTION[transition].label}: ${inc.public_id}` : ''}>
        {transition && <TransitionForm to={transition} onCancel={() => setTransition(null)}
          onSubmit={(note) => run(async () => { const r = await api.incidentStatus(inc.public_id, transition, note); setTransition(null); return r })} />}
      </Modal>
    </div>
  )
}

function TransitionForm({ to, onSubmit, onCancel }: { to: IncidentStatus; onSubmit: (note: string) => void; onCancel: () => void }) {
  const [note, setNote] = useState('')
  const min = to === 'resolved' ? 30 : 10
  return (
    <form onSubmit={(e) => { e.preventDefault(); onSubmit(note.trim()) }} className="space-y-3">
      <p className="text-sm text-fg-muted">{INCIDENT_ACTION[to].help}</p>
      <Field label={to === 'resolved' ? 'How was it resolved?' : 'Note (recorded in the incident timeline)'} htmlFor="tr-note" hint={`At least ${min} characters.`}>
        <textarea id="tr-note" rows={4} className={textareaClass} value={note} onChange={(e) => setNote(e.target.value)} />
      </Field>
      <div className="flex justify-end gap-2"><Button variant="ghost" onClick={onCancel}>Cancel</Button><Button type="submit" disabled={note.trim().length < min}>{INCIDENT_ACTION[to].label}</Button></div>
    </form>
  )
}

function UpdateForm({ canContain, onSubmit }: { canContain: boolean; onSubmit: (kind: 'note' | 'containment', text: string) => Promise<void> }) {
  const [kind, setKind] = useState<'note' | 'containment'>('note')
  const [text, setText] = useState('')
  const submit = async (e: FormEvent) => { e.preventDefault(); await onSubmit(kind, text.trim()); setText('') }
  return (
    <form onSubmit={(e) => void submit(e)} className="mt-4 space-y-2 border-t border-line pt-3">
      {canContain && (
        <div className="w-48"><Select aria-label="Update type" value={kind} onChange={(e) => setKind(e.target.value as 'note' | 'containment')}>
          <option value="note">Note</option><option value="containment">Containment action</option></Select></div>
      )}
      <textarea aria-label="Incident update" rows={3} className={textareaClass} value={text} onChange={(e) => setText(e.target.value)}
        placeholder={kind === 'containment' ? 'e.g. Host isolated via EDR network containment at 14:05.' : 'Facts learned, contacts made, decisions taken…'} />
      <Button type="submit" size="sm" disabled={text.trim().length < 5}>Add {kind === 'containment' ? 'containment action' : 'note'}</Button>
    </form>
  )
}

function HandlingForm({ inc, analysts, onSaved }: { inc: IncidentDetail; analysts: AnalystRef[]; onSaved: (i: IncidentDetail) => void }) {
  const [severity, setSeverity] = useState<Severity>(inc.severity)
  const [owner, setOwner] = useState(inc.owner?.public_id ?? '')
  const [impact, setImpact] = useState(inc.impact)
  const [hosts, setHosts] = useState(inc.affected_hosts.join(', '))
  const [users, setUsers] = useState(inc.affected_users.join(', '))
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ tone: 'success' | 'error'; text: string } | null>(null)
  const split = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean)
  const save = async (e: FormEvent) => {
    e.preventDefault()
    const body: Parameters<typeof api.editIncident>[1] = {}
    if (severity !== inc.severity) body.severity = severity
    if (owner !== (inc.owner?.public_id ?? '')) body.owner_id = owner || null
    if (impact.trim() !== inc.impact) body.impact = impact.trim()
    if (split(hosts).join() !== inc.affected_hosts.join()) body.affected_hosts = split(hosts)
    if (split(users).join() !== inc.affected_users.join()) body.affected_users = split(users)
    if (Object.keys(body).length === 0) return setMsg({ tone: 'error', text: 'Nothing changed.' })
    setBusy(true)
    try { onSaved(await api.editIncident(inc.public_id, body)); setMsg({ tone: 'success', text: 'Saved.' }) } catch (x) { setMsg({ tone: 'error', text: x instanceof Error ? x.message : 'Save failed.' }) } finally { setBusy(false) }
  }
  return (
    <Section title="Incident handling">
      <form onSubmit={(e) => void save(e)} className="grid gap-3 md:grid-cols-2">
        <Field label="Severity" htmlFor="inc-sev"><Select id="inc-sev" value={severity} onChange={(e) => setSeverity(e.target.value as Severity)}>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</Select></Field>
        <Field label="Incident owner" htmlFor="inc-owner"><Select id="inc-owner" value={owner} onChange={(e) => setOwner(e.target.value)}><option value="">Unassigned</option>{analysts.map((a) => <option key={a.public_id} value={a.public_id}>{a.full_name}</option>)}</Select></Field>
        <Field label="Affected hosts (comma separated)" htmlFor="inc-hosts"><Input id="inc-hosts" value={hosts} onChange={(e) => setHosts(e.target.value)} /></Field>
        <Field label="Affected accounts (comma separated)" htmlFor="inc-users"><Input id="inc-users" value={users} onChange={(e) => setUsers(e.target.value)} /></Field>
        <div className="md:col-span-2"><Field label="Impact assessment" htmlFor="inc-impact"><textarea id="inc-impact" rows={3} className={textareaClass} value={impact} onChange={(e) => setImpact(e.target.value)} /></Field></div>
        <div className="flex items-center gap-3 md:col-span-2"><Button type="submit" size="sm" loading={busy}>Save</Button>{msg && <span className={msg.tone === 'error' ? 'text-xs text-red-300' : 'text-xs text-emerald-300'}>{msg.text}</span>}</div>
      </form>
    </Section>
  )
}

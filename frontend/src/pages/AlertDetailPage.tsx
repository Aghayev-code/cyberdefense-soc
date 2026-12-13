import { ArrowLeft, CheckCheck, FileSearch, FolderPlus, RotateCcw, ShieldCheck, UserMinus, UserPlus } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { AlertStatusBadge, PriorityBadge, SlaIndicator } from '../components/alerts/AlertBadges'
import { ACK_LABEL, ALERT_STATUS_LABEL } from '../config/alerts'
import { EventDetailDrawer } from '../components/logs/EventDetailDrawer'
import { SeverityBadge, StatusText } from '../components/soc/badges'
import { TechniqueCard } from '../components/soc/TechniqueCard'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Card } from '../components/ui/Card'
import { Select } from '../components/ui/Field'
import { MentorNote } from '../components/ui/MentorNote'
import { Spinner } from '../components/ui/Spinner'
import { CATEGORY_LABEL } from '../config/soc'
import { api } from '../lib/api'
import { cn } from '../lib/cn'
import { formatDateTime, formatNumber, formatTimestamp, humanize, timeAgo } from '../lib/format'
import type { AlertDetail, AnalystRef, AssetContext } from '../lib/types'

const ACTIVITY_LABEL: Record<string, string> = {
  created: 'Alert raised',
  acknowledged: 'Acknowledged',
  assigned: 'Assigned',
  unassigned: 'Unassigned',
  investigation_started: 'Investigation started',
  note: 'Note',
  escalated: 'Escalated',
  resolved: 'Resolved',
  closed: 'Closed',
  reopened: 'Reopened',
  incident_created: 'Incident raised',
}

const CRIT_STYLE: Record<AssetContext['criticality'], string> = {
  critical: 'text-[color:var(--color-sev-critical)]',
  high: 'text-[color:var(--color-sev-high)]',
  medium: 'text-[color:var(--color-sev-medium)]',
  low: 'text-fg-muted',
}

export function AlertDetailPage() {
  const { alertId = '' } = useParams()
  const { user } = useAuth()
  const navigate = useNavigate()
  const [alert, setAlert] = useState<AlertDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [analysts, setAnalysts] = useState<AnalystRef[]>([])
  const [eventId, setEventId] = useState<string | null>(null)

  const load = useCallback(() => {
    api.alert(alertId).then(setAlert, (e: Error) => setError(e.message))
  }, [alertId])
  useEffect(load, [load])
  useEffect(() => {
    api.analysts().then(setAnalysts, () => setAnalysts([]))
  }, [])

  if (!user) return null
  if (error && !alert) return <div className="mx-auto max-w-[1500px] px-6 py-6"><Callout tone="error" title="Alert unavailable">{error}</Callout></div>
  if (!alert) return <div className="flex justify-center p-16"><Spinner /></div>

  const can = (p: string) => user.permissions.includes(p)
  const mine = alert.assigned_to?.public_id === user.public_id
  const openStatus = ['new', 'acknowledged', 'investigating', 'escalated'].includes(alert.status)
  const run = async (key: string, fn: () => Promise<AlertDetail | void>) => {
    setBusy(key)
    setActionError(null)
    try {
      const r = await fn()
      if (r) setAlert(r)
    } catch (e) {
      setActionError(e instanceof Error ? e.message : 'Action failed.')
    } finally {
      setBusy(null)
    }
  }
  const investigate = () => run('investigate', async () => {
    const r = await api.investigateAlert(alert.public_id)
    navigate(`/investigations/${r.investigation_id}`)
  })
  const withNote = (key: string, prompt: string, fn: (note: string) => Promise<AlertDetail>) => {
    const note = window.prompt(prompt)?.trim()
    if (!note) return
    if (note.length < 5) return setActionError('The note must be at least 5 characters.')
    void run(key, () => fn(note))
  }

  return (
    <div className="mx-auto max-w-[1500px] space-y-4 px-6 py-6">
      <Link to="/alerts" className="inline-flex items-center gap-1 text-xs text-fg-muted hover:text-fg">
        <ArrowLeft className="size-3.5" aria-hidden /> Alert queue
      </Link>

      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <PriorityBadge priority={alert.priority} score={alert.priority_score} />
            <span className="font-mono text-sm text-fg-subtle">{alert.public_id}</span>
            <SeverityBadge severity={alert.severity} />
            <AlertStatusBadge status={alert.status} />
            <SlaIndicator sla={alert.sla} />
          </div>
          <h2 className="mt-1.5 text-xl font-semibold">{alert.title}</h2>
          <p className="mt-1 text-xs text-fg-subtle">
            Raised {formatDateTime(alert.created_at, user.timezone)} ({timeAgo(alert.created_at)}) ·{' '}
            {alert.assigned_to ? <>Assigned to <span className="text-fg">{mine ? 'you' : alert.assigned_to.full_name}</span></> : 'Unassigned'}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {alert.status === 'new' && can('alerts:triage') && (
            <Button variant="secondary" loading={busy === 'ack'} onClick={() => void run('ack', () => api.acknowledgeAlert(alert.public_id))}>
              <CheckCheck className="size-4" aria-hidden /> Acknowledge
            </Button>
          )}
          {openStatus && can('alerts:triage') && !alert.assigned_to && (
            <Button variant="secondary" loading={busy === 'assign'} onClick={() => void run('assign', () => api.assignAlert(alert.public_id, user.public_id))}>
              <UserPlus className="size-4" aria-hidden /> Assign to me
            </Button>
          )}
          {openStatus && mine && !can('alerts:assign') && (
            <Button variant="ghost" loading={busy === 'release'} onClick={() => void run('release', () => api.assignAlert(alert.public_id, null))}>
              <UserMinus className="size-4" aria-hidden /> Release
            </Button>
          )}
          {openStatus && can('alerts:assign') && (
            <div className="w-56">
              <Select aria-label="Assign to" value={alert.assigned_to?.public_id ?? ''} disabled={busy !== null}
                onChange={(e) => void run('assign', () => api.assignAlert(alert.public_id, e.target.value || null))}>
                <option value="">Unassigned</option>
                {analysts.map((a) => <option key={a.public_id} value={a.public_id}>{a.full_name} ({a.open_alerts} open)</option>)}
              </Select>
            </div>
          )}
          {alert.investigation_id ? (
            <Link to={`/investigations/${alert.investigation_id}`} className="inline-flex h-9 items-center gap-1.5 rounded-md bg-accent px-4 text-sm font-medium text-canvas hover:bg-accent-strong">
              <FileSearch className="size-4" aria-hidden /> Open investigation
            </Link>
          ) : (
            ['new', 'acknowledged'].includes(alert.status) && can('investigations:work') && (!alert.assigned_to || mine) && (
              <Button loading={busy === 'investigate'} onClick={() => void investigate()}>
                <FileSearch className="size-4" aria-hidden /> Start investigation
              </Button>
            )
          )}
          {can('cases:manage') && (
            <Link to={`/cases?new=1&alert=${alert.public_id}`} className="inline-flex h-9 items-center gap-1.5 rounded-md border border-line-strong px-3 text-sm hover:bg-surface-2">
              <FolderPlus className="size-4" aria-hidden /> Open case
            </Link>
          )}
          {alert.status === 'resolved' && can('investigations:review') && (
            <Button variant="secondary" loading={busy === 'close'} onClick={() => withNote('close', 'Review note for closing this alert:', (n) => api.closeAlert(alert.public_id, n))}>
              <ShieldCheck className="size-4" aria-hidden /> Close after review
            </Button>
          )}
          {['resolved', 'closed'].includes(alert.status) && can('investigations:review') && (
            <Button variant="ghost" loading={busy === 'reopen'} onClick={() => withNote('reopen', 'Why is this alert being reopened?', (n) => api.reopenAlert(alert.public_id, n))}>
              <RotateCcw className="size-4" aria-hidden /> Reopen
            </Button>
          )}
        </div>
      </div>
      {actionError && <Callout tone="error">{actionError}</Callout>}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_400px]">
        <div className="min-w-0 space-y-4">
          <Card title="What happened">
            <p className="whitespace-pre-line text-sm text-fg">{alert.description}</p>
            <dl className="mt-4 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-3">
              <Fact k="First event">{formatTimestamp(alert.first_event_at, user.timezone)}</Fact>
              <Fact k="Last event">{formatTimestamp(alert.last_event_at, user.timezone)}</Fact>
              <Fact k="Log source">{alert.category ? CATEGORY_LABEL[alert.category] : '—'}</Fact>
              <Fact k="User">{alert.entity_user ? <Pivot to={`/logs?username=${encodeURIComponent(alert.entity_user)}`}>{alert.entity_user}</Pivot> : '—'}</Fact>
              <Fact k="Host">{alert.entity_host ? <Pivot to={`/logs?hostname=${encodeURIComponent(alert.entity_host)}`}>{alert.entity_host}</Pivot> : '—'}</Fact>
              <Fact k="Source → destination">
                {alert.entity_src_ip ? <Pivot to={`/logs?ip=${alert.entity_src_ip}`}>{alert.entity_src_ip}</Pivot> : '—'}
                {alert.entity_dst_ip && <> → <Pivot to={`/logs?ip=${alert.entity_dst_ip}`}>{alert.entity_dst_ip}</Pivot></>}
              </Fact>
            </dl>
          </Card>

          <Card title="Related events" description={`${formatNumber(alert.events_total)} event(s) matched the rule and are linked to this alert${alert.events_total > alert.events.length ? `; the first ${alert.events.length} are shown` : ''}. Click an event for the full record and raw log.`} bodyClassName="p-0">
            <div className="max-h-[480px] overflow-auto">
              <table className="w-full text-xs">
                <thead className="sticky top-0 bg-surface">
                  <tr className="border-b border-line text-left text-[10.5px] uppercase tracking-wider text-fg-subtle">
                    <th className="px-4 py-2 font-medium">Time</th>
                    <th className="px-2 py-2 font-medium">Code / action</th>
                    <th className="px-2 py-2 font-medium">Result</th>
                    <th className="px-2 py-2 font-medium">User</th>
                    <th className="px-2 py-2 font-medium">Host</th>
                    <th className="px-2 py-2 font-medium">Source → destination</th>
                    <th className="px-4 py-2 font-medium">Message</th>
                  </tr>
                </thead>
                <tbody>
                  {alert.events.map((e) => (
                    <tr key={e.public_id} tabIndex={0} className="cursor-pointer border-b border-line/50 hover:bg-surface-2"
                      onClick={() => setEventId(e.public_id)} onKeyDown={(k) => k.key === 'Enter' && setEventId(e.public_id)}>
                      <td className="whitespace-nowrap px-4 py-1.5 font-mono text-fg-muted">{formatTimestamp(e.timestamp, user.timezone)}</td>
                      <td className="whitespace-nowrap px-2 py-1.5"><span className="font-mono">{e.event_code ?? ''}</span> {e.action}</td>
                      <td className="px-2 py-1.5"><StatusText status={e.status} /></td>
                      <td className="px-2 py-1.5 font-mono">{e.username ?? ''}</td>
                      <td className="px-2 py-1.5 font-mono">{e.hostname ?? ''}</td>
                      <td className="whitespace-nowrap px-2 py-1.5 font-mono text-fg-muted">
                        {e.source_ip ?? ''}{e.destination_ip ? ` → ${e.destination_ip}${e.destination_port ? ':' + e.destination_port : ''}` : ''}
                      </td>
                      <td className="max-w-sm truncate px-4 py-1.5 text-fg-muted">{e.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>

          <ActivityCard alert={alert} timeZone={user.timezone} canNote={can('alerts:triage')} onSaved={setAlert} />
        </div>

        <div className="space-y-4">
          <Card title={`Why ${alert.priority}?`} description={`Priority score ${alert.priority_score}/100, calculated when the alert was raised.`}>
            <ul className="space-y-3">
              {alert.priority_factors.map((f) => (
                <li key={f.factor}>
                  <div className="flex items-baseline justify-between text-sm">
                    <span>{f.label}</span>
                    <span className="tabular-nums text-fg-muted">{f.points} / {f.max_points}</span>
                  </div>
                  <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-surface-3" aria-hidden>
                    <div className="h-full rounded-full bg-[color:var(--color-series)]" style={{ width: `${(f.points / f.max_points) * 100}%` }} />
                  </div>
                  <p className="mt-1 text-xs text-fg-muted">{f.explanation}</p>
                </li>
              ))}
            </ul>
          </Card>

          <Card title="SLA">
            <dl className="space-y-2 text-sm">
              <Fact k="Acknowledgement">
                {ACK_LABEL[alert.sla.ack_status]} · due {formatDateTime(alert.sla.ack_due_at, user.timezone)}
                {alert.acknowledged_at && <span className="text-fg-muted"> · done {formatDateTime(alert.acknowledged_at, user.timezone)}</span>}
              </Fact>
              <Fact k="Response"><SlaIndicator sla={alert.sla} /> · due {formatDateTime(alert.sla.due_at, user.timezone)}</Fact>
              {alert.attention.length > 0 && <Fact k="Needs attention"><span className="text-amber-300">{alert.attention.join(' · ')}</span></Fact>}
            </dl>
          </Card>

          <Card title="Entity context" description="From the asset inventory and identity directory.">
            {alert.identity ? (
              <div className="mb-3 rounded-md border border-line p-3 text-sm">
                <div className="flex items-center justify-between">
                  <span className="font-mono">{alert.identity.username}</span>
                  <span className={cn('text-xs', alert.identity.privileged ? 'text-amber-300' : 'text-fg-subtle')}>
                    {alert.identity.privileged ? 'Privileged · ' : ''}{alert.identity.account_type} account
                  </span>
                </div>
                <p className="mt-1 text-xs text-fg-muted">{alert.identity.display_name}, {alert.identity.title}, {alert.identity.department}</p>
                {alert.identity.primary_host && <p className="text-xs text-fg-muted">Assigned workstation: <span className="font-mono">{alert.identity.primary_host}</span></p>}
                {alert.identity.notes && <p className="mt-1 text-xs text-fg-subtle">{alert.identity.notes}</p>}
              </div>
            ) : alert.entity_user ? (
              <p className="mb-3 text-xs text-fg-subtle">No directory record for “{alert.entity_user}”. Unknown accounts deserve a closer look.</p>
            ) : null}
            {alert.assets.length === 0 ? (
              <p className="text-xs text-fg-subtle">No inventory record for the hosts or internal addresses involved.</p>
            ) : (
              <ul className="space-y-2">
                {alert.assets.map((a) => (
                  <li key={a.hostname} className="rounded-md border border-line p-3 text-sm">
                    <div className="flex items-center justify-between">
                      <span className="font-mono">{a.hostname}</span>
                      <span className={cn('text-xs font-medium', CRIT_STYLE[a.criticality])}>{a.criticality} criticality</span>
                    </div>
                    <p className="mt-0.5 text-[11px] text-fg-subtle">{humanize(a.role)} · {humanize(a.asset_type)} · {a.ip_address} · {a.network_zone} zone · {a.os}</p>
                    <p className="mt-1 text-xs text-fg-muted">{a.business_function}</p>
                    {a.notes && <p className="mt-1 text-xs text-fg-subtle">{a.notes}</p>}
                  </li>
                ))}
              </ul>
            )}
          </Card>

          {alert.rule && (
            <Card title="Detection">
              <Link to={`/detection-rules/${alert.rule.rule_id}`} className="text-sm font-medium text-accent hover:underline">{alert.rule.rule_id} · {alert.rule.title}</Link>
              <p className="mt-1 text-xs text-fg-muted">{alert.rule.logic}</p>
              <p className="mt-1 text-xs text-fg-subtle">
                Rule version at alert time: v{alert.rule.version_at_alert ?? '?'}
                {alert.rule.version_at_alert !== alert.rule.current_version && ` (now v${alert.rule.current_version})`} · confidence {alert.confidence}
              </p>
              {alert.rule.falsepositives.length > 0 && (
                <div className="mt-2 text-xs">
                  <span className="text-fg-subtle">Known false positives:</span>
                  <ul className="mt-0.5 list-disc pl-4 text-fg-muted">{alert.rule.falsepositives.map((f) => <li key={f}>{f}</li>)}</ul>
                </div>
              )}
            </Card>
          )}

          {alert.related_alerts.length > 0 && (
            <Card title="Related alerts" description="Same user, host or source within 7 days.">
              <ul className="space-y-2 text-sm">
                {alert.related_alerts.map((r) => (
                  <li key={r.public_id} className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <Link to={`/alerts/${r.public_id}`} className="font-mono text-xs text-accent hover:underline">{r.public_id}</Link>
                      <p className="truncate text-xs text-fg-muted">{r.title}</p>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5"><PriorityBadge priority={r.priority} /><AlertStatusBadge status={r.status} /></div>
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </div>
      </div>

      {alert.techniques.length > 0 && (
        <Card title="MITRE ATT&CK" description="How the mapped techniques appear in logs and what to verify.">
          <div className="grid gap-3 lg:grid-cols-2">
            {alert.techniques.map((t) => <TechniqueCard key={t.id} t={t} language={user.explanation_language} />)}
          </div>
        </Card>
      )}

      {alert.status === 'new' && (
        <MentorNote defaultLanguage={user.explanation_language}
          az="Alerti götürəndə əvvəlcə 'Acknowledge' et ki, komanda onun üzərində işlədiyini bilsin. Sonra əlaqəli eventlərə bax, entity kontekstini (asset kritikliyi, hesabın imtiyazları) yoxla və araşdırmanı başlat. Qərarı araşdırma bitəndən sonra ver."
          en="When you pick an alert up, acknowledge it first so the team knows it is being worked. Then read the related events, check the entity context (asset criticality, account privileges) and start an investigation. Decide on the verdict only when the investigation is complete." />
      )}

      <EventDetailDrawer eventId={eventId} timeZone={user.timezone} onClose={() => setEventId(null)}
        onPivot={(p) => navigate(`/logs?${p.key}=${encodeURIComponent(p.value)}`)} onOpenBatch={(b) => navigate(`/logs?batch=${b}`)} />
    </div>
  )
}

function Fact({ k, children }: { k: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-[11px] uppercase tracking-wider text-fg-subtle">{k}</dt>
      <dd className="text-fg">{children}</dd>
    </div>
  )
}

function Pivot({ to, children }: { to: string; children: ReactNode }) {
  return <Link to={to} className="font-mono text-accent hover:underline" title="Search these events in the Log Explorer">{children}</Link>
}

function ActivityCard({ alert, timeZone, canNote, onSaved }: { alert: AlertDetail; timeZone: string; canNote: boolean; onSaved: (a: AlertDetail) => void }) {
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (note.trim().length < 5) return setError('Notes must be at least 5 characters.')
    setBusy(true)
    setError(null)
    try {
      onSaved(await api.alertNote(alert.public_id, note.trim()))
      setNote('')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save the note.')
    } finally {
      setBusy(false)
    }
  }
  return (
    <Card title="Activity" description="Append-only history of this alert.">
      <ol className="relative space-y-3 border-l border-line pl-4">
        {alert.activity.map((a, i) => (
          <li key={i} className="text-sm">
            <span className="absolute -left-[5px] mt-1.5 size-2.5 rounded-full border border-line-strong bg-surface-3" aria-hidden />
            <div className="flex flex-wrap items-baseline gap-x-2">
              <span className="font-medium">{ACTIVITY_LABEL[a.action] ?? humanize(a.action)}</span>
              {a.from_status && a.to_status && a.from_status !== a.to_status && (
                <span className="text-xs text-fg-subtle">{ALERT_STATUS_LABEL[a.from_status]} → {ALERT_STATUS_LABEL[a.to_status]}</span>
              )}
              {(a.action === 'assigned' || a.action === 'unassigned') && (
                <span className="text-xs text-fg-subtle">{String(a.details.from ?? 'nobody')} → {String(a.details.to ?? 'nobody')}</span>
              )}
              <span className="text-xs text-fg-subtle">{a.actor ? a.actor.full_name : 'Detection engine'} · {formatDateTime(a.created_at, timeZone)}</span>
            </div>
            {a.note && <p className="mt-0.5 whitespace-pre-line text-xs text-fg-muted">{a.note}</p>}
          </li>
        ))}
      </ol>
      {canNote && (
        <form onSubmit={(e) => void submit(e)} className="mt-4 space-y-2">
          <textarea aria-label="Add a note" value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} rows={2}
            placeholder="Add a triage note (what you checked, what you found)…"
            className="w-full resize-y rounded-md border border-line-strong bg-canvas p-2 text-sm text-fg focus:border-accent focus:outline-none" />
          {error && <p className="text-xs text-rose-300">{error}</p>}
          <Button size="sm" type="submit" loading={busy} disabled={!note.trim()}>Add note</Button>
        </form>
      )}
    </Card>
  )
}

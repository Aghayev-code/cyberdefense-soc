import { ArrowLeft } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { PriorityBadge, AlertStatusBadge } from '../components/alerts/AlertBadges'
import { MitrePanel, DestinationPanel, SourcePanel, UserHostPanel } from '../components/investigation/ContextPanels'
import { CorrelationPanel } from '../components/investigation/CorrelationPanel'
import { DecisionPanel } from '../components/investigation/DecisionPanel'
import { RelatedEventsPanel } from '../components/investigation/EventPanels'
import { TimelinePanel } from '../components/investigation/TimelinePanel'
import { EvaluationView } from '../components/investigation/EvaluationView'
import { CollectDialog, Panel, type CollectRequest } from '../components/investigation/shared'
import { EvidencePanel, NotesPanel } from '../components/investigation/WorkPanels'
import { VerdictPanel } from '../components/investigation/ConclusionPanel'
import { EventDetailDrawer } from '../components/logs/EventDetailDrawer'
import { SeverityBadge } from '../components/soc/badges'
import { Callout } from '../components/ui/Callout'
import { MentorNote } from '../components/ui/MentorNote'
import { Spinner } from '../components/ui/Spinner'
import { api } from '../lib/api'
import { formatDateTime, formatNumber, timeAgo } from '../lib/format'
import type { InvestigationWorkspace } from '../lib/types'

const SECTIONS: [string, string][] = [
  ['overview', 'Alert Overview'], ['decisions', 'Decision Points'], ['related-events', 'Related Events'], ['timeline', 'Timeline'], ['source', 'Source'],
  ['destination', 'Destination'], ['user-host', 'User / Host'], ['correlation', 'Correlation'], ['mitre', 'MITRE ATT&CK'],
  ['evidence', 'Evidence'], ['notes', 'Notes & Checklist'], ['verdict', 'Conclusion'],
]

export function InvestigationWorkspacePage() {
  const { investigationId = '' } = useParams()
  const { user } = useAuth()
  const navigate = useNavigate()
  const [ws, setWs] = useState<InvestigationWorkspace | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [collect, setCollect] = useState<CollectRequest | null>(null)
  const [eventId, setEventId] = useState<string | null>(null)

  const load = useCallback(() => {
    api.investigation(investigationId).then(setWs, (e: Error) => setError(e.message))
  }, [investigationId])
  useEffect(load, [load])

  if (!user) return null
  if (error && !ws) return <div className="mx-auto max-w-[1500px] px-6 py-6"><Callout tone="error" title="Investigation unavailable">{error}</Callout></div>
  if (!ws) return <div className="flex justify-center p-16"><Spinner /></div>

  const a = ws.alert_detail
  const patch = (p: Partial<InvestigationWorkspace>) => setWs((w) => (w ? { ...w, ...p } : w))
  const ctx = { ws, timeZone: user.timezone, onUpdate: setWs, requestCollect: setCollect, onOpenEvent: setEventId }
  const submitted = ws.status !== 'open'
  const canReview = submitted && user.permissions.includes('investigations:review')

  return (
    <div className="mx-auto max-w-[1500px] px-6 py-6">
      <Link to="/investigations" className="inline-flex items-center gap-1 text-xs text-fg-muted hover:text-fg">
        <ArrowLeft className="size-3.5" aria-hidden /> Investigations
      </Link>
      <div className="mt-2 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm text-fg-subtle">{ws.public_id}</span>
            <span className="rounded bg-surface-3 px-2 py-0.5 text-[11px] uppercase tracking-wider text-fg-muted">{ws.status}</span>
            <PriorityBadge priority={a.priority} score={a.priority_score} />
            <SeverityBadge severity={a.severity} />
            <AlertStatusBadge status={a.status} />
          </div>
          <h2 className="mt-1.5 text-xl font-semibold">{a.title}</h2>
          <p className="mt-1 text-xs text-fg-subtle">
            Opened {formatDateTime(ws.opened_at, user.timezone)} ({timeAgo(ws.opened_at)}) by {ws.analyst?.full_name ?? 'unknown'} ·
            alert <Link to={`/alerts/${a.public_id}`} className="font-mono text-accent hover:underline">{a.public_id}</Link>
            {ws.playbook && <> · playbook <Link to={`/playbooks#${ws.playbook.key}`} className="text-accent hover:underline">{ws.playbook.name}</Link></>}
          </p>
        </div>
      </div>
      {!ws.can_edit && !submitted && <Callout tone="info" className="mt-3">Read-only: this investigation belongs to {ws.analyst?.full_name}.</Callout>}
      {ws.scenario && (
        <Callout tone="info" className="mt-3" title={`Training scenario ${ws.scenario.key}: ${ws.scenario.title}`}>
          {submitted ? <>Submitted. <Link to={`/learning/scenarios/${ws.scenario.key}#answer-key`} className="underline">Open the scenario debrief</Link> for the answer key and mentor feedback.</>
            : <>Tasks: {ws.scenario.tasks.join(' · ')}. The answer key is revealed after you submit.</>}
        </Callout>
      )}

      <div className="mt-5 grid gap-5 xl:grid-cols-[190px_1fr]">
        <nav aria-label="Investigation sections" className="hidden xl:block">
          <ol className="sticky top-20 space-y-0.5 text-xs">
            {submitted && <li><a href="#evaluation" className="block rounded px-2 py-1 font-medium text-accent hover:bg-surface-2">Evaluation</a></li>}
            {SECTIONS.map(([id, label], i) => (
              <li key={id}><a href={`#${id}`} className="block rounded px-2 py-1 text-fg-muted hover:bg-surface-2 hover:text-fg"><span className="mr-1.5 font-mono text-fg-subtle">{String(i + 1).padStart(2, '0')}</span>{label}</a></li>
            ))}
          </ol>
        </nav>
        <div className="min-w-0 space-y-5">
          {submitted && <EvaluationView ws={ws} language={user.explanation_language} canReview={canReview} timeZone={user.timezone} onUpdate={setWs} />}

          <Panel id="overview" n={1} title="Alert Overview" description={a.rule ? `${a.rule.rule_id} · ${a.rule.title} (v${a.rule.version_at_alert ?? a.rule.current_version})` : 'Rule unavailable'}>
            <p className="text-sm">{a.description}</p>
            <dl className="mt-3 grid gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
              <div><dt className="text-fg-subtle">First / last event</dt><dd>{formatDateTime(a.first_event_at, user.timezone)} → {formatDateTime(a.last_event_at, user.timezone)}</dd></div>
              <div><dt className="text-fg-subtle">Events</dt><dd>{formatNumber(a.events_total)}{a.aggregate_value !== null && ` (aggregate ${a.aggregate_value})`}</dd></div>
              <div><dt className="text-fg-subtle">Entities</dt><dd className="font-mono">{[a.entity_user, a.entity_host, a.entity_src_ip, a.entity_dst_ip].filter(Boolean).join(' · ') || '–'}</dd></div>
              <div><dt className="text-fg-subtle">Detection logic</dt><dd>{a.rule?.logic ?? '–'}</dd></div>
            </dl>
            {a.rule && a.rule.falsepositives.length > 0 && (
              <p className="mt-3 text-xs text-fg-muted"><span className="text-fg-subtle">Known benign causes the rule author lists:</span> {a.rule.falsepositives.join('; ')}</p>
            )}
            {ws.playbook && !submitted && (
              <MentorNote className="mt-4" defaultLanguage={user.explanation_language} title="Michael Carter · playbook brief"
                az={ws.playbook.az_summary} en={`${ws.playbook.objective} Work through the checklist in panel 10 and collect evidence for every fact your verdict depends on.`} />
            )}
          </Panel>
          <DecisionPanel ws={ws} onChange={(decisions) => patch({ decisions })} />
          <RelatedEventsPanel {...ctx} />
          <TimelinePanel {...ctx} />
          <div className="grid gap-5 lg:grid-cols-2">
            <SourcePanel {...ctx} />
            <DestinationPanel {...ctx} />
          </div>
          <UserHostPanel {...ctx} />
          <CorrelationPanel {...ctx} />
          <MitrePanel ws={ws} onSaved={(sel) => patch({ mitre_selected: sel })} />
          <EvidencePanel ws={ws} timeZone={user.timezone} onUpdate={setWs} requestCollect={setCollect} />
          <NotesPanel ws={ws} timeZone={user.timezone} onSaved={patch} />
          <VerdictPanel ws={ws} timeZone={user.timezone} onSubmitted={(w) => { setWs(w); window.setTimeout(() => document.getElementById('evaluation')?.scrollIntoView({ block: 'start' }), 50) }} />
        </div>
      </div>

      <CollectDialog req={collect} onClose={() => setCollect(null)} />
      <EventDetailDrawer eventId={eventId} timeZone={user.timezone} onClose={() => setEventId(null)}
        onPivot={(p) => navigate(`/logs?${p.key}=${encodeURIComponent(p.value)}`)} onOpenBatch={(b) => navigate(`/logs?batch=${b}`)} />
    </div>
  )
}

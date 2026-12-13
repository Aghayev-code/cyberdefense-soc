import { ExternalLink, Link2, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { CATEGORY_LABEL, SEVERITIES, SEVERITY_LABEL } from '../../config/soc'
import { cn } from '../../lib/cn'
import { formatDateTime, formatTimestamp } from '../../lib/format'
import {
  EMPTY_FILTERS, GROUP_COLOR, GROUP_LABEL, applyFilters, distinct, findGaps, formatGap, isEvent,
  type EventEntry, type TimelineFilters,
} from '../../lib/timeline'
import type { ActivityGroup, LogCategory } from '../../lib/types'
import { SeverityBadge, StatusText } from '../soc/badges'
import { Button } from '../ui/Button'
import { Select } from '../ui/Field'
import type { Ctx } from './EventPanels'
import { Panel } from './shared'

type View = 'timeline' | 'raw' | 'correlated'

const VIEWS: { key: View; label: string }[] = [
  { key: 'timeline', label: 'Timeline' },
  { key: 'raw', label: 'Raw events' },
  { key: 'correlated', label: 'Correlated' },
]

const MARK_LABEL = { alert_raised: 'Alert raised', investigation_opened: 'Investigation opened', submitted: 'Investigation submitted' }

function Tags({ t }: { t: EventEntry }) {
  return (
    <span className="ml-2 inline-flex flex-wrap gap-1 align-middle">
      {t.in_alert && <span className="rounded bg-surface-3 px-1 text-[9.5px] text-fg-subtle">alert</span>}
      {t.correlated && <span className="rounded bg-indigo-950 px-1 text-[9.5px] text-indigo-200">correlated</span>}
      {t.evidence_id && <a href={`#${t.evidence_id}`} className="rounded bg-emerald-950 px-1 font-mono text-[9.5px] text-emerald-300">{t.evidence_id}</a>}
    </span>
  )
}

function EventDetails({ t, ctx }: { t: EventEntry; ctx: Ctx }) {
  const e = t.event
  const rows: [string, string | null][] = [
    ['Event ID', e.public_id], ['Source', `${CATEGORY_LABEL[e.category] ?? e.category} · ${e.data_source}`],
    ['Type', `${e.event_type.replace(/_/g, ' ')} · ${e.event_code ?? ''} ${e.action}`], ['User', e.username], ['Host', e.hostname],
    ['Network', e.source_ip || e.destination_ip ? `${e.source_ip ?? '?'} → ${e.destination_ip ?? '?'}${e.destination_port ? ':' + e.destination_port : ''}` : null],
  ]
  return (
    <div className="mt-1.5 rounded-md border border-line bg-surface-2 p-3">
      <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-2">
        {rows.filter(([, v]) => v).map(([k, v]) => (
          <div key={k} className="flex gap-2"><dt className="w-20 shrink-0 text-fg-subtle">{k}</dt><dd className="min-w-0 break-words font-mono">{v}</dd></div>
        ))}
        <div className="flex gap-2"><dt className="w-20 shrink-0 text-fg-subtle">Result</dt><dd><StatusText status={e.status} /> · <SeverityBadge severity={e.severity} /></dd></div>
      </dl>
      <p className="mt-2 text-fg-muted">{e.message}</p>
      <Button size="sm" variant="ghost" className="mt-1 -ml-2" onClick={() => ctx.onOpenEvent(e.public_id)}><ExternalLink className="size-3.5" aria-hidden /> Open the raw log</Button>
    </div>
  )
}

export function TimelinePanel(ctx: Ctx) {
  const [view, setView] = useState<View>('timeline')
  const [f, setF] = useState<TimelineFilters>(EMPTY_FILTERS)
  const [open, setOpen] = useState<string | null>(null)
  const all = ctx.ws.timeline
  const events = all.filter(isEvent)
  const shown = applyFilters(all, f)
  const shownEvents = shown.filter(isEvent)
  const gapAfter = new Map(findGaps(shown).map((g) => [g.afterIndex, g.minutes]))
  const set = (k: keyof TimelineFilters, v: string | boolean) => setF((x) => ({ ...x, [k]: v }))
  const filtered = f.category || f.severity || f.user || f.host || f.group

  const categories = distinct(all, (t) => t.event.category) as LogCategory[]
  const groups = distinct(all, (t) => t.group) as ActivityGroup[]
  const users = distinct(all, (t) => t.event.username)
  const hosts = distinct(all, (t) => t.event.hostname)

  const toggle = (id: string) => setOpen((o) => (o === id ? null : id))

  return (
    <Panel id="timeline" n={3} title="Timeline"
      description="The alert's events, the events you collected and the correlated events you marked meaningful, in the order they happened.">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex rounded-md border border-line-strong p-0.5 text-xs" role="group" aria-label="Timeline view">
          {VIEWS.map((v) => (
            <button key={v.key} type="button" aria-pressed={view === v.key} onClick={() => setView(v.key)}
              className={cn('rounded px-2.5 py-1 font-medium', view === v.key ? 'bg-surface-3 text-fg' : 'text-fg-subtle hover:text-fg-muted')}>
              {v.label}
            </button>
          ))}
        </div>
        <span className="text-[11px] text-fg-subtle">{shownEvents.length} of {events.length} event(s)</span>
      </div>

      <div className="mb-3 grid gap-2 sm:grid-cols-3">
        <Select aria-label="Filter by log source" value={f.category} onChange={(e) => set('category', e.target.value)}>
          <option value="">All sources</option>
          {categories.map((c) => <option key={c} value={c}>{CATEGORY_LABEL[c] ?? c}</option>)}
        </Select>
        <Select aria-label="Filter by activity" value={f.group} onChange={(e) => set('group', e.target.value)}>
          <option value="">All activity</option>
          {groups.map((g) => <option key={g} value={g}>{GROUP_LABEL[g]}</option>)}
        </Select>
        <Select aria-label="Filter by severity" value={f.severity} onChange={(e) => set('severity', e.target.value)}>
          <option value="">Any severity</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
        </Select>
        <Select aria-label="Filter by user" value={f.user} onChange={(e) => set('user', e.target.value)}>
          <option value="">Any user</option>
          {users.map((u) => <option key={u} value={u}>{u}</option>)}
        </Select>
        <Select aria-label="Filter by host" value={f.host} onChange={(e) => set('host', e.target.value)}>
          <option value="">Any host</option>
          {hosts.map((h) => <option key={h} value={h}>{h}</option>)}
        </Select>
        <div className="flex items-center gap-2">
          <label className="flex items-center gap-1.5 text-xs text-fg-muted">
            <input type="checkbox" checked={f.showMarks} onChange={(e) => set('showMarks', e.target.checked)} /> Analyst actions
          </label>
          {filtered && <button type="button" className="text-xs text-accent hover:underline" onClick={() => setF({ ...EMPTY_FILTERS, showMarks: f.showMarks })}>Clear</button>}
        </div>
      </div>

      {view === 'timeline' && (
        <>
          <ul className="mb-2 flex flex-wrap gap-3 text-[11px] text-fg-subtle" aria-label="Marker legend">
            {(Object.keys(GROUP_LABEL) as ActivityGroup[]).map((g) => (
              <li key={g} className="flex items-center gap-1"><span className={cn('size-2.5 rounded-full border', GROUP_COLOR[g])} aria-hidden />{GROUP_LABEL[g]}</li>
            ))}
          </ul>
          {shown.length === 0 ? <p className="text-xs text-fg-subtle">No events match these filters.</p> : (
            <div className="max-h-[520px] overflow-auto pl-2">
            <ol className="relative space-y-1.5 border-l border-line pl-4">
              {shown.map((t, i) => (
                <li key={isEvent(t) ? t.event.public_id : `${t.kind}-${i}`} className="text-xs">
                  {isEvent(t) ? (
                    <>
                      <span className={cn('absolute -left-[5px] mt-1 size-2.5 rounded-full border', GROUP_COLOR[t.group])} aria-hidden />
                      <button type="button" onClick={() => toggle(t.event.public_id)} aria-expanded={open === t.event.public_id}
                        className="text-left hover:text-fg" title={GROUP_LABEL[t.group]}>
                        <span className="font-mono text-fg-muted">{formatTimestamp(t.at, ctx.timeZone)}</span>{' '}
                        <span className="text-fg-subtle">[{CATEGORY_LABEL[t.event.category] ?? t.event.category}]</span>{' '}
                        <span className="font-mono">{t.event.event_code ?? ''}</span> {t.event.action}
                        {t.event.status === 'failure' && <span className="text-rose-300"> · failed</span>}
                        {t.event.username && <> · <span className="font-mono">{t.event.username}</span></>}
                        {t.event.hostname && <> · <span className="font-mono">{t.event.hostname}</span></>}
                        {t.event.destination_ip && <> · → <span className="font-mono">{t.event.destination_ip}{t.event.destination_port ? ':' + t.event.destination_port : ''}</span></>}
                      </button>
                      <Tags t={t} />
                      {open === t.event.public_id && <EventDetails t={t} ctx={ctx} />}
                    </>
                  ) : (
                    <span className="text-accent">
                      <span className="absolute -left-[5px] mt-1 size-2.5 rounded-full border border-accent bg-accent-soft" aria-hidden />
                      <span className="font-mono">{formatDateTime(t.at, ctx.timeZone)}</span> · {MARK_LABEL[t.kind]}
                    </span>
                  )}
                  {gapAfter.has(i) && (
                    <div className="my-1.5 -ml-4 border-y border-dashed border-amber-900/60 py-1 pl-4 text-[11px] text-amber-300/90" role="note">
                      No events for {formatGap(gapAfter.get(i)!)}. A silence can be normal (nobody working) or mean the logs are incomplete.
                    </div>
                  )}
                </li>
              ))}
            </ol>
            </div>
          )}
        </>
      )}

      {view === 'raw' && (
        shownEvents.length === 0 ? <p className="text-xs text-fg-subtle">No events match these filters.</p> : (
          <div className="max-h-[520px] overflow-auto rounded-md border border-line bg-surface-2 p-2 font-mono text-[11px] leading-relaxed">
            {shownEvents.map((t) => (
              <button key={t.event.public_id} type="button" onClick={() => ctx.onOpenEvent(t.event.public_id)} title="Open the full record and raw log"
                className="block w-full truncate rounded px-1 text-left text-fg-muted hover:bg-surface-3 hover:text-fg">
                {t.at} {t.event.data_source} {t.event.hostname ?? '-'} {t.event.username ?? '-'} {t.event.event_code ?? t.event.action} {t.event.message}
              </button>
            ))}
          </div>
        )
      )}

      {view === 'correlated' && <CorrelatedView events={shownEvents} ctx={ctx} />}
    </Panel>
  )
}

function CorrelatedView({ events, ctx }: { events: EventEntry[]; ctx: Ctx }) {
  const sections: { title: string; icon: typeof Link2; rows: EventEntry[]; empty: string }[] = [
    { title: 'Alert events', icon: ShieldCheck, rows: events.filter((t) => t.in_alert), empty: 'No alert events match the filters.' },
    { title: 'Correlated events you marked meaningful', icon: Link2, rows: events.filter((t) => t.correlated && !t.in_alert),
      empty: 'None yet. In 07 Event Correlation, mark the related events that matter for this alert.' },
    { title: 'Other collected evidence', icon: ShieldCheck, rows: events.filter((t) => !t.in_alert && !t.correlated && t.evidence_id), empty: 'None.' },
  ]
  return (
    <div className="space-y-4">
      {sections.map((s) => (
        <section key={s.title}>
          <h4 className="mb-1 flex items-center gap-1.5 text-xs font-semibold"><s.icon className="size-3.5 text-fg-subtle" aria-hidden />{s.title} <span className="font-normal text-fg-subtle">({s.rows.length})</span></h4>
          {s.rows.length === 0 ? <p className="text-xs text-fg-subtle">{s.empty}</p> : (
            <ul className="space-y-1 text-xs">
              {s.rows.map((t) => (
                <li key={t.event.public_id} className="flex flex-wrap items-center gap-x-2">
                  <span className={cn('size-2 rounded-full border', GROUP_COLOR[t.group])} aria-hidden />
                  <button type="button" className="font-mono text-fg-muted hover:text-accent hover:underline" onClick={() => ctx.onOpenEvent(t.event.public_id)}>{formatTimestamp(t.at, ctx.timeZone)}</button>
                  <span><span className="font-mono">{t.event.event_code ?? ''}</span> {t.event.action}</span>
                  <span className="font-mono text-fg-muted">{[t.event.username, t.event.hostname, t.event.destination_ip].filter(Boolean).join(' · ')}</span>
                  {ctx.ws.correlation_judgements[t.event.public_id]?.note && <span className="text-fg-subtle">“{ctx.ws.correlation_judgements[t.event.public_id]?.note}”</span>}
                </li>
              ))}
            </ul>
          )}
        </section>
      ))}
    </div>
  )
}

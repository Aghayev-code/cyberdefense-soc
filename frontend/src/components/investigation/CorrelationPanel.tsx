import { Check, ChevronDown, Info, Plus, Scale, Search, ThumbsDown, ThumbsUp, X } from 'lucide-react'
import { useState } from 'react'
import { CATEGORY_LABEL } from '../../config/soc'
import { api } from '../../lib/api'
import { cn } from '../../lib/cn'
import { formatDateTime, formatTimestamp } from '../../lib/format'
import { GROUP_COLOR, GROUP_LABEL } from '../../lib/timeline'
import type { CorrelationConfidence, CorrelationCriterion, EventSummary, PairExplanation, RelatedEvent, RelatedResult } from '../../lib/types'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { Input, Select } from '../ui/Field'
import { ManualPivot, type Ctx } from './EventPanels'
import { Panel } from './shared'

const CONF_TONE: Record<CorrelationConfidence, string> = {
  high: 'border-sky-700 bg-sky-950/60 text-sky-200',
  medium: 'border-slate-600 bg-slate-800/60 text-slate-200',
  low: 'border-line-strong text-fg-subtle',
  none: 'border-line text-fg-subtle',
}

type Show = 'all' | 'open' | 'meaningful' | 'not'

function ConfidenceBadge({ score, confidence }: { score: number; confidence: CorrelationConfidence }) {
  return (
    <span className={cn('inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10.5px] font-medium', CONF_TONE[confidence])}
      title="How strongly this event is related to the alert. It does not say whether the activity is malicious.">
      {score}/100 · {confidence === 'none' ? 'not correlated' : `${confidence} confidence`}
    </span>
  )
}

export function CriteriaTable({ criteria }: { criteria: CorrelationCriterion[] }) {
  return (
    <table className="w-full text-xs">
      <thead>
        <tr className="text-left text-[10.5px] uppercase tracking-wider text-fg-subtle">
          <th className="py-1 pr-2 font-medium">Criterion</th><th className="py-1 pr-2 font-medium">Why</th><th className="py-1 text-right font-medium">Points</th>
        </tr>
      </thead>
      <tbody>
        {criteria.map((c) => (
          <tr key={c.key} className="border-t border-line/60 align-top">
            <td className="whitespace-nowrap py-1 pr-2">
              {c.matched ? <Check className="mr-1 inline size-3.5 text-emerald-400" aria-label="matched" /> : <X className="mr-1 inline size-3.5 text-fg-subtle" aria-label="not matched" />}
              {c.label}
            </td>
            <td className="py-1 pr-2 text-fg-muted">{c.detail}</td>
            <td className="py-1 text-right font-mono">{c.points}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function eventLine(e: EventSummary) {
  return [e.event_code, e.action, e.username, e.hostname, e.source_ip && e.destination_ip ? `${e.source_ip} → ${e.destination_ip}` : e.source_ip ?? e.destination_ip]
    .filter(Boolean).join(' · ')
}

export function CorrelationPanel(ctx: Ctx) {
  const id = ctx.ws.public_id
  const [minutes, setMinutes] = useState(120)
  const [result, setResult] = useState<RelatedResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  const [notes, setNotes] = useState<Record<string, string>>({})
  const [saving, setSaving] = useState<string | null>(null)
  const [show, setShow] = useState<Show>('all')

  const find = async () => {
    setBusy(true)
    setError(null)
    try {
      setResult(await api.correlationRelated(id, minutes))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const judge = async (item: RelatedEvent, meaningful: boolean | null) => {
    const eid = item.event.public_id
    setSaving(eid)
    setError(null)
    try {
      const note = notes[eid] ?? item.judgement?.note ?? ''
      const r = await api.judgeCorrelation(id, eid, meaningful, meaningful === null ? '' : note)
      setResult((res) => res && { ...res, items: res.items.map((x) => (x.event.public_id === eid ? { ...x, judgement: r.correlation_judgements[eid] ?? null } : x)) })
      ctx.onUpdate(await api.investigation(id))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setSaving(null)
    }
  }

  const collect = (e: EventSummary) => ctx.requestCollect({
    title: 'Collect log event as evidence',
    subject: `${e.public_id} · ${e.event_code ?? ''} ${e.action} · ${e.message}`,
    run: async (description, finding) => ctx.onUpdate(await api.addEventEvidence(id, { event_id: e.public_id, description, related_finding: finding })),
  })

  const items = (result?.items ?? []).filter((x) => show === 'all' ? true : show === 'open' ? !x.judgement
    : show === 'meaningful' ? x.judgement?.meaningful === true : x.judgement?.meaningful === false)
  const judgedCount = (result?.items ?? []).filter((x) => x.judgement).length

  return (
    <Panel id="correlation" n={7} title="Event Correlation"
      description="Find events that share a user, host, IP address, process or indicator with the alert, see why they are linked, and decide whether each link matters.">
      <div className="space-y-6">
        <section aria-labelledby="auto-h">
          <h4 id="auto-h" className="text-xs font-semibold">Automatically related events</h4>
          <Callout tone="info" className="mt-2">
            The score shows how strongly an event is <em>related</em> to the alert, not whether it is malicious. Time alone never links two events: they must share a user, host, IP, process or indicator. You decide which links are meaningful.
          </Callout>
          <div className="mt-3 flex flex-wrap items-end gap-2">
            <div className="w-44">
              <Select aria-label="Correlation time window" value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
                <option value={30}>±30 minutes</option><option value={120}>±2 hours</option><option value={360}>±6 hours</option><option value={1440}>±24 hours</option>
              </Select>
            </div>
            <Button onClick={find} loading={busy}><Search className="size-4" aria-hidden /> Find related events</Button>
          </div>
          {error && <Callout tone="error" className="mt-3">{error}</Callout>}
          {result && (
            <div className="mt-3 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-fg-muted">
                <span>
                  {result.total} related event(s) between {formatDateTime(result.window_start, ctx.timeZone)} and {formatDateTime(result.window_end, ctx.timeZone)},
                  compared with the alert's {result.anchor_count} event(s). Judged: {judgedCount}.
                </span>
                <Select aria-label="Show related events" value={show} onChange={(e) => setShow(e.target.value as Show)} className="!w-48">
                  <option value="all">Show all</option><option value="open">Not judged yet</option>
                  <option value="meaningful">Marked meaningful</option><option value="not">Marked not meaningful</option>
                </Select>
              </div>
              <details className="rounded-md border border-line px-3 py-2 text-xs">
                <summary className="cursor-pointer text-fg-muted"><Info className="mr-1 inline size-3.5" aria-hidden />How is the score calculated?</summary>
                <ul className="mt-2 grid gap-1 sm:grid-cols-2">
                  {Object.entries(result.weights).map(([k, v]) => <li key={k}><span className="font-mono">{v}</span> · {k.replace(/_/g, ' ')}</li>)}
                  <li>Time: {result.time_points.map((t) => `${t.points} within ${t.within_minutes} min`).join(', ')}</li>
                </ul>
                <p className="mt-1 text-fg-subtle">Maximum 100. High confidence from {result.thresholds.high}, medium from {result.thresholds.medium}.</p>
              </details>
              {items.length === 0 ? <p className="text-xs text-fg-subtle">{result.total === 0 ? 'No events share an entity with this alert in the window. Try a wider window.' : 'Nothing in this view.'}</p> : (
                <ul className="max-h-[560px] space-y-1.5 overflow-auto pr-1">
                  {items.map((x) => {
                    const e = x.event
                    const expanded = open === e.public_id
                    const j = x.judgement
                    return (
                      <li key={e.public_id} className={cn('rounded-md border px-3 py-2 text-xs',
                        j?.meaningful === true ? 'border-emerald-900 bg-emerald-950/20' : j?.meaningful === false ? 'border-line opacity-75' : 'border-line')}>
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="min-w-0">
                            <span className={cn('mr-1.5 inline-block size-2 rounded-full border align-middle', GROUP_COLOR[x.group])} title={GROUP_LABEL[x.group]} aria-hidden />
                            <button type="button" className="font-mono text-fg-muted hover:text-accent hover:underline" onClick={() => ctx.onOpenEvent(e.public_id)}>{formatTimestamp(e.timestamp, ctx.timeZone)}</button>{' '}
                            <span className="text-fg-subtle">[{CATEGORY_LABEL[e.category] ?? e.category}]</span>{' '}
                            <span className="font-mono">{eventLine(e)}</span>
                            <div className="mt-1 flex flex-wrap gap-1">
                              {x.criteria.filter((c) => c.matched).map((c) => <span key={c.key} className="rounded bg-surface-3 px-1.5 py-0.5 text-[10.5px] text-fg-muted">{c.label}</span>)}
                            </div>
                          </div>
                          <ConfidenceBadge score={x.score} confidence={x.confidence} />
                        </div>
                        <div className="mt-2 flex flex-wrap items-center gap-1.5">
                          <Button size="sm" variant="ghost" onClick={() => setOpen(expanded ? null : e.public_id)} aria-expanded={expanded}>
                            <ChevronDown className={cn('size-3.5 transition-transform', !expanded && '-rotate-90')} aria-hidden /> Why?
                          </Button>
                          {ctx.ws.can_edit ? (
                            <>
                              <Button size="sm" variant={j?.meaningful === true ? 'primary' : 'secondary'} aria-pressed={j?.meaningful === true}
                                loading={saving === e.public_id} onClick={() => judge(x, j?.meaningful === true ? null : true)}>
                                <ThumbsUp className="size-3.5" aria-hidden /> Meaningful
                              </Button>
                              <Button size="sm" variant={j?.meaningful === false ? 'primary' : 'secondary'} aria-pressed={j?.meaningful === false}
                                disabled={saving === e.public_id} onClick={() => judge(x, j?.meaningful === false ? null : false)}>
                                <ThumbsDown className="size-3.5" aria-hidden /> Not meaningful
                              </Button>
                            </>
                          ) : j && <span className="text-fg-muted">Judged {j.meaningful ? 'meaningful' : 'not meaningful'}</span>}
                          {x.evidence_id || ctx.ws.evidence.some((v) => v.source_ref === e.public_id && !v.retracted_at) ? (
                            <span className="inline-flex items-center gap-1 text-emerald-300"><Check className="size-3" aria-hidden />collected</span>
                          ) : ctx.ws.can_edit && (
                            <Button size="sm" variant="ghost" onClick={() => collect(e)}><Plus className="size-3.5" aria-hidden /> Collect as evidence</Button>
                          )}
                        </div>
                        {expanded && (
                          <div className="mt-2 space-y-2 rounded-md bg-surface-2 p-2">
                            <CriteriaTable criteria={x.criteria} />
                            {ctx.ws.can_edit ? (
                              <div className="flex flex-wrap items-end gap-2">
                                <div className="min-w-56 flex-1">
                                  <Input aria-label={`Note for ${e.public_id}`} maxLength={500} placeholder="Why does this link matter, or not? (optional)"
                                    value={notes[e.public_id] ?? j?.note ?? ''} onChange={(ev) => setNotes((n) => ({ ...n, [e.public_id]: ev.target.value }))} />
                                </div>
                                {j && <Button size="sm" variant="secondary" loading={saving === e.public_id} onClick={() => judge(x, j.meaningful)}>Save note</Button>}
                              </div>
                            ) : j?.note && <p className="text-fg-muted">Note: {j.note}</p>}
                          </div>
                        )}
                      </li>
                    )
                  })}
                </ul>
              )}
            </div>
          )}
        </section>

        <ComparePair ctx={ctx} related={result?.items ?? []} />

        <ManualPivot {...ctx} />
      </div>
    </Panel>
  )
}

function ComparePair({ ctx, related }: { ctx: Ctx; related: RelatedEvent[] }) {
  const options = new Map<string, EventSummary>()
  for (const e of ctx.ws.alert_detail.events) options.set(e.public_id, e)
  for (const t of ctx.ws.timeline) if (t.kind === 'event') options.set(t.event.public_id, t.event)
  for (const r of related) options.set(r.event.public_id, r.event)
  const list = [...options.values()].sort((a, b) => a.timestamp.localeCompare(b.timestamp))
  const [a, setA] = useState('')
  const [b, setB] = useState('')
  const [res, setRes] = useState<PairExplanation | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const run = async () => {
    setBusy(true)
    setError(null)
    try {
      setRes(await api.correlationExplain(ctx.ws.public_id, a, b))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const label = (e: EventSummary) => `${formatTimestamp(e.timestamp, ctx.timeZone)} · ${eventLine(e)}`

  return (
    <section aria-labelledby="pair-h">
      <h4 id="pair-h" className="text-xs font-semibold">Compare two events</h4>
      <p className="mt-0.5 text-xs text-fg-muted">Pick any two events to see, criterion by criterion, why they are or are not correlated.</p>
      <div className="mt-2 grid gap-2 md:grid-cols-[1fr_1fr_auto]">
        <Select aria-label="First event" value={a} onChange={(e) => { setA(e.target.value); setRes(null) }}>
          <option value="">First event…</option>
          {list.map((e) => <option key={e.public_id} value={e.public_id}>{label(e)}</option>)}
        </Select>
        <Select aria-label="Second event" value={b} onChange={(e) => { setB(e.target.value); setRes(null) }}>
          <option value="">Second event…</option>
          {list.map((e) => <option key={e.public_id} value={e.public_id}>{label(e)}</option>)}
        </Select>
        <Button variant="secondary" onClick={run} loading={busy} disabled={!a || !b || a === b}><Scale className="size-4" aria-hidden /> Compare</Button>
      </div>
      {error && <Callout tone="error" className="mt-2">{error}</Callout>}
      {res && (
        <div className="mt-2 space-y-2 rounded-md border border-line p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className={cn('text-xs', res.correlated ? 'text-fg' : 'text-fg-muted')}>{res.summary}</p>
            <ConfidenceBadge score={res.score} confidence={res.confidence} />
          </div>
          <CriteriaTable criteria={res.criteria} />
        </div>
      )}
    </section>
  )
}

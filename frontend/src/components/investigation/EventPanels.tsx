import { Check, Plus, Search } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { api } from '../../lib/api'
import { formatDateTime, formatNumber, formatTimestamp } from '../../lib/format'
import type { CorrelationResult, EventSummary, InvestigationWorkspace } from '../../lib/types'
import { StatusText } from '../soc/badges'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { Input, Select } from '../ui/Field'
import { Panel, type CollectRequest } from './shared'

export interface Ctx {
  ws: InvestigationWorkspace
  timeZone: string
  onUpdate: (ws: InvestigationWorkspace) => void
  requestCollect: (r: CollectRequest) => void
  onOpenEvent: (id: string) => void
}

export function collectedMap(ws: InvestigationWorkspace): Map<string, string> {
  return new Map(ws.evidence.filter((e) => e.evidence_type === 'log_event' && !e.retracted_at && e.source_ref).map((e) => [e.source_ref!, e.public_id]))
}

export function EventTable({ events, ctx, collected, marker }: {
  events: (EventSummary & { in_alert?: boolean })[]
  ctx: Ctx
  collected: Map<string, string>
  marker?: boolean
}) {
  const collect = (e: EventSummary) => ctx.requestCollect({
    title: 'Collect log event as evidence',
    subject: `${e.public_id} · ${e.event_code ?? ''} ${e.action} · ${e.message}`,
    run: async (description, finding) => ctx.onUpdate(await api.addEventEvidence(ctx.ws.public_id, { event_id: e.public_id, description, related_finding: finding })),
  })
  return (
    <div className="max-h-[420px] overflow-auto rounded-md border border-line">
      <table className="w-full text-xs">
        <thead className="sticky top-0 bg-surface">
          <tr className="border-b border-line text-left text-[10.5px] uppercase tracking-wider text-fg-subtle">
            <th className="w-28 px-3 py-2 font-medium">Evidence</th>
            <th className="px-2 py-2 font-medium">Time</th>
            <th className="px-2 py-2 font-medium">Code / action</th>
            <th className="px-2 py-2 font-medium">Result</th>
            <th className="px-2 py-2 font-medium">User</th>
            <th className="px-2 py-2 font-medium">Host</th>
            <th className="px-2 py-2 font-medium">Source → destination</th>
            <th className="px-2 py-2 font-medium">Message</th>
          </tr>
        </thead>
        <tbody>
          {events.map((e) => {
            const evd = collected.get(e.public_id)
            return (
              <tr key={e.public_id} className="border-b border-line/50 hover:bg-surface-2">
                <td className="whitespace-nowrap px-3 py-1.5">
                  {evd ? (
                    <a href={`#${evd}`} className="inline-flex items-center gap-1 font-mono text-emerald-300"><Check className="size-3" aria-hidden />{evd}</a>
                  ) : ctx.ws.can_edit ? (
                    <button type="button" onClick={() => collect(e)} className="inline-flex items-center gap-1 text-accent hover:underline" aria-label={`Collect ${e.public_id} as evidence`}>
                      <Plus className="size-3" aria-hidden /> Collect
                    </button>
                  ) : null}
                </td>
                <td className="whitespace-nowrap px-2 py-1.5 font-mono text-fg-muted">
                  <button type="button" className="hover:text-accent hover:underline" onClick={() => ctx.onOpenEvent(e.public_id)} title="Open the full record and raw log">
                    {formatTimestamp(e.timestamp, ctx.timeZone)}
                  </button>
                  {marker && e.in_alert && <span className="ml-1 rounded bg-surface-3 px-1 text-[9.5px] text-fg-subtle" title="Part of the alert">alert</span>}
                </td>
                <td className="whitespace-nowrap px-2 py-1.5"><span className="font-mono">{e.event_code ?? ''}</span> {e.action}</td>
                <td className="px-2 py-1.5"><StatusText status={e.status} /></td>
                <td className="px-2 py-1.5 font-mono">{e.username ?? ''}</td>
                <td className="px-2 py-1.5 font-mono">{e.hostname ?? ''}</td>
                <td className="whitespace-nowrap px-2 py-1.5 font-mono text-fg-muted">
                  {e.source_ip ?? ''}{e.destination_ip ? ` → ${e.destination_ip}${e.destination_port ? ':' + e.destination_port : ''}` : ''}
                </td>
                <td className="max-w-[260px] truncate px-2 py-1.5 text-fg-muted" title={e.message}>{e.message}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

export function RelatedEventsPanel(ctx: Ctx) {
  const a = ctx.ws.alert_detail
  return (
    <Panel id="related-events" n={3} title="Related Events"
      description={`${formatNumber(a.events_total)} event(s) matched ${a.rule_id ?? 'the rule'}${a.events_total > a.events.length ? `; first ${a.events.length} shown` : ''}. Click a time to read the raw log.`}>
      <EventTable events={a.events} ctx={ctx} collected={collectedMap(ctx.ws)} />
    </Panel>
  )
}

const FIELDS: { value: string; label: string }[] = [
  { value: 'username', label: 'User' },
  { value: 'hostname', label: 'Host' },
  { value: 'ip', label: 'IP (source or destination)' },
  { value: 'source_ip', label: 'Source IP' },
  { value: 'destination_ip', label: 'Destination IP' },
]

/** Free pivot search on one field (kept from the original correlation panel). */
export function ManualPivot(ctx: Ctx) {
  const a = ctx.ws.alert_detail
  const pivots = [
    a.entity_user && { field: 'username', value: a.entity_user, label: `User ${a.entity_user}` },
    a.entity_host && { field: 'hostname', value: a.entity_host, label: `Host ${a.entity_host}` },
    a.entity_src_ip && { field: 'ip', value: a.entity_src_ip, label: `IP ${a.entity_src_ip}` },
    a.entity_dst_ip && { field: 'ip', value: a.entity_dst_ip, label: `IP ${a.entity_dst_ip}` },
  ].filter(Boolean) as { field: string; value: string; label: string }[]
  const [field, setField] = useState(pivots[0]?.field ?? 'username')
  const [value, setValue] = useState(pivots[0]?.value ?? '')
  const [minutes, setMinutes] = useState(120)
  const [result, setResult] = useState<CorrelationResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const run = async (f = field, v = value, m = minutes) => {
    if (!v.trim()) return
    setBusy(true)
    setError(null)
    try {
      setResult(await api.correlate(ctx.ws.public_id, f, v.trim(), m))
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Search failed.')
    } finally {
      setBusy(false)
    }
  }
  const submit = (e: FormEvent) => { e.preventDefault(); void run() }

  return (
    <section aria-labelledby="pivot-h">
      <h4 id="pivot-h" className="text-xs font-semibold">Manual pivot search</h4>
      <p className="mb-2 mt-0.5 text-xs text-fg-muted">Search every event for one user, host or IP around the alert time: what happened before and after.</p>
      <div className="mb-3 flex flex-wrap gap-2">
        {pivots.map((p) => (
          <button key={p.label} type="button" onClick={() => { setField(p.field); setValue(p.value); void run(p.field, p.value) }}
            className="rounded-full border border-line-strong px-2.5 py-1 font-mono text-[11px] text-fg-muted hover:border-accent hover:text-fg">
            {p.label}
          </button>
        ))}
      </div>
      <form onSubmit={submit} className="flex flex-wrap items-end gap-2">
        <div className="w-48"><Select aria-label="Pivot field" value={field} onChange={(e) => setField(e.target.value)}>{FIELDS.map((f) => <option key={f.value} value={f.value}>{f.label}</option>)}</Select></div>
        <div className="min-w-52 flex-1"><Input aria-label="Pivot value" value={value} onChange={(e) => setValue(e.target.value)} placeholder="value" /></div>
        <div className="w-44">
          <Select aria-label="Time window" value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
            <option value={30}>±30 minutes</option><option value={120}>±2 hours</option><option value={360}>±6 hours</option><option value={1440}>±24 hours</option>
          </Select>
        </div>
        <Button type="submit" loading={busy}><Search className="size-4" aria-hidden /> Search</Button>
      </form>
      {error && <Callout tone="error" className="mt-3">{error}</Callout>}
      {result && (
        <div className="mt-4 space-y-3">
          <p className="text-xs text-fg-muted">
            {formatNumber(result.total)} event(s) for <span className="font-mono text-fg">{result.value}</span> between {formatDateTime(result.window_start, ctx.timeZone)} and {formatDateTime(result.window_end, ctx.timeZone)}
            {result.total > result.returned && ` (first ${result.returned} shown)`}.
          </p>
          {result.by_action.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {result.by_action.map((b) => <span key={b.key} className="rounded bg-surface-3 px-2 py-0.5 text-[11px] text-fg-muted">{b.key} <span className="text-fg">{b.count}</span></span>)}
            </div>
          )}
          {result.events.length > 0 && <EventTable events={result.events} ctx={ctx} collected={collectedMap(ctx.ws)} marker />}
        </div>
      )}
    </section>
  )
}

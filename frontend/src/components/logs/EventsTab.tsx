import { AlertTriangle, ArrowDown, ArrowUp, Search, X } from 'lucide-react'
import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { CATEGORIES, CATEGORY_LABEL, ORIGIN_LABEL, SEVERITIES, SEVERITY_LABEL, STATUS_LABEL } from '../../config/soc'
import { api } from '../../lib/api'
import { cn } from '../../lib/cn'
import { formatNumber, formatTimestamp } from '../../lib/format'
import { utcIsoToWallTime, wallTimeToUtcIso } from '../../lib/timezone'
import type { DataOrigin, EventStatus, EventSummary, Facets, Page } from '../../lib/types'
import { OriginBadge, SeverityBadge, StatusText } from '../soc/badges'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { EmptyState } from '../ui/EmptyState'
import { Input, Select } from '../ui/Field'
import { Pagination } from '../ui/Pagination'
import { Spinner } from '../ui/Spinner'
import { EventDetailDrawer, type Pivot } from './EventDetailDrawer'

const PAGE_SIZE = 50
const TEXT_FILTERS = [
  { key: 'ip', label: 'IP (src or dst)', placeholder: 'e.g. 203.0.113.7' },
  { key: 'username', label: 'User', placeholder: 'e.g. j.smith' },
  { key: 'hostname', label: 'Host', placeholder: 'e.g. WS-014' },
  { key: 'event_code', label: 'Event ID / code', placeholder: 'e.g. 4625' },
  { key: 'batch', label: 'Batch', placeholder: 'ING-…' },
] as const
const MULTI = ['category', 'origin', 'severity', 'status'] as const
const RANGES = [
  { value: '', label: 'All time' },
  { value: '1h', label: 'Last hour' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
  { value: 'custom', label: 'Custom…' },
]
const RANGE_MS: Record<string, number> = { '1h': 3_600_000, '24h': 86_400_000, '7d': 7 * 86_400_000, '30d': 30 * 86_400_000 }
const ORIGINS: DataOrigin[] = ['imported', 'synthetic', 'generated']
const STATUSES: EventStatus[] = ['success', 'failure', 'unknown']

/** Build the API query from the URL; time presets are resolved to absolute UTC times at request time. */
function apiParams(sp: URLSearchParams): URLSearchParams {
  const out = new URLSearchParams()
  const q = sp.get('q')
  if (q) out.set('q', q)
  for (const f of TEXT_FILTERS) {
    const v = sp.get(f.key)
    if (v) out.set(f.key, v)
  }
  for (const k of MULTI) for (const v of sp.getAll(k)) out.append(k, v)
  const range = sp.get('range') ?? ''
  if (RANGE_MS[range]) out.set('start', new Date(Date.now() - RANGE_MS[range]!).toISOString())
  if (range === 'custom') {
    const s = sp.get('start')
    const e = sp.get('end')
    if (s) out.set('start', s)
    if (e) out.set('end', e)
  }
  return out
}

export function EventsTab({ timeZone, onOpenBatch }: { timeZone: string; onOpenBatch: (id: string) => void }) {
  const [sp, setSp] = useSearchParams()
  const [result, setResult] = useState<Page<EventSummary> | null>(null)
  const [facets, setFacets] = useState<Facets | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)

  const filterKey = useMemo(() => {
    const copy = new URLSearchParams(sp)
    copy.delete('tab')
    copy.delete('event')
    copy.sort()
    return copy.toString()
  }, [sp])
  const page = Math.max(1, Number(sp.get('page') ?? 1) || 1)
  const sort = sp.get('sort') === 'asc' ? 'asc' : 'desc'
  const openEvent = sp.get('event')

  useEffect(() => {
    let active = true
    const params = apiParams(new URLSearchParams(filterKey))
    const facetParams = new URLSearchParams(params)
    params.set('page', String(page))
    params.set('page_size', String(PAGE_SIZE))
    params.set('sort', sort)
    setLoading(true)
    Promise.all([api.events(params), api.eventFacets(facetParams)])
      .then(([r, f]) => {
        if (!active) return
        setResult(r)
        setFacets(f)
        setError(null)
      })
      .catch((err: Error) => active && setError(err.message))
      .finally(() => active && setLoading(false))
    return () => {
      active = false
    }
  }, [filterKey, page, sort, reloadKey])

  const update = (mut: (p: URLSearchParams) => void, resetPage = true) => {
    setSp((prev) => {
      const next = new URLSearchParams(prev)
      mut(next)
      if (resetPage) next.delete('page')
      return next
    })
  }
  const toggle = (key: string, value: string) =>
    update((p) => {
      const vals = p.getAll(key)
      p.delete(key)
      for (const v of vals.includes(value) ? vals.filter((x) => x !== value) : [...vals, value]) p.append(key, v)
    })
  const setOne = (key: string, value: string | null) => update((p) => (value ? p.set(key, value) : p.delete(key)))
  const pivot = (pv: Pivot) =>
    update((p) => {
      for (const f of TEXT_FILTERS) p.delete(f.key)
      p.delete('q')
      p.set(pv.key, pv.value)
      p.delete('event')
    })

  const activeCount = [...sp.keys()].filter((k) => !['tab', 'page', 'sort', 'event'].includes(k)).length
  const facetCount = (key: keyof Facets, value: string) => facets?.[key].find((f) => f.value === value)?.count ?? 0

  return (
    <div className="space-y-4">
      <SearchBar key={sp.get('q') ?? ''} initial={sp.get('q') ?? ''} onSubmit={(q) => setOne('q', q.trim() || null)} />

      <div className="flex flex-wrap items-end gap-3">
        <label className="space-y-1 text-xs text-fg-muted">
          <span className="block">Time range (event time)</span>
          <Select aria-label="Time range" value={sp.get('range') ?? ''} className="w-44"
            onChange={(e) => update((p) => {
              if (e.target.value) p.set('range', e.target.value)
              else p.delete('range')
              if (e.target.value !== 'custom') { p.delete('start'); p.delete('end') }
            })}>
            {RANGES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
          </Select>
        </label>
        {sp.get('range') === 'custom' && (
          <>
            <TimeInput label="From" iso={sp.get('start')} timeZone={timeZone} onChange={(v) => setOne('start', v)} />
            <TimeInput label="To" iso={sp.get('end')} timeZone={timeZone} onChange={(v) => setOne('end', v)} />
          </>
        )}
        <TextFilters key={TEXT_FILTERS.map((f) => sp.get(f.key) ?? '').join('|')} sp={sp} onApply={(vals) => update((p) => {
          for (const f of TEXT_FILTERS) {
            const v = vals[f.key]?.trim()
            if (v) p.set(f.key, v)
            else p.delete(f.key)
          }
        })} />
      </div>

      <div className="space-y-2 rounded-lg border border-line bg-surface px-4 py-3">
        <ChipRow label="Severity" values={SEVERITIES} selected={sp.getAll('severity')} onToggle={(v) => toggle('severity', v)}
          render={(v) => SEVERITY_LABEL[v]} count={(v) => facetCount('severity', v)} />
        <ChipRow label="Source" values={CATEGORIES} selected={sp.getAll('category')} onToggle={(v) => toggle('category', v)}
          render={(v) => CATEGORY_LABEL[v]} count={(v) => facetCount('category', v)} />
        <ChipRow label="Origin" values={ORIGINS} selected={sp.getAll('origin')} onToggle={(v) => toggle('origin', v)}
          render={(v) => ORIGIN_LABEL[v]} count={(v) => facetCount('origin', v)} />
        <ChipRow label="Outcome" values={STATUSES} selected={sp.getAll('status')} onToggle={(v) => toggle('status', v)}
          render={(v) => STATUS_LABEL[v]} count={(v) => facetCount('status', v)} />
        <p className="pt-1 text-[11px] text-fg-subtle">Counts reflect every other active filter. Selecting several values in one row matches any of them.</p>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-fg-muted" aria-live="polite">
          {result ? <><span className="font-semibold text-fg">{formatNumber(result.total)}</span> matching events</> : 'Searching…'}
          {loading && result && <Spinner className="ml-2 inline size-3.5" />}
        </p>
        <div className="flex gap-2">
          {activeCount > 0 && (
            <Button size="sm" variant="ghost" onClick={() => setSp((prev) => {
              const next = new URLSearchParams()
              if (prev.get('tab')) next.set('tab', prev.get('tab')!)
              return next
            })}>
              <X className="size-3.5" aria-hidden /> Clear filters ({activeCount})
            </Button>
          )}
          <Button size="sm" variant="secondary" onClick={() => setReloadKey((k) => k + 1)}>Refresh</Button>
        </div>
      </div>

      {error && <Callout tone="error">{error}</Callout>}

      <div className="overflow-hidden rounded-lg border border-line bg-surface">
        {result && result.items.length === 0 ? (
          <EmptyState icon={Search} title={result.total === 0 && activeCount === 0 ? 'No events stored yet' : 'No events match these filters'}>
            {activeCount === 0 ? 'Use the Ingestion tab to upload logs, load a sample dataset or generate lab traffic.' : 'Broaden the time range or remove a filter.'}
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
                  <th className="px-4 py-2 font-medium">
                    <button type="button" className="inline-flex items-center gap-1 uppercase hover:text-fg"
                      onClick={() => update((p) => p.set('sort', sort === 'desc' ? 'asc' : 'desc'), false)}
                      aria-label={`Sort by time, currently ${sort === 'desc' ? 'newest first' : 'oldest first'}`}>
                      Time {sort === 'desc' ? <ArrowDown className="size-3" /> : <ArrowUp className="size-3" />}
                    </button>
                  </th>
                  <th className="px-2 py-2 font-medium">Severity</th>
                  <th className="px-2 py-2 font-medium">Source</th>
                  <th className="px-2 py-2 font-medium">Code</th>
                  <th className="px-2 py-2 font-medium">Outcome</th>
                  <th className="px-2 py-2 font-medium">Src → Dst</th>
                  <th className="px-2 py-2 font-medium">User @ Host</th>
                  <th className="px-2 py-2 font-medium">Message</th>
                  <th className="px-4 py-2 font-medium">Origin</th>
                </tr>
              </thead>
              <tbody>
                {result?.items.map((e) => (
                  <tr key={e.public_id} tabIndex={0} onClick={() => setOne('event', e.public_id)}
                    onKeyDown={(k) => k.key === 'Enter' && setOne('event', e.public_id)}
                    className={cn('cursor-pointer border-b border-line/60 last:border-0 hover:bg-surface-2 focus:bg-surface-2 focus:outline-none',
                      openEvent === e.public_id && 'bg-surface-2')}>
                    <td className="whitespace-nowrap px-4 py-1.5 font-mono text-xs text-fg-muted">{formatTimestamp(e.timestamp, timeZone)}</td>
                    <td className="px-2 py-1.5"><SeverityBadge severity={e.severity} /></td>
                    <td className="whitespace-nowrap px-2 py-1.5 text-xs text-fg-muted">{CATEGORY_LABEL[e.category]}</td>
                    <td className="px-2 py-1.5 font-mono text-xs">{e.event_code ?? '—'}</td>
                    <td className="px-2 py-1.5"><StatusText status={e.status} /></td>
                    <td className="whitespace-nowrap px-2 py-1.5 font-mono text-xs text-fg-muted">
                      {e.source_ip ?? '—'}{e.destination_ip ? ` → ${e.destination_ip}${e.destination_port !== null ? `:${e.destination_port}` : ''}` : ''}
                    </td>
                    <td className="max-w-48 truncate px-2 py-1.5 font-mono text-xs text-fg-muted">
                      {[e.username, e.hostname].filter(Boolean).join(' @ ') || '—'}
                    </td>
                    <td className="max-w-md px-2 py-1.5 text-xs">
                      <span className="line-clamp-1" title={e.message}>
                        {e.has_warnings && <AlertTriangle className="mr-1 inline size-3 text-amber-400" aria-label="Parsed with warnings" />}
                        {e.message}
                      </span>
                    </td>
                    <td className="px-4 py-1.5"><OriginBadge origin={e.origin} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {result && result.total > PAGE_SIZE && (
        <Pagination page={page} pageSize={PAGE_SIZE} total={result.total}
          onPage={(p) => update((q) => (p > 1 ? q.set('page', String(p)) : q.delete('page')), false)} />
      )}

      <EventDetailDrawer
        eventId={openEvent}
        timeZone={timeZone}
        onClose={() => setOne('event', null)}
        onPivot={pivot}
        onOpenBatch={onOpenBatch}
      />
    </div>
  )
}

function SearchBar({ initial, onSubmit }: { initial: string; onSubmit: (q: string) => void }) {
  const [q, setQ] = useState(initial)
  const submit = (e: FormEvent) => {
    e.preventDefault()
    onSubmit(q)
  }
  return (
    <form onSubmit={submit} className="flex gap-2" role="search">
      <div className="relative flex-1">
        <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-fg-subtle" aria-hidden />
        <Input aria-label="Search events" value={q} onChange={(e) => setQ(e.target.value)} className="pl-9"
          placeholder="Search message, raw log, user, host, IP, process, URL…" maxLength={200} />
      </div>
      <Button type="submit">Search</Button>
    </form>
  )
}

function TextFilters({ sp, onApply }: { sp: URLSearchParams; onApply: (vals: Record<string, string>) => void }) {
  const [vals, setVals] = useState<Record<string, string>>(() => Object.fromEntries(TEXT_FILTERS.map((f) => [f.key, sp.get(f.key) ?? ''])))
  return (
    <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); onApply(vals) }}>
      {TEXT_FILTERS.map((f) => (
        <label key={f.key} className="space-y-1 text-xs text-fg-muted">
          <span className="block">{f.label}</span>
          <Input value={vals[f.key] ?? ''} placeholder={f.placeholder} className="w-36 font-mono text-xs placeholder:font-sans placeholder:italic" maxLength={64}
            onChange={(e) => setVals((v) => ({ ...v, [f.key]: e.target.value }))} />
        </label>
      ))}
      <Button type="submit" variant="secondary">Apply</Button>
    </form>
  )
}

function TimeInput({ label, iso, timeZone, onChange }: { label: string; iso: string | null; timeZone: string; onChange: (iso: string | null) => void }) {
  return (
    <label className="space-y-1 text-xs text-fg-muted">
      <span className="block">{label} ({timeZone})</span>
      <Input type="datetime-local" className="w-52" value={iso ? utcIsoToWallTime(iso, timeZone) : ''}
        onChange={(e) => onChange(e.target.value ? wallTimeToUtcIso(e.target.value, timeZone) : null)} />
    </label>
  )
}

function ChipRow<T extends string>({ label, values, selected, onToggle, render, count }: {
  label: string
  values: T[]
  selected: string[]
  onToggle: (v: T) => void
  render: (v: T) => string
  count: (v: T) => number
}) {
  return (
    <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={`${label} filter`}>
      <span className="w-16 shrink-0 text-[11px] uppercase tracking-wider text-fg-subtle">{label}</span>
      {values.map((v) => {
        const on = selected.includes(v)
        return (
          <button key={v} type="button" aria-pressed={on} onClick={() => onToggle(v)}
            className={cn('rounded border px-2 py-0.5 text-xs transition-colors',
              on ? 'border-accent bg-accent/15 text-fg' : 'border-line-strong text-fg-muted hover:text-fg')}>
            {render(v)} <span className="tabular-nums text-fg-subtle">{formatNumber(count(v))}</span>
          </button>
        )
      })}
    </div>
  )
}

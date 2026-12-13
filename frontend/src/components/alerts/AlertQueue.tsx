import { CheckCheck, RefreshCw, Search, UserPlus } from 'lucide-react'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { SEVERITIES, SEVERITY_LABEL } from '../../config/soc'
import { api } from '../../lib/api'
import { cn } from '../../lib/cn'
import { formatNumber, timeAgo } from '../../lib/format'
import type { AlertQueueSummary, AlertSummary, AnalystRef, CurrentUser, Page } from '../../lib/types'
import { SeverityBadge } from '../soc/badges'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { EmptyState } from '../ui/EmptyState'
import { Input, Select } from '../ui/Field'
import { Pagination } from '../ui/Pagination'
import { Spinner } from '../ui/Spinner'
import { AlertStatusBadge, PriorityBadge, SlaIndicator } from './AlertBadges'

const PAGE_SIZE = 50
const FILTER_KEYS = ['view', 'priority', 'severity', 'assigned', 'sla', 'q', 'sort', 'page'] as const

export function AlertQueue({ user }: { user: CurrentUser }) {
  const [sp, setSp] = useSearchParams()
  const navigate = useNavigate()
  const [data, setData] = useState<(Page<AlertSummary> & { generated_at: string }) | null>(null)
  const [summary, setSummary] = useState<AlertQueueSummary | null>(null)
  const [analysts, setAnalysts] = useState<AnalystRef[]>([])
  const [error, setError] = useState<string | null>(null)
  const [fetchedAt, setFetchedAt] = useState(0)
  const [now, setNow] = useState(() => Date.now())
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [bulkMsg, setBulkMsg] = useState<{ tone: 'success' | 'warning'; text: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const [q, setQ] = useState(sp.get('q') ?? '')
  const canAssignOthers = user.permissions.includes('alerts:assign')
  const canTriage = user.permissions.includes('alerts:triage')

  const params = useMemo(() => {
    const p = new URLSearchParams()
    for (const k of FILTER_KEYS) {
      const v = sp.get(k)
      if (v) p.set(k, v)
    }
    p.set('page_size', String(PAGE_SIZE))
    return p
  }, [sp])

  const load = useCallback(() => {
    setError(null)
    Promise.all([api.alerts(params), api.alertSummary()]).then(([d, s]) => {
      setData(d)
      setSummary(s)
      setFetchedAt(Date.now())
      setSelected(new Set())
    }, (e: Error) => setError(e.message))
  }, [params])

  useEffect(load, [load])
  useEffect(() => {
    api.analysts().then(setAnalysts, () => setAnalysts([]))
  }, [])
  useEffect(() => {
    const tick = setInterval(() => setNow(Date.now()), 15_000)
    const refresh = setInterval(load, 60_000)
    return () => { clearInterval(tick); clearInterval(refresh) }
  }, [load])

  const setFilter = (key: string, value: string | null) =>
    setSp((prev) => {
      const next = new URLSearchParams(prev)
      if (value) next.set(key, value)
      else next.delete(key)
      if (key !== 'page') next.delete('page')
      return next
    })
  const applyPreset = (preset: Record<string, string>) => setSp(new URLSearchParams(preset))

  const bulk = async (action: 'acknowledge' | 'assign', assignee?: string | null) => {
    setBusy(true)
    setBulkMsg(null)
    try {
      const r = await api.bulkAlerts({ action, alert_ids: [...selected], ...(action === 'assign' ? { assignee: assignee ?? null } : {}) })
      const failed = r.results.filter((x) => !x.ok)
      setBulkMsg({
        tone: failed.length ? 'warning' : 'success',
        text: `${r.succeeded} alert(s) updated.` + (failed.length ? ` Skipped: ${failed.map((f) => `${f.alert_id} (${f.message})`).join('; ')}` : ''),
      })
      load()
    } catch (e) {
      setBulkMsg({ tone: 'warning', text: e instanceof Error ? e.message : 'Bulk action failed.' })
    } finally {
      setBusy(false)
    }
  }

  const items = data?.items ?? []
  const allSelected = items.length > 0 && items.every((a) => selected.has(a.public_id))
  const toggle = (id: string) => setSelected((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n })

  const tiles: { label: string; value: number | undefined; preset: Record<string, string>; tone?: string; hint: string }[] = [
    { label: 'Open alerts', value: summary?.open, preset: {}, hint: 'New, acknowledged, investigating and escalated' },
    { label: 'Unassigned', value: summary?.unassigned, preset: { assigned: 'unassigned' }, hint: 'Open alerts with no owner' },
    { label: 'Assigned to me', value: summary?.mine, preset: { assigned: 'me' }, hint: 'Your open alerts' },
    { label: 'Needs attention', value: summary?.attention, preset: { sla: 'attention' }, tone: summary?.attention ? 'text-amber-300' : undefined, hint: 'SLA at risk or breached, acknowledgement overdue, or an unassigned P1/P2' },
    { label: 'SLA breached', value: summary?.breached, preset: { sla: 'breached' }, tone: summary?.breached ? 'text-rose-300' : undefined, hint: 'Response deadline passed while the alert is still being worked' },
    { label: 'SLA at risk', value: summary?.at_risk, preset: { sla: 'at_risk' }, tone: summary?.at_risk ? 'text-amber-300' : undefined, hint: 'In the last 25% of the response window' },
  ]
  const activePreset = (p: Record<string, string>) => {
    const keys = FILTER_KEYS.filter((k) => k !== 'page' && k !== 'sort' && sp.get(k))
    return keys.length === Object.keys(p).length && keys.every((k) => p[k] === sp.get(k))
  }

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {tiles.map((t) => (
          <button key={t.label} type="button" title={t.hint} onClick={() => applyPreset(t.preset)}
            className={cn('rounded-lg border bg-surface px-4 py-3 text-left transition-colors hover:bg-surface-2',
              activePreset(t.preset) ? 'border-accent' : 'border-line')}>
            <div className="text-[11px] uppercase tracking-wider text-fg-subtle">{t.label}</div>
            <div className={cn('mt-1 text-2xl font-semibold tabular-nums', t.tone)}>{t.value === undefined ? '—' : formatNumber(t.value)}</div>
          </button>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <form className="relative min-w-64 flex-1" onSubmit={(e) => { e.preventDefault(); setFilter('q', q.trim() || null) }}>
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-fg-subtle" aria-hidden />
          <Input aria-label="Search alerts" className="pl-9" placeholder="Search ID, title, user, host or IP and press Enter" value={q} onChange={(e) => setQ(e.target.value)} />
        </form>
        <FilterSelect label="View" value={sp.get('view') ?? 'open'} onChange={(v) => setFilter('view', v === 'open' ? null : v)}
          options={[['open', 'Open alerts'], ['closed', 'Resolved & closed'], ['all', 'All alerts']]} />
        <FilterSelect label="Priority" value={sp.get('priority') ?? ''} onChange={(v) => setFilter('priority', v)}
          options={[['', 'Any priority'], ['P1', 'P1'], ['P2', 'P2'], ['P3', 'P3'], ['P4', 'P4']]} />
        <FilterSelect label="Severity" value={sp.get('severity') ?? ''} onChange={(v) => setFilter('severity', v)}
          options={[['', 'Any severity'], ...SEVERITIES.map((s) => [s, SEVERITY_LABEL[s]] as [string, string])]} />
        <FilterSelect label="Assignee" value={sp.get('assigned') ?? ''} onChange={(v) => setFilter('assigned', v)}
          options={[['', 'Anyone'], ['me', 'Me'], ['unassigned', 'Unassigned'], ...analysts.filter((a) => a.public_id !== user.public_id).map((a) => [a.public_id, a.full_name] as [string, string])]} />
        <FilterSelect label="SLA" value={sp.get('sla') ?? ''} onChange={(v) => setFilter('sla', v)}
          options={[['', 'Any SLA state'], ['attention', 'Needs attention'], ['at_risk', 'At risk'], ['breached', 'Breached']]} />
        <FilterSelect label="Sort" value={sp.get('sort') ?? 'priority'} onChange={(v) => setFilter('sort', v === 'priority' ? null : v)}
          options={[['priority', 'Priority, then SLA'], ['sla', 'SLA deadline'], ['newest', 'Newest first'], ['oldest', 'Oldest first']]} />
        <Button variant="ghost" onClick={load} title="Refresh"><RefreshCw className="size-4" aria-hidden /><span className="sr-only">Refresh</span></Button>
      </div>

      {canTriage && selected.size > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-accent/40 bg-accent-soft/40 px-3 py-2 text-sm">
          <span>{selected.size} selected</span>
          <Button size="sm" onClick={() => void bulk('acknowledge')} loading={busy}><CheckCheck className="size-4" aria-hidden /> Acknowledge</Button>
          <Button size="sm" variant="secondary" onClick={() => void bulk('assign', user.public_id)} loading={busy}><UserPlus className="size-4" aria-hidden /> Assign to me</Button>
          {canAssignOthers && (
            <Select aria-label="Assign selected to" className="h-8 w-56" value="" onChange={(e) => e.target.value && void bulk('assign', e.target.value === '-' ? null : e.target.value)}>
              <option value="">Assign to…</option>
              {analysts.map((a) => <option key={a.public_id} value={a.public_id}>{a.full_name} ({a.open_alerts} open)</option>)}
              <option value="-">Unassign</option>
            </Select>
          )}
          <button type="button" className="ml-auto text-xs text-fg-muted underline" onClick={() => setSelected(new Set())}>Clear selection</button>
        </div>
      )}
      {bulkMsg && <Callout tone={bulkMsg.tone}>{bulkMsg.text}</Callout>}
      {error && <Callout tone="error">{error}</Callout>}

      <div className="overflow-x-auto rounded-lg border border-line bg-surface">
        {!data ? (
          <div className="flex justify-center p-10"><Spinner /></div>
        ) : items.length === 0 ? (
          <EmptyState title={summary?.open === 0 && !sp.toString() ? 'The queue is empty' : 'No alerts match these filters'}>
            {summary?.open === 0 && !sp.toString() ? (
              <>Alerts are raised when detection rules match ingested events. Generate lab traffic with simulated security activity in the <Link to="/logs?tab=ingestion" className="underline">Log Explorer</Link>.</>
            ) : 'Clear or change the filters.'}
          </EmptyState>
        ) : (
          <table className="w-full min-w-[1100px] text-sm">
            <thead>
              <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
                <th className="w-10 px-3 py-2">
                  {canTriage && <input type="checkbox" aria-label="Select all on this page" className="accent-sky-500" checked={allSelected}
                    onChange={() => setSelected(allSelected ? new Set() : new Set(items.map((a) => a.public_id)))} />}
                </th>
                <th className="px-2 py-2 font-medium">Priority</th>
                <th className="px-2 py-2 font-medium">Alert</th>
                <th className="px-2 py-2 font-medium">Severity</th>
                <th className="px-2 py-2 font-medium">Status</th>
                <th className="px-2 py-2 font-medium">Entity</th>
                <th className="px-2 py-2 font-medium">Assigned</th>
                <th className="px-2 py-2 font-medium">Created</th>
                <th className="px-3 py-2 font-medium">SLA</th>
              </tr>
            </thead>
            <tbody>
              {items.map((a) => (
                <tr key={a.public_id} className={cn('cursor-pointer border-b border-line/60 align-top hover:bg-surface-2', selected.has(a.public_id) && 'bg-accent-soft/30')}
                  onClick={() => navigate(`/alerts/${a.public_id}`)}>
                  <td className="px-3 py-2.5" onClick={(e) => e.stopPropagation()}>
                    {canTriage && <input type="checkbox" aria-label={`Select ${a.public_id}`} className="accent-sky-500" checked={selected.has(a.public_id)} onChange={() => toggle(a.public_id)} />}
                  </td>
                  <td className="px-2 py-2.5"><PriorityBadge priority={a.priority} score={a.priority_score} /></td>
                  <td className="max-w-md px-2 py-2.5">
                    <Link to={`/alerts/${a.public_id}`} onClick={(e) => e.stopPropagation()} className="font-medium text-fg hover:underline">{a.title}</Link>
                    <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-[11px] text-fg-subtle">
                      <span className="font-mono">{a.public_id}</span>
                      <span>{a.rule_id}</span>
                      <span>{a.event_count} event(s)</span>
                      {a.attention.map((x) => <span key={x} className="text-amber-300">{x}</span>)}
                    </div>
                  </td>
                  <td className="px-2 py-2.5"><SeverityBadge severity={a.severity} /></td>
                  <td className="px-2 py-2.5"><AlertStatusBadge status={a.status} /></td>
                  <td className="px-2 py-2.5 text-xs text-fg-muted">
                    {[a.entity_user, a.entity_host, a.entity_src_ip].filter(Boolean).slice(0, 2).map((x) => <div key={x} className="truncate font-mono">{x}</div>)}
                  </td>
                  <td className="px-2 py-2.5 text-xs">{a.assigned_to ? (a.assigned_to.public_id === user.public_id ? 'You' : a.assigned_to.full_name) : <span className="text-fg-subtle">Unassigned</span>}</td>
                  <td className="whitespace-nowrap px-2 py-2.5 text-xs text-fg-muted" title={a.created_at}>{timeAgo(a.created_at, new Date(now))}</td>
                  <td className="px-3 py-2.5"><SlaIndicator sla={a.sla} fetchedAt={fetchedAt} now={now} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {data && data.total > PAGE_SIZE && (
        <Pagination page={Number(sp.get('page') ?? 1)} pageSize={PAGE_SIZE} total={data.total} onPage={(p) => setFilter('page', p === 1 ? null : String(p))} />
      )}
    </div>
  )
}

function FilterSelect({ label, value, onChange, options }: { label: string; value: string; onChange: (v: string | null) => void; options: [string, string][] }) {
  return (
    <div className="w-44">
      <Select aria-label={label} value={value} onChange={(e) => onChange(e.target.value || null)}>
        {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
      </Select>
    </div>
  )
}

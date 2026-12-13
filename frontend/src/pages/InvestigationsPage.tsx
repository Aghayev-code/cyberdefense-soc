import { FileSearch } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { PriorityBadge } from '../components/alerts/AlertBadges'
import { Callout } from '../components/ui/Callout'
import { EmptyState } from '../components/ui/EmptyState'
import { Pagination } from '../components/ui/Pagination'
import { Spinner } from '../components/ui/Spinner'
import { Segmented } from '../components/ui/Tabs'
import { OUTCOME_LABEL, OUTCOME_TONE, VERDICT_LABEL } from '../config/investigation'
import { api } from '../lib/api'
import { cn } from '../lib/cn'
import { formatDateTime } from '../lib/format'
import type { InvestigationSummary, Page } from '../lib/types'

const TONE_TEXT = { success: 'text-emerald-300', warning: 'text-amber-300', error: 'text-red-300', info: 'text-fg-muted' }

export function InvestigationsPage() {
  const { user } = useAuth()
  const [sp, setSp] = useSearchParams()
  const canAll = !!user?.permissions.includes('investigations:review')
  const scope = canAll && sp.get('scope') === 'all' ? 'all' : 'mine'
  const status = (['open', 'submitted', 'all'] as const).find((s) => s === sp.get('status')) ?? 'all'
  const page = Math.max(1, Number(sp.get('page') ?? 1) || 1)
  const [data, setData] = useState<Page<InvestigationSummary> | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let live = true
    api.investigations(scope, status, page).then((d) => live && setData(d), (e: Error) => live && setError(e.message))
    return () => { live = false }
  }, [scope, status, page])

  if (!user) return null
  const set = (k: string, v: string) => { const n = new URLSearchParams(sp); n.set(k, v); n.delete('page'); setSp(n) }

  return (
    <div className="mx-auto max-w-[1500px] space-y-4 px-6 py-6">
      <div>
        <h2 className="text-xl font-semibold">Investigations</h2>
        <p className="mt-1 text-sm text-fg-muted">Investigations are opened from an alert. Scores and mentor feedback appear only after you submit a verdict.</p>
      </div>
      <div className="flex flex-wrap gap-3">
        {canAll && <Segmented label="Scope" value={scope} onChange={(v) => set('scope', v)} options={[{ value: 'mine', label: 'Mine' }, { value: 'all', label: 'All analysts' }]} />}
        <Segmented label="Status" value={status} onChange={(v) => set('status', v)} options={[{ value: 'all', label: 'All' }, { value: 'open', label: 'Open' }, { value: 'submitted', label: 'Submitted' }]} />
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {!data ? <div className="flex justify-center p-10"><Spinner /></div> : data.items.length === 0 ? (
        <EmptyState icon={FileSearch} title="No investigations">
          Open an alert from the <Link to="/alerts" className="text-accent hover:underline">alert queue</Link> and choose “Start investigation”.
        </EmptyState>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-line bg-surface">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
                <th className="px-4 py-2.5 font-medium">Investigation</th>
                <th className="px-3 py-2.5 font-medium">Alert</th>
                {scope === 'all' && <th className="px-3 py-2.5 font-medium">Analyst</th>}
                <th className="px-3 py-2.5 font-medium">Opened</th>
                <th className="px-3 py-2.5 font-medium">Evidence</th>
                <th className="px-3 py-2.5 font-medium">Verdict</th>
                <th className="px-3 py-2.5 font-medium">Result</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((i) => (
                <tr key={i.public_id} className="border-b border-line/60 hover:bg-surface-2">
                  <td className="px-4 py-2.5">
                    <Link to={`/investigations/${i.public_id}`} className="font-mono text-accent hover:underline">{i.public_id}</Link>
                    <span className="ml-2 rounded bg-surface-3 px-1.5 py-0.5 text-[10.5px] uppercase text-fg-muted">{i.status}</span>
                  </td>
                  <td className="px-3 py-2.5"><div className="flex items-center gap-2"><PriorityBadge priority={i.alert.priority} /><span className="truncate">{i.alert.title}</span></div>
                    <span className="font-mono text-[11px] text-fg-subtle">{i.alert.public_id} · {i.alert.rule_id}</span></td>
                  {scope === 'all' && <td className="px-3 py-2.5 text-xs">{i.analyst?.full_name}</td>}
                  <td className="whitespace-nowrap px-3 py-2.5 text-xs text-fg-muted">{formatDateTime(i.opened_at, user.timezone)}</td>
                  <td className="px-3 py-2.5 font-mono text-xs">{i.evidence_count}</td>
                  <td className="px-3 py-2.5 text-xs">{i.verdict ? <>{VERDICT_LABEL[i.verdict]}{i.escalated && <span className="text-fg-subtle"> · escalated</span>}</> : <span className="text-fg-subtle">pending</span>}</td>
                  <td className="px-3 py-2.5 text-xs">
                    {i.outcome ? (
                      <span className={cn(TONE_TEXT[OUTCOME_TONE[i.outcome] ?? 'info'])}>{i.score_total !== null && <span className="mr-1.5 font-mono">{i.score_total}</span>}{OUTCOME_LABEL[i.outcome]?.en}</span>
                    ) : <span className="text-fg-subtle">after submission</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {data && data.total > data.page_size && <Pagination page={page} pageSize={data.page_size} total={data.total} onPage={(p) => { const n = new URLSearchParams(sp); n.set('page', String(p)); setSp(n) }} />}
    </div>
  )
}

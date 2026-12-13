import { ChevronDown, ChevronRight, Play } from 'lucide-react'
import { Fragment, useCallback, useEffect, useState } from 'react'
import { api } from '../../lib/api'
import { formatNumber, formatTimestamp } from '../../lib/format'
import type { DetectionRunOut, Page } from '../../lib/types'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { EmptyState } from '../ui/EmptyState'
import { Pagination } from '../ui/Pagination'

const TRIGGER: Record<string, string> = { ingestion: 'After ingestion', manual: 'Manual run', scenario: 'Scenario' }

export function RunsTable({ canManage, timeZone }: { canManage: boolean; timeZone: string }) {
  const [page, setPage] = useState(1)
  const [data, setData] = useState<Page<DetectionRunOut> | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [last, setLast] = useState<DetectionRunOut | null>(null)

  const load = useCallback(() => {
    api.detectionRuns(page).then(setData, (e: Error) => setError(e.message))
  }, [page])
  useEffect(load, [load])

  const runAll = async () => {
    setBusy(true)
    setError(null)
    try {
      setLast(await api.runDetection())
      load()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Run failed.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-fg-muted">Every evaluation of the rule set, whether triggered by new data or by an analyst.</p>
        {canManage && (
          <Button onClick={() => void runAll()} loading={busy}>
            <Play className="size-4" aria-hidden /> Run all enabled rules now
          </Button>
        )}
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {last && (
        <Callout tone={last.status === 'completed' ? 'success' : 'error'}>
          {last.public_id}: {last.rules_evaluated} rules evaluated over {formatNumber(last.events_examined)} unalerted events, {last.alerts_created} new alert(s).
        </Callout>
      )}
      <div className="overflow-hidden rounded-lg border border-line bg-surface">
        {data && data.items.length === 0 ? (
          <EmptyState title="No detection runs yet">Rules run automatically after each ingestion.</EmptyState>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
                <th className="w-8 px-2 py-2" />
                <th className="px-2 py-2 font-medium">Run</th>
                <th className="px-2 py-2 font-medium">Trigger</th>
                <th className="px-2 py-2 font-medium">Started</th>
                <th className="px-2 py-2 text-right font-medium">Rules</th>
                <th className="px-2 py-2 text-right font-medium">Events examined</th>
                <th className="px-2 py-2 text-right font-medium">Alerts</th>
                <th className="px-4 py-2 font-medium">Status</th>
              </tr>
            </thead>
            <tbody>
              {data?.items.map((r) => (
                <Fragment key={r.public_id}>
                  <tr className="cursor-pointer border-b border-line/60 hover:bg-surface-2" onClick={() => setOpen(open === r.public_id ? null : r.public_id)}>
                    <td className="px-2 py-2 text-fg-subtle">{open === r.public_id ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}</td>
                    <td className="px-2 py-2 font-mono text-xs">{r.public_id}</td>
                    <td className="px-2 py-2 text-xs text-fg-muted">{TRIGGER[r.trigger] ?? r.trigger}{r.triggered_by ? ` · ${r.triggered_by}` : ''}</td>
                    <td className="whitespace-nowrap px-2 py-2 text-xs text-fg-muted">{formatTimestamp(r.started_at, timeZone)}</td>
                    <td className="px-2 py-2 text-right tabular-nums">{r.rules_evaluated}</td>
                    <td className="px-2 py-2 text-right tabular-nums">{formatNumber(r.events_examined)}</td>
                    <td className="px-2 py-2 text-right tabular-nums">{r.alerts_created}</td>
                    <td className={`px-4 py-2 text-xs ${r.status === 'completed' ? 'text-emerald-300' : 'text-rose-300'}`}>{r.status}{r.error ? `: ${r.error}` : ''}</td>
                  </tr>
                  {open === r.public_id && (
                    <tr className="border-b border-line/60 bg-canvas/50">
                      <td />
                      <td colSpan={7} className="px-2 py-2">
                        <table className="w-full text-xs">
                          <thead>
                            <tr className="text-left text-fg-subtle">
                              <th className="py-1 font-medium">Rule</th>
                              <th className="py-1 text-right font-medium">Examined</th>
                              <th className="py-1 text-right font-medium">Matched</th>
                              <th className="py-1 text-right font-medium">Alerts</th>
                            </tr>
                          </thead>
                          <tbody>
                            {r.details.map((d) => (
                              <tr key={d.rule_id}>
                                <td className="py-0.5"><span className="font-mono text-fg-subtle">{d.rule_id}</span> {d.title}</td>
                                <td className="py-0.5 text-right tabular-nums">{formatNumber(d.events_examined)}</td>
                                <td className="py-0.5 text-right tabular-nums">{formatNumber(d.events_matched)}</td>
                                <td className="py-0.5 text-right tabular-nums">{d.alerts_created}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {data && data.total > 20 && <Pagination page={page} pageSize={20} total={data.total} onPage={setPage} />}
    </div>
  )
}

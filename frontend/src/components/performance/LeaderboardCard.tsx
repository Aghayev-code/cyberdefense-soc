import { Trophy } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Callout } from '../ui/Callout'
import { Card } from '../ui/Card'
import { EmptyState } from '../ui/EmptyState'
import { Spinner } from '../ui/Spinner'
import { api } from '../../lib/api'
import { cn } from '../../lib/cn'
import { formatNumber } from '../../lib/format'
import type { Leaderboard } from '../../lib/types'

/** Top analysts by XP from evaluated work. Names are first name + last initial only. */
export function LeaderboardCard() {
  const [data, setData] = useState<Leaderboard | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    let cancelled = false
    api.leaderboard().then((d) => { if (!cancelled) setData(d) }, (e: Error) => { if (!cancelled) setError(e.message) })
    return () => { cancelled = true }
  }, [])
  const meOutside = data?.me && !data.entries.some((e) => e.is_you)

  return (
    <Card
      title={<span className="inline-flex items-center gap-1.5"><Trophy className="size-4 text-amber-400" aria-hidden />Leaderboard</span>}
      description="All analysts, ranked by XP from evaluated work. Ties go to whoever reached it first."
      bodyClassName="p-0"
    >
      {error ? <div className="p-4"><Callout tone="error">{error}</Callout></div>
        : !data ? <div className="flex justify-center p-6"><Spinner /></div>
        : data.entries.length === 0 ? <EmptyState title="Nobody has earned XP yet. Pass a knowledge check to be first." />
        : (
          <>
            <ol className="divide-y divide-line" aria-label="Leaderboard">
              {data.entries.map((e) => (
                <li key={e.rank} className={cn('flex items-center gap-3 px-4 py-2 text-sm', e.is_you && 'bg-accent/10')}>
                  <span className={cn('w-7 shrink-0 text-right font-mono tabular-nums', e.rank <= 3 ? 'font-semibold text-amber-300' : 'text-fg-subtle')}>{e.rank}</span>
                  <span className="min-w-0 flex-1 truncate">
                    {e.name}{e.is_you && <span className="ml-1.5 text-[11px] font-semibold text-accent">(you)</span>}
                    <span className="block text-[11px] text-fg-subtle">{e.level}</span>
                  </span>
                  <span className="shrink-0 font-mono tabular-nums">{formatNumber(e.xp)} XP</span>
                </li>
              ))}
            </ol>
            <p className="border-t border-line px-4 py-2 text-xs text-fg-subtle">
              {data.me
                ? `${meOutside ? 'Your rank' : 'You are'} #${data.me.rank} of ${data.total_ranked} · ${formatNumber(data.me.xp)} XP`
                : `${data.total_ranked} ranked analyst${data.total_ranked === 1 ? '' : 's'} · earn XP from evaluated work to join`}
            </p>
          </>
        )}
    </Card>
  )
}

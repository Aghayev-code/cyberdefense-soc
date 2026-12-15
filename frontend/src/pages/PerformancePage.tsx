import { Flame } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { BarList } from '../components/charts/BarList'
import { Badge } from '../components/ui/Badge'
import { Callout } from '../components/ui/Callout'
import { Card } from '../components/ui/Card'
import { EmptyState } from '../components/ui/EmptyState'
import { MentorNote } from '../components/ui/MentorNote'
import { Spinner } from '../components/ui/Spinner'
import { LeaderboardCard } from '../components/performance/LeaderboardCard'
import { WorkspaceStats } from '../components/performance/WorkspaceStats'
import { OUTCOME_LABEL, VERDICT_LABEL } from '../config/investigation'
import { XP_SOURCE_LABEL } from '../config/training'
import { api } from '../lib/api'
import { formatDateTime, formatDuration, formatNumber } from '../lib/format'
import type { Performance } from '../lib/types'

function pct(v: number | null): string {
  return v === null ? '—' : `${Math.round(v * 100)}%`
}

function Tile({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="rounded-lg border border-line bg-surface px-4 py-3">
      <div className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">{label}</div>
      <div className="mt-1 text-2xl font-semibold tabular-nums">{value}</div>
      {hint && <div className="mt-0.5 text-[11px] text-fg-subtle">{hint}</div>}
    </div>
  )
}

function Meter({ label, value, max }: { label: string; value: number | null; max: number }) {
  const p = value === null ? 0 : Math.min(100, (value / max) * 100)
  return (
    <div>
      <div className="flex justify-between text-xs"><span className="text-fg-muted">{label}</span><span className="tabular-nums">{value === null ? '—' : `${value} / ${max}`}</span></div>
      <div className="mt-1 h-2 rounded-sm bg-surface-3" role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={max} aria-valuenow={value ?? 0}>
        <div className="h-full rounded-sm" style={{ width: `${p}%`, background: 'var(--color-series)' }} />
      </div>
    </div>
  )
}

function mentorAdvice(p: Performance): { az: string; en: string } {
  const inv = p.investigations
  if (inv.graded === 0) {
    return { az: 'Hələ qiymətləndirilmiş araşdırman yoxdur. Learning Center-dən bir ssenari başla – nəticən burada görünəcək.',
      en: 'You have no evaluated investigations yet. Start a scenario in the Learning Center and your results will appear here.' }
  }
  const c = inv.components
  const weakest = [
    { k: 'evidence', v: (c.evidence ?? 0) / 30 },
    { k: 'justification', v: (c.justification ?? 0) / 30 },
    { k: 'classification', v: (c.classification ?? 0) / 40 },
  ].reduce((lo, x) => (x.v < lo.v ? x : lo)).k
  const tips = {
    evidence: { az: 'Ən zəif tərəfin sübut toplamaqdır. Alertin özündən kənara çıx: istifadəçi, host və IP üzrə pivot et və kontekst (threat intel, identity) əlavə et.',
      en: 'Your weakest area is evidence. Go beyond the alert: pivot on user, host and IP, and add context (threat intel, identity).' },
    justification: { az: 'Ən zəif tərəfin əsaslandırmadır. Əsas obyektləri adı ilə yaz, sübut ID-lərinə istinad et və MITRE texnikasını seç.',
      en: 'Your weakest area is justification. Name the key entities, cite evidence IDs and map the MITRE technique.' },
    classification: { az: 'Təsnifatda səhvlər var. Benign Positive və False Positive arasındakı fərqə diqqət et: qayda düzgün işləyib, yoxsa yox?',
      en: 'Your classifications need work. Mind the difference between Benign Positive and False Positive: did the rule match what it looks for?' },
  } as const
  return tips[weakest as keyof typeof tips]
}

export function PerformancePage() {
  const { user } = useAuth()
  const [p, setP] = useState<Performance | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => { api.performance().then(setP, (e: Error) => setError(e.message)) }, [])
  if (!user) return null
  if (error) return <div className="mx-auto max-w-[1200px] px-6 py-6"><Callout tone="error">{error}</Callout></div>
  if (!p) return <div className="flex justify-center p-10"><Spinner /></div>
  const inv = p.investigations
  const advice = mentorAdvice(p)
  const outcomes = Object.entries(inv.outcomes).sort((a, b) => b[1] - a[1])

  return (
    <div className="mx-auto max-w-[1200px] space-y-4 px-6 py-6">
      <div>
        <h2 className="text-xl font-semibold">My Performance</h2>
        <p className="mt-1 text-sm text-fg-muted">Measured only from evaluated work: mentor-graded investigations, finalized reports and passed knowledge checks.</p>
      </div>

      <section className="grid gap-4 rounded-lg border border-line bg-surface p-5 md:grid-cols-[1fr_auto]" aria-label="Level">
        <div>
          <div className="flex flex-wrap items-baseline gap-x-3">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Level {p.level.level}</span>
            <span className="text-lg font-semibold">{p.level.name}</span>
            <span className="font-mono text-sm tabular-nums text-fg-muted">{formatNumber(p.xp)} XP</span>
          </div>
          <div className="mt-3 h-2 rounded-full bg-surface-3" role="progressbar" aria-label="Progress to next level" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(p.level.progress * 100)}>
            <div className="h-full rounded-full bg-accent" style={{ width: `${p.level.progress * 100}%` }} />
          </div>
          <p className="mt-1.5 text-xs text-fg-subtle">
            {p.level.next_at !== null ? `${formatNumber(p.level.next_at - p.xp)} XP to ${p.level.next_name}` : 'Highest level reached'}
          </p>
        </div>
        <div className="flex items-center gap-3 md:border-l md:border-line md:pl-5">
          <Flame className={p.streak.current ? 'size-6 text-amber-400' : 'size-6 text-fg-subtle'} aria-hidden />
          <div>
            <div className="text-lg font-semibold tabular-nums">{p.streak.current} day{p.streak.current === 1 ? '' : 's'}</div>
            <div className="text-[11px] text-fg-subtle">Current streak · longest {p.streak.longest}{!p.streak.active_today && p.streak.current > 0 ? ' · no evaluated work yet today' : ''}</div>
          </div>
        </div>
      </section>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Tile label="Completed investigations" value={formatNumber(inv.completed)} hint={`${inv.graded} with a mentor evaluation`} />
        <Tile label="Accuracy" value={pct(inv.accuracy)} hint={inv.graded ? `${inv.correct} of ${inv.graded} classified correctly` : 'No graded work yet'} />
        <Tile label="Average score" value={inv.average_score === null ? '—' : String(inv.average_score)} hint="Mentor score out of 100" />
        <Tile label="Average time" value={formatDuration(inv.average_duration_seconds)} hint="Shown for awareness, never rewarded" />
        <Tile label="Escalation quality" value={pct(inv.escalation_quality)} hint={`${inv.escalation_breakdown.missed} missed · ${inv.escalation_breakdown.unnecessary} unnecessary`} />
        <Tile label="Report quality" value={p.reports.average_quality === null ? '—' : `${p.reports.average_quality}`} hint={`${p.reports.finalized} finalized report(s)`} />
        <Tile label="Learning progress" value={pct(p.learning.progress)} hint={`${p.learning.topics_passed} of ${p.learning.topics_total} topics passed`} />
        <Tile label="Scenarios" value={`${p.scenarios.completed} / ${p.scenarios.total}`} hint={`${p.scenarios.attempts} run(s) started`} />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Score components" description="Average points per rubric area across graded investigations">
          <div className="space-y-3">
            <Meter label="Classification" value={inv.components.classification} max={40} />
            <Meter label="Evidence" value={inv.components.evidence} max={30} />
            <Meter label="Justification" value={inv.components.justification} max={30} />
          </div>
        </Card>
        <Card title="Investigation outcomes">
          {outcomes.length === 0 ? <EmptyState title="No submitted investigations yet." /> : (
            <BarList ariaLabel="Investigation outcomes" items={outcomes.map(([k, v]) => ({ key: k, label: OUTCOME_LABEL[k]?.en ?? k, value: v }))} />
          )}
        </Card>
      </div>

      <WorkspaceStats w={p.workspace} language={user.explanation_language} timeZone={user.timezone} />

      <MentorNote defaultLanguage={user.explanation_language} az={advice.az} en={advice.en} />

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Recent graded investigations" bodyClassName="p-0">
          {inv.recent.length === 0 ? <EmptyState title="No graded investigations yet."><Link to="/learning?tab=scenarios" className="text-accent hover:underline">Start a scenario</Link></EmptyState> : (
            <table className="w-full text-sm">
              <thead className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
                <tr><th className="px-4 py-2 font-medium">Investigation</th><th className="px-4 py-2 font-medium">Verdict</th><th className="px-4 py-2 font-medium">Outcome</th><th className="px-4 py-2 text-right font-medium">Score</th></tr>
              </thead>
              <tbody className="divide-y divide-line">
                {inv.recent.map((r) => (
                  <tr key={r.id}>
                    <td className="px-4 py-2"><Link to={`/investigations/${r.id}`} className="font-mono text-xs text-accent hover:underline">{r.id}</Link><span className="block text-[11px] text-fg-subtle">{formatDateTime(r.submitted_at, user.timezone)}</span></td>
                    <td className="px-4 py-2 text-xs">{r.verdict ? VERDICT_LABEL[r.verdict] : '—'}</td>
                    <td className="px-4 py-2 text-xs text-fg-muted">{r.outcome ? OUTCOME_LABEL[r.outcome]?.en ?? r.outcome : '—'}</td>
                    <td className="px-4 py-2 text-right tabular-nums">{r.score ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        <Card title="XP history" bodyClassName="p-0">
          {p.ledger.length === 0 ? <EmptyState title="No XP earned yet." /> : (
            <ul className="divide-y divide-line">
              {p.ledger.map((e) => (
                <li key={`${e.source_type}-${e.source_ref}`} className="flex items-start justify-between gap-3 px-4 py-2 text-sm">
                  <div className="min-w-0">
                    <Badge>{XP_SOURCE_LABEL[e.source_type] ?? e.source_type}</Badge>
                    <span className="ml-2 text-xs text-fg-muted">{e.reason}</span>
                    <span className="block text-[11px] text-fg-subtle">{formatDateTime(e.occurred_at, user.timezone)}</span>
                  </div>
                  <span className="shrink-0 font-mono text-sm tabular-nums text-emerald-300">+{e.points}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <LeaderboardCard />
        <Card title="How XP is earned">
          <ul className="list-disc space-y-1 pl-4 text-xs text-fg-muted">{p.rules.map((r) => <li key={r}>{r}</li>)}</ul>
          <p className="mt-3 text-xs text-fg-subtle">Levels: {p.levels.map((l) => `${l.name} (${formatNumber(l.floor)})`).join(' · ')}</p>
        </Card>
      </div>
    </div>
  )
}

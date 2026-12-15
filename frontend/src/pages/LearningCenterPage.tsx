import { BookOpen, CheckCircle2, CircleDashed, Network, PlayCircle } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { Badge } from '../components/ui/Badge'
import { Callout } from '../components/ui/Callout'
import { Spinner } from '../components/ui/Spinner'
import { Tabs } from '../components/ui/Tabs'
import { Glossary } from '../components/learning/Glossary'
import { DIFFICULTY_TONE } from '../config/training'
import { api } from '../lib/api'
import type { ScenarioSummary, TopicSummary, TrackSummary } from '../lib/types'

type Tab = 'topics' | 'scenarios' | 'glossary'

function Progress({ value, total, label }: { value: number; total: number; label: string }) {
  const pct = total ? Math.round((value / total) * 100) : 0
  return (
    <div className="min-w-[220px] flex-1">
      <div className="flex justify-between text-xs text-fg-muted"><span>{label}</span><span className="tabular-nums">{value} / {total}</span></div>
      <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-surface-3" role="progressbar" aria-label={label} aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
        <div className="h-full rounded-full bg-accent" style={{ width: `${pct}%` }} />
      </div>
    </div>
  )
}

export function LearningCenterPage() {
  const { user } = useAuth()
  const [sp, setSp] = useSearchParams()
  const tab: Tab = sp.get('tab') === 'scenarios' ? 'scenarios' : sp.get('tab') === 'glossary' ? 'glossary' : 'topics'
  const [topics, setTopics] = useState<TopicSummary[] | null>(null)
  const [scenarios, setScenarios] = useState<ScenarioSummary[] | null>(null)
  const [tracks, setTracks] = useState<TrackSummary[]>([])
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    Promise.all([api.topics(), api.scenarios()]).then(([t, s]) => { setTopics(t.items); setScenarios(s.items) }, (e: Error) => setError(e.message))
    api.tracks().then((r) => setTracks(r.items), () => setTracks([]))
  }, [])
  if (!user) return null
  const passed = topics?.filter((t) => t.passed).length ?? 0
  const done = scenarios?.filter((s) => s.completed > 0).length ?? 0

  return (
    <div className="mx-auto max-w-[1200px] space-y-4 px-6 py-6">
      <div>
        <h2 className="text-xl font-semibold">Learning Center</h2>
        <p className="mt-1 max-w-3xl text-sm text-fg-muted">
          Twelve topics in Azerbaijani (with English technical terms) tied to what you see in this SOC, and twelve guided investigation
          scenarios. Knowledge checks and scenario answers are graded on the server; answers are only revealed after you submit.
        </p>
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {!topics || !scenarios ? <div className="flex justify-center p-10"><Spinner /></div> : (
        <>
          <div className="flex flex-wrap gap-6 rounded-lg border border-line bg-surface px-5 py-4">
            <Progress value={passed} total={topics.length} label="Knowledge checks passed" />
            <Progress value={done} total={scenarios.length} label="Scenarios completed" />
          </div>
          <Tabs label="Learning Center sections" value={tab} onChange={(t) => setSp(t === 'topics' ? {} : { tab: t })}
            tabs={[{ value: 'topics', label: 'Topics', count: topics.length }, { value: 'scenarios', label: 'Scenarios', count: scenarios.length }, { value: 'glossary', label: 'Glossary' }]} />
          {tracks.length > 0 && (
            <nav aria-label="Learning tracks" className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Tracks</span>
              {tracks.map((t) => (
                <Link key={t.key} to={t.path ?? `/learning/${t.key}`} className="inline-flex items-center gap-2 rounded-md border border-line bg-surface px-3 py-1.5 text-sm hover:border-accent">
                  {t.icon ? <span aria-hidden>{t.icon}</span> : <Network className="size-4 text-accent" aria-hidden />}
                  <span className="font-medium">{t.title}</span>
                  <span className="text-xs tabular-nums text-fg-subtle">
                    {t.available > 0 ? `${t.completed}/${t.available} modules` : <span lang="az">{t.modules} modul · hazırlanır</span>}
                  </span>
                </Link>
              ))}
            </nav>
          )}
          {tab === 'glossary' ? <Glossary /> : tab === 'topics' ? (
            <ol className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {topics.map((t, i) => (
                <li key={t.key}>
                  <Link to={`/learning/topics/${t.key}`} className="flex h-full flex-col rounded-lg border border-line bg-surface p-4 transition-colors hover:border-accent">
                    <div className="flex items-start justify-between gap-2">
                      <span className="font-mono text-[11px] text-fg-subtle">{String(i + 1).padStart(2, '0')}</span>
                      {t.passed ? <Badge tone="success"><CheckCircle2 className="size-3" aria-hidden /> Passed</Badge>
                        : t.attempts ? <Badge tone="warning">Not passed yet</Badge> : <Badge>Not started</Badge>}
                    </div>
                    <h3 className="mt-1 text-sm font-semibold">{t.title}</h3>
                    <p className="text-xs text-fg-subtle">{t.title_az}</p>
                    <p className="mt-2 flex-1 text-xs leading-relaxed text-fg-muted">{t.summary}</p>
                    <p className="mt-3 flex items-center gap-1 text-[11px] text-fg-subtle"><BookOpen className="size-3" aria-hidden /> {t.questions} questions{t.best && <> · best {t.best.correct}/{t.best.total}</>}</p>
                  </Link>
                </li>
              ))}
            </ol>
          ) : (
            <div className="overflow-hidden rounded-lg border border-line bg-surface">
              <table className="w-full text-sm">
                <thead className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
                  <tr><th className="px-4 py-2 font-medium">Scenario</th><th className="px-4 py-2 font-medium">Difficulty</th><th className="hidden px-4 py-2 font-medium md:table-cell">Log sources</th><th className="px-4 py-2 font-medium">Status</th><th className="px-4 py-2 font-medium">Best score</th></tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {scenarios.map((s) => (
                    <tr key={s.key} className="hover:bg-surface-2">
                      <td className="px-4 py-2.5">
                        <Link to={`/learning/scenarios/${s.key}`} className="font-medium hover:text-accent">
                          <span className="mr-2 font-mono text-xs text-fg-subtle">{s.key}</span>{s.title}
                        </Link>
                      </td>
                      <td className="px-4 py-2.5"><Badge tone={DIFFICULTY_TONE[s.difficulty]}>{s.difficulty}</Badge></td>
                      <td className="hidden px-4 py-2.5 text-xs text-fg-muted md:table-cell">{s.logs.join(', ')}</td>
                      <td className="px-4 py-2.5 text-xs">
                        {s.active_run ? <span className="inline-flex items-center gap-1 text-amber-300"><PlayCircle className="size-3.5" aria-hidden /> In progress</span>
                          : s.completed ? <span className="inline-flex items-center gap-1 text-emerald-300"><CheckCircle2 className="size-3.5" aria-hidden /> Completed{s.completed > 1 ? ` ×${s.completed}` : ''}</span>
                            : <span className="inline-flex items-center gap-1 text-fg-subtle"><CircleDashed className="size-3.5" aria-hidden /> Not started</span>}
                      </td>
                      <td className="px-4 py-2.5 tabular-nums">{s.best_score ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  )
}

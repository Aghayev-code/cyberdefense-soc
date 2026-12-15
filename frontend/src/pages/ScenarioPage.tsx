import { CheckCircle2, PlayCircle, XCircle } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { Badge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { MentorNote } from '../components/ui/MentorNote'
import { Spinner } from '../components/ui/Spinner'
import { OUTCOME_LABEL, VERDICT_LABEL } from '../config/investigation'
import { DIFFICULTY_TONE, LOG_LABEL } from '../config/training'
import { api } from '../lib/api'
import { formatDateTime, formatDuration, formatNumber } from '../lib/format'
import type { ScenarioDetail, ScenarioReview } from '../lib/types'
import { BackLink } from '../components/ui/BackLink'

function Check({ ok, label }: { ok: boolean; label: string }) {
  return (
    <span className={ok ? 'inline-flex items-center gap-1 text-emerald-300' : 'inline-flex items-center gap-1 text-rose-300'}>
      {ok ? <CheckCircle2 className="size-4" aria-hidden /> : <XCircle className="size-4" aria-hidden />}{label}
    </span>
  )
}

function Review({ r, lang }: { r: ScenarioReview; lang: 'az' | 'en' }) {
  return (
    <section id="answer-key" className="space-y-4 rounded-lg border border-line bg-surface p-5" aria-labelledby="review-title">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 id="review-title" className="text-base font-semibold">Answer key and debrief</h3>
        <span className="text-xs text-fg-subtle">Run {r.run_id} · score {r.score ?? '—'}/100{r.outcome && ` · ${OUTCOME_LABEL[r.outcome]?.en ?? r.outcome}`}</span>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="rounded-md border border-line bg-surface-2 px-4 py-3 text-sm">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Classification</div>
          <div className="mt-1">Expected <b>{VERDICT_LABEL[r.expected_verdict]}</b></div>
          <div className="mt-1"><Check ok={r.your_verdict === r.expected_verdict} label={`You chose ${VERDICT_LABEL[r.your_verdict]}`} /></div>
        </div>
        <div className="rounded-md border border-line bg-surface-2 px-4 py-3 text-sm">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Escalation</div>
          <div className="mt-1">{r.escalation_required ? <b>Escalation required</b> : <b>No escalation needed</b>}</div>
          <div className="mt-1"><Check ok={r.you_escalated === r.escalation_required} label={r.you_escalated ? 'You escalated' : 'You did not escalate'} /></div>
        </div>
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <div>
          <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">What happened (timeline)</h4>
          <ol className="list-decimal space-y-1 pl-5 text-sm text-fg-muted">{r.expected_timeline.map((x, i) => <li key={i}>{x}</li>)}</ol>
        </div>
        <div>
          <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Evidence that decides it</h4>
          <ul className="list-disc space-y-1 pl-4 text-sm text-fg-muted">{r.expected_evidence.map((x, i) => <li key={i}>{x}</li>)}</ul>
        </div>
      </div>
      {r.key_points.length > 0 && (
        <div>
          <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Key facts in your run</h4>
          <ul className="list-disc space-y-1 pl-4 text-sm text-fg-muted">{r.key_points.map((x, i) => <li key={i}>{x}</li>)}</ul>
        </div>
      )}
      <MentorNote defaultLanguage={lang} az={r.explanation.az} en={r.explanation.en} />
      <div lang="az" className="rounded-md border border-line bg-surface-2 p-4 text-sm">
        <h4 className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Michael Carter: rəy</h4>
        <p className="mt-1 leading-relaxed text-fg-muted">{r.mentor_feedback_az}</p>
        <h4 className="mt-3 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Tez-tez edilən səhvlər</h4>
        <ul className="mt-1 list-disc space-y-0.5 pl-4 text-fg-muted">{r.common_mistakes_az.map((x, i) => <li key={i}>{x}</li>)}</ul>
      </div>
      {r.techniques.length > 0 && (
        <p className="text-xs text-fg-muted">ATT&CK: {r.techniques.map((t, i) => (
          <span key={t.id}>{i > 0 && ', '}<Link to={`/mitre?t=${t.id}`} className="font-mono text-accent hover:underline">{t.id}</Link> {t.name}</span>
        ))}</p>
      )}
    </section>
  )
}

export function ScenarioPage() {
  const { user } = useAuth()
  const navigate = useNavigate()
  const { scenarioKey = '' } = useParams()
  const [s, setS] = useState<ScenarioDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [starting, setStarting] = useState(false)
  useEffect(() => { api.scenario(scenarioKey).then(setS, (e: Error) => setError(e.message)) }, [scenarioKey])

  if (!user) return null
  if (error && !s) return <div className="mx-auto max-w-[1000px] px-6 py-6"><Callout tone="error">{error}</Callout></div>
  if (!s) return <div className="flex justify-center p-10"><Spinner /></div>

  const active = s.runs.find((r) => r.status === 'in_progress')
  const start = async () => {
    setStarting(true)
    setError(null)
    try {
      const r = await api.startScenario(s.key)
      if (r.run.investigation_id) navigate(`/investigations/${r.run.investigation_id}`)
    } catch (e) {
      setError((e as Error).message)
      setStarting(false)
    }
  }

  return (
    <div className="mx-auto max-w-[1000px] space-y-4 px-6 py-6">
      <div>
        <BackLink to="/learning?tab=scenarios" label="Back to scenarios" />
        <p className="text-xs text-fg-subtle"><Link to="/learning?tab=scenarios" className="hover:text-fg">Learning Center</Link> / Scenarios</p>
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-xl font-semibold"><span className="mr-2 font-mono text-base text-fg-subtle">{s.key}</span>{s.title}</h2>
          <Badge tone={DIFFICULTY_TONE[s.difficulty]}>{s.difficulty}</Badge>
        </div>
      </div>
      {error && <Callout tone="error">{error}</Callout>}

      <section className="space-y-4 rounded-lg border border-line bg-surface p-5">
        <div>
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Background</h3>
          <p className="mt-1 text-sm leading-relaxed">{s.background}</p>
        </div>
        <MentorNote defaultLanguage={user.explanation_language} title="Michael Carter · Briefing" az={s.background_az} en={s.background} />
        <div className="grid gap-4 md:grid-cols-[1fr_260px]">
          <div>
            <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Your tasks</h3>
            <ol className="list-decimal space-y-1 pl-5 text-sm text-fg-muted">{s.tasks.map((t, i) => <li key={i}>{t}</li>)}</ol>
          </div>
          <dl className="space-y-2 text-sm">
            <div><dt className="text-[11px] uppercase tracking-wider text-fg-subtle">Initial alert</dt><dd><Link to={`/detection-rules/${s.initial_alert_rule}`} className="font-mono text-xs text-accent hover:underline">{s.initial_alert_rule}</Link></dd></div>
            <div><dt className="text-[11px] uppercase tracking-wider text-fg-subtle">Log sources</dt><dd className="text-fg-muted">{s.logs.map((l) => LOG_LABEL[l] ?? l).join(', ')}</dd></div>
            <div><dt className="text-[11px] uppercase tracking-wider text-fg-subtle">XP multiplier</dt><dd className="text-fg-muted">×{s.xp_multiplier} of the mentor score</dd></div>
          </dl>
        </div>
        <div className="flex flex-wrap items-center gap-3 border-t border-line pt-4">
          {active ? (
            <Link to={`/investigations/${active.investigation_id}`} className="inline-flex h-9 items-center gap-2 rounded-md bg-accent-strong px-4 text-sm font-medium text-white hover:bg-sky-500">
              <PlayCircle className="size-4" aria-hidden /> Continue investigation {active.investigation_id}
            </Link>
          ) : (
            <Button onClick={start} loading={starting}><PlayCircle className="size-4" aria-hidden /> {s.runs.length ? 'Start a new run' : 'Start scenario'}</Button>
          )}
          <p className="text-xs text-fg-subtle">
            {starting ? 'Generating the scenario activity and background traffic, then running detection…'
              : 'Starting generates fresh synthetic activity in the lab, raises the initial alert and opens an investigation assigned to you.'}
          </p>
        </div>
      </section>

      {s.runs.length > 0 && (
        <section className="overflow-hidden rounded-lg border border-line bg-surface" aria-label="Your runs">
          <table className="w-full text-sm">
            <thead className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
              <tr><th className="px-4 py-2 font-medium">Run</th><th className="px-4 py-2 font-medium">Started</th><th className="px-4 py-2 font-medium">Status</th><th className="px-4 py-2 font-medium">Investigation</th><th className="px-4 py-2 font-medium">Time</th><th className="px-4 py-2 font-medium">Score</th></tr>
            </thead>
            <tbody className="divide-y divide-line">
              {s.runs.map((r) => (
                <tr key={r.id}>
                  <td className="px-4 py-2 font-mono text-xs">{r.id}<span className="block text-[11px] text-fg-subtle">{formatNumber(r.events_generated)} events</span></td>
                  <td className="px-4 py-2 text-xs">{formatDateTime(r.started_at, user.timezone)}</td>
                  <td className="px-4 py-2">{r.status === 'completed' ? <Badge tone="success">Completed</Badge> : <Badge tone="warning">In progress</Badge>}</td>
                  <td className="px-4 py-2">{r.investigation_id && <Link to={`/investigations/${r.investigation_id}`} className="font-mono text-xs text-accent hover:underline">{r.investigation_id}</Link>}</td>
                  <td className="px-4 py-2 text-xs tabular-nums">{r.duration_seconds !== null ? formatDuration(r.duration_seconds) : '—'}</td>
                  <td className="px-4 py-2 tabular-nums">{r.score ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {s.review ? <Review r={s.review} lang={user.explanation_language} /> : (
        <Callout tone="info">The expected verdict, timeline, decisive evidence and mentor feedback are revealed here after you submit the scenario's investigation.</Callout>
      )}
    </div>
  )
}

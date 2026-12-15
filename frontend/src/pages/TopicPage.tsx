import { ArrowLeft, ArrowRight, CheckCircle2, Home, MessageCircle, XCircle } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { WrittenQuestion } from '../components/learning/WrittenQuestion'
import { Badge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Spinner } from '../components/ui/Spinner'
import { DIFFICULTY_TONE } from '../config/training'
import { api } from '../lib/api'
import { cn } from '../lib/cn'
import { formatDateTime } from '../lib/format'
import type { CheckResult, TopicDetail } from '../lib/types'
import { BackLink } from '../components/ui/BackLink'

export function TopicPage() {
  const { user } = useAuth()
  const { topicKey = '' } = useParams()
  const [topic, setTopic] = useState<TopicDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [answers, setAnswers] = useState<Record<string, number>>({})
  const [result, setResult] = useState<CheckResult | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let live = true
    api.topic(topicKey).then((t) => {
      if (!live) return
      setTopic(t)
      setAnswers({})
      setResult(null)
      setError(null)
    }, (e: Error) => live && setError(e.message))
    return () => { live = false }
  }, [topicKey])

  if (!user) return null
  if (error && !topic) return <div className="mx-auto max-w-[900px] px-6 py-6"><Callout tone="error">{error}</Callout></div>
  if (!topic) return <div className="flex justify-center p-10"><Spinner /></div>

  const complete = topic.questions.every((q) => answers[q.id] !== undefined)
  const submit = async () => {
    setBusy(true)
    setError(null)
    try {
      const r = await api.submitCheck(topic.key, answers)
      setResult(r)
      setTopic(await api.topic(topic.key))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const byId = Object.fromEntries((result?.results ?? []).map((r) => [r.id, r]))

  return (
    <div className="mx-auto max-w-[900px] space-y-5 px-6 py-6">
      <div>
        <BackLink to="/learning" label="Back to Learning Center" />
        <p className="text-xs text-fg-subtle"><Link to="/learning" className="hover:text-fg">Learning Center</Link> / Topic</p>
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-xl font-semibold">{topic.title}</h2>
          {topic.passed && <Badge tone="success"><CheckCircle2 className="size-3" aria-hidden /> Passed</Badge>}
        </div>
        <p className="text-sm text-fg-subtle">{topic.title_az}</p>
        <p className="mt-2 text-sm text-fg-muted" lang="az">{topic.summary}</p>
      </div>

      <article lang="az" className="space-y-4 rounded-lg border border-line bg-surface p-5">
        {topic.sections.map((s) => (
          <section key={s.heading}>
            <h3 className="text-sm font-semibold">{s.heading}</h3>
            <p className="mt-1 text-sm leading-relaxed text-fg-muted">{s.body}</p>
            <div className="mt-2 grid gap-2 md:grid-cols-2">
              <div className="rounded-md border border-sky-900/60 bg-sky-950/20 px-3 py-2">
                <p className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-sky-300"><MessageCircle className="size-3.5" aria-hidden /> Sadə dillə</p>
                <p className="mt-1 text-[13px] leading-relaxed text-fg-muted">{s.simple}</p>
              </div>
              <div className="rounded-md border border-amber-900/60 bg-amber-950/20 px-3 py-2">
                <p className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-amber-300"><Home className="size-3.5" aria-hidden /> Gündəlik həyatdan nümunə</p>
                <p className="mt-1 text-[13px] leading-relaxed text-fg-muted">{s.example}</p>
              </div>
            </div>
          </section>
        ))}
      </article>

      <div className="grid gap-4 md:grid-cols-2">
        <section className="rounded-lg border border-line bg-surface p-5">
          <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Key terms</h3>
          <dl className="space-y-2 text-sm" lang="az">
            {topic.terms.map((t) => <div key={t.term}><dt className="font-medium" lang="en">{t.term}</dt><dd className="text-xs text-fg-muted">{t.definition}</dd></div>)}
          </dl>
        </section>
        <section className="rounded-lg border border-line bg-surface p-5">
          <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">See it in the platform</h3>
          <ul className="space-y-2 text-sm">
            {topic.examples.map((e) => (
              <li key={e.path}><Link to={e.path} className="font-medium text-accent hover:underline">{e.label}</Link><p className="text-xs text-fg-muted" lang="az">{e.description}</p></li>
            ))}
          </ul>
        </section>
      </div>

      <section className="rounded-lg border border-line bg-surface p-5" aria-labelledby="check-title">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h3 id="check-title" className="text-sm font-semibold">Knowledge check</h3>
          <p className="text-xs text-fg-subtle">Pass with {topic.pass_mark} of {topic.questions.length} correct. XP is awarded once, the first time you pass.</p>
        </div>
        <ol className="mt-3 space-y-4" lang="az">
          {topic.questions.map((q, qi) => {
            const r = byId[q.id]
            return (
              <li key={q.id}>
                <fieldset>
                  <legend className="text-sm font-medium">{qi + 1}. {q.text}</legend>
                  <div className="mt-2 space-y-1.5">
                    {q.options.map((o, oi) => {
                      const chosen = answers[q.id] === oi
                      const isCorrect = r && r.correct_option === oi
                      return (
                        <label key={oi} className={cn('flex cursor-pointer items-start gap-2 rounded-md border px-3 py-2 text-sm',
                          r ? (isCorrect ? 'border-emerald-800 bg-emerald-950/30' : chosen ? 'border-rose-800 bg-rose-950/30' : 'border-line')
                            : chosen ? 'border-accent bg-accent-soft' : 'border-line hover:border-line-strong')}>
                          <input type="radio" name={q.id} className="mt-0.5 accent-sky-500" checked={chosen} disabled={!!result}
                            onChange={() => setAnswers((a) => ({ ...a, [q.id]: oi }))} />
                          <span>{o}</span>
                        </label>
                      )
                    })}
                  </div>
                  {r && (
                    <p className={cn('mt-2 flex gap-1.5 text-xs', r.is_correct ? 'text-emerald-300' : 'text-rose-300')}>
                      {r.is_correct ? <CheckCircle2 className="mt-px size-3.5 shrink-0" aria-hidden /> : <XCircle className="mt-px size-3.5 shrink-0" aria-hidden />}
                      <span className="text-fg-muted">{r.explanation}</span>
                    </p>
                  )}
                </fieldset>
              </li>
            )
          })}
        </ol>
        {error && <Callout tone="error" className="mt-3">{error}</Callout>}
        {result ? (
          <div className="mt-4 space-y-3">
            <Callout tone={result.passed ? 'success' : 'warning'} title={`${result.correct} of ${result.total} correct`}>
              {result.passed ? (result.xp_awarded ? `Passed. +${result.xp_awarded} XP.` : 'Passed. XP for this topic was already awarded.') : 'Not passed yet. Review the explanations and the topic, then try again.'}
            </Callout>
            <Button variant="secondary" onClick={() => { setResult(null); setAnswers({}) }}>Try again</Button>
          </div>
        ) : (
          <Button className="mt-4" onClick={submit} loading={busy} disabled={!complete}>Submit answers</Button>
        )}
        {topic.history.length > 0 && (
          <p className="mt-3 text-[11px] text-fg-subtle">
            Previous attempts: {topic.history.map((h) => `${h.correct}/${h.total} (${formatDateTime(h.created_at, user.timezone)})`).join(' · ')}
          </p>
        )}
      </section>

      {topic.written.length > 0 && (
        <section lang="az" className="rounded-lg border border-line bg-surface p-5" aria-labelledby="written-title">
          <h3 id="written-title" className="text-sm font-semibold">Yazılı suallar</h3>
          <p className="mt-0.5 text-xs text-fg-subtle">
            Cavabı öz sözlərinizlə yazın, sonra nümunə cavabla müqayisə edin. Bu suallar bal vermir: məqsəd mövzunu nə qədər başa düşdüyünüzü özünüz görməkdir.
          </p>
          <ol className="mt-3 space-y-5">
            {topic.written.map((w, i) => <WrittenQuestion key={`${topic.key}-${w.id}`} topicKey={topic.key} n={i + 1} id={w.id} text={w.text} saved={w.saved} timeZone={user.timezone} />)}
          </ol>
        </section>
      )}

      {topic.practice.length > 0 && (
        <section className="rounded-lg border border-line bg-surface p-5" aria-labelledby="practice-title">
          <h3 id="practice-title" className="text-sm font-semibold">Practise this topic in a scenario</h3>
          <p className="mt-0.5 text-xs text-fg-subtle" lang="az">Bu mövzunu sintetik, təhlükəsiz bir alert üzərində tətbiq edin. Cavablar yalnız araşdırmanı təqdim etdikdən sonra göstərilir.</p>
          <ul className="mt-3 grid gap-2 sm:grid-cols-2">
            {topic.practice.map((s) => (
              <li key={s.key}>
                <Link to={`/learning/scenarios/${s.key}`} className="flex h-full items-start justify-between gap-2 rounded-md border border-line px-3 py-2.5 hover:border-accent">
                  <span><span className="mr-1.5 font-mono text-[11px] text-fg-subtle">{s.key}</span><span className="text-sm font-medium">{s.title}</span></span>
                  <Badge tone={DIFFICULTY_TONE[s.difficulty]}>{s.difficulty}</Badge>
                </Link>
              </li>
            ))}
          </ul>
        </section>
      )}

      <nav className="flex justify-between text-sm" aria-label="Topic navigation">
        {topic.nav.previous ? <Link to={`/learning/topics/${topic.nav.previous}`} className="inline-flex items-center gap-1 text-fg-muted hover:text-fg"><ArrowLeft className="size-4" aria-hidden /> Previous topic</Link> : <span />}
        {topic.nav.next ? <Link to={`/learning/topics/${topic.nav.next}`} className="inline-flex items-center gap-1 text-fg-muted hover:text-fg">Next topic <ArrowRight className="size-4" aria-hidden /></Link> : <span />}
      </nav>
    </div>
  )
}

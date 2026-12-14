import { ArrowLeft, ArrowRight, CheckCircle2, ExternalLink, Home, Lock, MessageCircle, XCircle } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { CaptureViewer, LabTerminal, SubnetCalculator } from '../components/networking/LabTools'
import { Badge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Spinner } from '../components/ui/Spinner'
import { Segmented, Tabs } from '../components/ui/Tabs'
import { api } from '../lib/api'
import { cn } from '../lib/cn'
import { formatDateTime } from '../lib/format'
import type { NetModuleDetail, NetPracticeResult, NetTheoryResult, NetTool } from '../lib/types'

type Part = 'theory' | 'practice'
const TOOL_LABEL: Record<NetTool, string> = { terminal: 'Terminal', capture: 'Wireshark capture', subnet: 'Subnet calculator', evidence: 'Evidence' }

function Result({ ok, text }: { ok: boolean; text: string }) {
  return (
    <p className={cn('mt-2 flex gap-1.5 text-xs', ok ? 'text-emerald-300' : 'text-rose-300')}>
      {ok ? <CheckCircle2 className="mt-px size-3.5 shrink-0" aria-hidden /> : <XCircle className="mt-px size-3.5 shrink-0" aria-hidden />}
      <span className="text-fg-muted">{text}</span>
    </p>
  )
}

function Theory({ mod, onPassed }: { mod: NetModuleDetail; onPassed: () => void }) {
  const lessons = mod.theory.lessons
  const [step, setStep] = useState(0) // 0..lessons.length-1 = lesson, lessons.length = quiz
  const [answers, setAnswers] = useState<Record<string, number>>({})
  const [result, setResult] = useState<NetTheoryResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const quiz = step === lessons.length
  const lesson = lessons[step]
  const byId = Object.fromEntries((result?.results ?? []).map((r) => [r.id, r]))
  const submit = async () => {
    setBusy(true); setError(null)
    try { const r = await api.netTheory(mod.key, answers); setResult(r); if (r.passed) onPassed() } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }

  return (
    <div className="space-y-4">
      <ol className="flex flex-wrap gap-1.5" aria-label="Theory steps">
        {[...lessons.map((l) => l.title), 'Sual'].map((t, i) => (
          <li key={t}>
            <button type="button" onClick={() => setStep(i)} aria-current={step === i ? 'step' : undefined}
              className={cn('rounded-full border px-3 py-1 text-xs', step === i ? 'border-accent bg-accent-soft text-fg' : 'border-line text-fg-muted hover:text-fg')}>
              <span className="mr-1 font-mono text-fg-subtle">{i + 1}</span>{t}
            </button>
          </li>
        ))}
      </ol>

      {!quiz && lesson ? (
        <article lang="az" className="space-y-4 rounded-lg border border-line bg-surface p-5">
          <h3 className="text-base font-semibold">{lesson.title}</h3>
          {lesson.sections.map((s) => (
            <section key={s.heading}>
              <h4 className="text-sm font-semibold">{s.heading}</h4>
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
          <div className="flex justify-between">
            {step > 0 ? <Button variant="ghost" onClick={() => setStep(step - 1)}><ArrowLeft className="size-4" aria-hidden /> Previous</Button> : <span />}
            <Button onClick={() => setStep(step + 1)}>{step + 1 === lessons.length ? 'Go to the theory check' : 'Next lesson'} <ArrowRight className="size-4" aria-hidden /></Button>
          </div>
        </article>
      ) : (
        <section className="rounded-lg border border-line bg-surface p-5" aria-labelledby="theory-check">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 id="theory-check" className="text-sm font-semibold">Theory check</h3>
            <p className="text-xs text-fg-subtle">Pass with {mod.theory.pass_mark} of {mod.theory.questions.length} correct to open the practice.</p>
          </div>
          <ol className="mt-3 space-y-4" lang="az">
            {mod.theory.questions.map((q, qi) => {
              const r = byId[q.id]
              return (
                <li key={q.id}>
                  <fieldset>
                    <legend className="text-sm font-medium">{qi + 1}. {q.text}</legend>
                    <div className="mt-2 space-y-1.5">
                      {q.options.map((o, oi) => {
                        const chosen = answers[q.id] === oi
                        return (
                          <label key={oi} className={cn('flex cursor-pointer items-start gap-2 rounded-md border px-3 py-2 text-sm',
                            r ? (r.correct_option === oi ? 'border-emerald-800 bg-emerald-950/30' : chosen ? 'border-rose-800 bg-rose-950/30' : 'border-line')
                              : chosen ? 'border-accent bg-accent-soft' : 'border-line hover:border-line-strong')}>
                            <input type="radio" name={q.id} className="mt-0.5 accent-sky-500" checked={chosen} disabled={!!result}
                              onChange={() => setAnswers((a) => ({ ...a, [q.id]: oi }))} />
                            <span>{o}</span>
                          </label>
                        )
                      })}
                    </div>
                    {r && <Result ok={r.is_correct} text={r.explanation} />}
                  </fieldset>
                </li>
              )
            })}
          </ol>
          {error && <Callout tone="error" className="mt-3">{error}</Callout>}
          {result ? (
            <div className="mt-4 space-y-3">
              <Callout tone={result.passed ? 'success' : 'warning'} title={`${result.correct} of ${result.total} correct`}>
                {result.passed ? 'Theory passed. The practice part is now open.' : 'Not passed yet. Re-read the lessons and try again.'}
              </Callout>
              <div className="flex flex-wrap gap-2">
                {result.passed && <Link to="?part=practice" className="inline-flex items-center gap-1 rounded-md bg-accent-strong px-3 py-1.5 text-sm font-medium text-white hover:bg-sky-500">Open the practice <ArrowRight className="size-4" aria-hidden /></Link>}
                <Button variant="secondary" onClick={() => { setResult(null); setAnswers({}) }}>Try again</Button>
              </div>
            </div>
          ) : (
            <Button className="mt-4" onClick={submit} loading={busy} disabled={mod.theory.questions.some((q) => answers[q.id] === undefined)}>Submit answers</Button>
          )}
        </section>
      )}
    </div>
  )
}

function Practice({ mod }: { mod: NetModuleDetail }) {
  const p = mod.practice!
  // tools in the order the tasks first use them, so the first task's tool opens first
  const tools = [...new Set(p.tasks.map((x) => x.tool))].filter((t) => t !== 'evidence')
  const [tool, setTool] = useState<NetTool | undefined>(tools[0])
  const [answers, setAnswers] = useState<Record<string, string | number>>({})
  const [result, setResult] = useState<NetPracticeResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const byId = Object.fromEntries((result?.results ?? []).map((r) => [r.id, r]))
  const complete = p.tasks.every((t) => (t.kind === 'choice' ? typeof answers[t.id] === 'number' : String(answers[t.id] ?? '').trim() !== ''))
  const submit = async () => {
    setBusy(true); setError(null)
    try {
      const body = Object.fromEntries(p.tasks.map((t) => [t.id, t.kind === 'choice' ? Number(answers[t.id]) : String(answers[t.id]).trim()]))
      setResult(await api.netPractice(mod.key, body))
    } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }

  return (
    <div className="space-y-4">
      <div className={cn('grid gap-4', tools.length > 0 && 'lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]')}>
        {tools.length > 0 && tool && (
          <div className="space-y-2 lg:sticky lg:top-4 lg:self-start">
            {tools.length > 1 && <Segmented label="Lab tool" value={tool as 'terminal'} onChange={setTool} options={tools.map((t) => ({ value: t, label: TOOL_LABEL[t] }))} />}
            {/* every tool stays mounted so terminal history survives switching */}
            <div hidden={tool !== 'terminal'}>{tools.includes('terminal') && <LabTerminal />}</div>
            <div hidden={tool !== 'capture'}>{tools.includes('capture') && <CaptureViewer packets={p.capture} />}</div>
            <div hidden={tool !== 'subnet'}>{tools.includes('subnet') && <SubnetCalculator />}</div>
          </div>
        )}
        <section className="rounded-lg border border-line bg-surface p-5" aria-labelledby="tasks-title">
          <h3 id="tasks-title" className="text-sm font-semibold">Practice tasks</h3>
          <p className="mt-0.5 text-xs text-fg-subtle" lang="az">Cavabı alətdə tapın və yazın. Hamısı server tərəfində yoxlanılır; düzgün cavablar yalnız təqdim etdikdən sonra görünür.</p>
          <ol className="mt-3 space-y-4" lang="az">
            {p.tasks.map((t, i) => {
              const r = byId[t.id]
              return (
                <li key={t.id} className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium">{i + 1}. {t.prompt}</span>
                    {t.tool !== 'evidence' ? (
                      <button type="button" lang="en" onClick={() => setTool(t.tool)} className="rounded border border-line px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-fg-subtle hover:border-accent hover:text-fg">{TOOL_LABEL[t.tool]}</button>
                    ) : <span lang="en" className="rounded border border-line px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-fg-subtle">{TOOL_LABEL.evidence}</span>}
                  </div>
                  {t.evidence && <pre className="overflow-x-auto whitespace-pre-wrap rounded-md border border-line bg-[#050b14] px-3 py-2 font-mono text-[11.5px] leading-relaxed text-fg-muted">{t.evidence}</pre>}
                  {t.kind === 'choice' ? (
                    <fieldset className="space-y-1.5">
                      <legend className="sr-only">{t.prompt}</legend>
                      {t.options.map((o, oi) => {
                        const chosen = answers[t.id] === oi
                        return (
                          <label key={oi} className={cn('flex cursor-pointer items-start gap-2 rounded-md border px-3 py-2 text-sm',
                            r ? (r.correct_option === oi ? 'border-emerald-800 bg-emerald-950/30' : chosen ? 'border-rose-800 bg-rose-950/30' : 'border-line')
                              : chosen ? 'border-accent bg-accent-soft' : 'border-line hover:border-line-strong')}>
                            <input type="radio" name={`task-${t.id}`} className="mt-0.5 accent-sky-500" checked={chosen} disabled={!!result}
                              onChange={() => setAnswers((a) => ({ ...a, [t.id]: oi }))} />
                            <span>{o}</span>
                          </label>
                        )
                      })}
                    </fieldset>
                  ) : (
                    <input aria-label={`Answer to task ${i + 1}`} value={String(answers[t.id] ?? '')} disabled={!!result} maxLength={200} spellCheck={false}
                      onChange={(e) => setAnswers((a) => ({ ...a, [t.id]: e.target.value }))} placeholder="Cavab"
                      className={cn('w-full rounded-md border bg-surface-2 px-3 py-1.5 font-mono text-sm outline-none focus:border-accent',
                        r ? (r.is_correct ? 'border-emerald-800' : 'border-rose-800') : 'border-line-strong')} />
                  )}
                  {t.hint && !r && <p className="text-[11px] text-fg-subtle">İpucu: {t.hint}</p>}
                  {r && <Result ok={r.is_correct} text={`${r.is_correct ? '' : `Düzgün cavab: ${r.expected}. `}${r.explanation}`} />}
                </li>
              )
            })}
          </ol>
          {error && <Callout tone="error" className="mt-3">{error}</Callout>}
          {result ? (
            <div className="mt-4 space-y-3">
              <Callout tone={result.passed ? 'success' : 'warning'} title={`${result.correct} of ${result.total} correct`}>
                {result.passed ? 'Practice passed. This module is complete.' : 'Not passed yet. Check the explanations, use the tools again and retry.'}
              </Callout>
              <Button variant="secondary" onClick={() => { setResult(null); setAnswers({}) }}>Try again</Button>
            </div>
          ) : <Button className="mt-4" onClick={submit} loading={busy} disabled={!complete}>Submit practice</Button>}
        </section>
      </div>

      <div className="grid gap-4 lg:grid-cols-3" lang="az">
        <section className="rounded-lg border border-line bg-surface p-5">
          <h3 className="text-sm font-semibold">Cisco Packet Tracer tapşırığı</h3>
          <p className="mt-0.5 text-xs text-fg-subtle">Packet Tracer-i öz kompüterinizdə açın və addımları edin.</p>
          <ol className="mt-2 list-decimal space-y-1.5 pl-5 text-[13px] text-fg-muted">{p.packet_tracer.map((s) => <li key={s}>{s}</li>)}</ol>
        </section>
        <section className="rounded-lg border border-line bg-surface p-5">
          <h3 className="text-sm font-semibold">Öz kompüterinizdə</h3>
          <p className="mt-0.5 text-xs text-fg-subtle">Yalnız öz cihazınızda və öz şəbəkənizdə işlədin.</p>
          <ul className="mt-2 space-y-2">
            {p.real_tools.map((r) => (
              <li key={r.command}>
                <p lang="en" className="text-[11px] uppercase tracking-wide text-fg-subtle">{r.tool}</p>
                <code className="block overflow-x-auto rounded bg-surface-2 px-2 py-1 font-mono text-xs">{r.command}</code>
                <p className="mt-0.5 text-xs text-fg-muted">{r.shows}</p>
              </li>
            ))}
          </ul>
        </section>
        <section className="rounded-lg border border-line bg-surface p-5">
          <h3 className="text-sm font-semibold">CyberDefense-də</h3>
          <p className="mt-0.5 text-xs text-fg-subtle">Bu mövzunu platformanın SOC alətlərində görün.</p>
          <ul className="mt-2 space-y-1.5 text-sm">
            {p.platform.map((l) => <li key={l.path + l.label}><Link to={l.path} className="inline-flex items-center gap-1 text-accent hover:underline">{l.label} <ExternalLink className="size-3" aria-hidden /></Link></li>)}
          </ul>
          <Link to="/learning/networking/tools" className="mt-3 inline-block text-xs text-fg-muted hover:text-fg">All network lab tools →</Link>
        </section>
      </div>
    </div>
  )
}

export function NetworkModulePage() {
  const { user } = useAuth()
  const { moduleKey = '' } = useParams()
  const [sp, setSp] = useSearchParams()
  const [mod, setMod] = useState<NetModuleDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const part: Part = sp.get('part') === 'practice' ? 'practice' : 'theory'
  const load = () => api.netModule(moduleKey).then(setMod, (e: Error) => setError(e.message))
  useEffect(() => {
    let live = true
    api.netModule(moduleKey).then((m) => { if (live) { setMod(m); setError(null) } }, (e: Error) => live && setError(e.message))
    return () => { live = false }
  }, [moduleKey])

  if (!user) return null
  if (error && mod?.key !== moduleKey) return <div className="mx-auto max-w-[1200px] px-6 py-6"><Callout tone="error">{error}</Callout></div>
  if (!mod || mod.key !== moduleKey) return <div className="flex justify-center p-10"><Spinner /></div>

  return (
    <div className="mx-auto max-w-[1200px] space-y-4 px-6 py-6">
      <div>
        <p className="text-xs text-fg-subtle"><Link to="/learning" className="hover:text-fg">Learning Center</Link> / <Link to="/learning/networking" className="hover:text-fg">Networking</Link> / Module {mod.num}</p>
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-xl font-semibold"><span aria-hidden className="mr-1.5">{mod.icon}</span>{mod.title}</h2>
          {mod.practice_passed ? <Badge tone="success"><CheckCircle2 className="size-3" aria-hidden /> Completed</Badge>
            : mod.theory_passed && <Badge tone="accent">Theory passed</Badge>}
        </div>
        <p className="text-sm text-fg-subtle">{mod.title_az}</p>
        <p className="mt-2 max-w-3xl text-sm text-fg-muted" lang="az">{mod.summary}</p>
      </div>

      <Tabs label="Module parts" value={part} onChange={(v) => setSp(v === 'theory' ? {} : { part: v })}
        tabs={[{ value: 'theory', label: '1 · Theory' }, { value: 'practice', label: mod.practice ? '2 · Practice' : '2 · Practice (locked)' }]} />

      {part === 'theory' ? <Theory key={mod.key} mod={mod} onPassed={load} />
        : mod.practice ? <Practice key={mod.key} mod={mod} />
          : (
            <div className="flex flex-col items-center gap-3 rounded-lg border border-line bg-surface p-10 text-center">
              <Lock className="size-6 text-fg-subtle" aria-hidden />
              <p className="text-sm text-fg-muted" lang="az">Praktika nəzəri sualları keçdikdən sonra açılır.</p>
              <Button onClick={() => setSp({})}>Go to theory</Button>
            </div>
          )}

      {mod.history.length > 0 && (
        <p className="text-[11px] text-fg-subtle">
          Previous attempts: {mod.history.map((h) => `${h.part} ${h.correct}/${h.total}${h.passed ? ' ✓' : ''} (${formatDateTime(h.created_at, user.timezone)})`).join(' · ')}
        </p>
      )}

      <nav className="flex justify-between text-sm" aria-label="Module navigation">
        {mod.nav.previous ? <Link to={`/learning/networking/${mod.nav.previous}`} className="inline-flex items-center gap-1 text-fg-muted hover:text-fg"><ArrowLeft className="size-4" aria-hidden /> Previous module</Link> : <span />}
        {mod.nav.next ? <Link to={`/learning/networking/${mod.nav.next}`} className="inline-flex items-center gap-1 text-fg-muted hover:text-fg">Next module <ArrowRight className="size-4" aria-hidden /></Link> : <span />}
      </nav>
    </div>
  )
}

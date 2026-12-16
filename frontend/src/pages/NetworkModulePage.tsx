import {
  ArrowLeft, ArrowRight, BookOpen, CheckCircle2, Circle, ExternalLink, Home, Lightbulb, Lock, MessageCircle,
  Monitor, ShieldAlert, Trophy, TriangleAlert, XCircle,
} from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { BackLink } from '../components/ui/BackLink'
import { useAuth } from '../auth/AuthContext'
import { CaptureViewer, CiscoCli, LabTerminal, SubnetCalculator } from '../components/networking/LabTools'
import { ExtTasks } from '../components/tracks/ExtTasks'
import { LevelBadge } from '../components/tracks/LevelBadge'
import { ReportForm } from '../components/tracks/ReportForm'
import { Badge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Spinner } from '../components/ui/Spinner'
import { Segmented, Tabs } from '../components/ui/Tabs'
import { api } from '../lib/api'
import { cn } from '../lib/cn'
import { formatDateTime } from '../lib/format'
import type {
  NetLesson, NetLessonResult, NetModuleDetail, NetPTLab, NetPacket, NetSection, NetSocResult, NetTask, NetTaskResult, NetTool, WinEventSet,
} from '../lib/types'
import { EventViewer } from '../components/tracks/EventViewer'

type Part = 'theory' | 'check' | 'lab' | 'soc' | 'report' | 'tools' | 'done'
const PARTS: Part[] = ['theory', 'check', 'lab', 'soc', 'report', 'tools', 'done']
const TOOL_LABEL: Record<NetTool, string> = {
  terminal: 'Terminal', capture: 'Wireshark capture', subnet: 'Subnet calculator', evidence: 'Evidence', cli: 'Cisco CLI',
  events: 'Event Viewer',
}
const PART_NAME: Record<string, string> = { lesson: 'lesson', lab: 'lab', soc: 'SOC', report: 'report', theory: 'theory (v1)', practice: 'practice (v1)' }

/** Which track a module page belongs to: Networking keeps /learning/networking, the others /learning/tracks/:track. */
function trackBase(track: string) {
  return track === 'networking' ? '/learning/networking' : `/learning/tracks/${track}`
}

function Result({ ok, text }: { ok: boolean; text: string }) {
  return (
    <p className={cn('mt-2 flex gap-1.5 text-xs', ok ? 'text-emerald-300' : 'text-rose-300')}>
      {ok ? <CheckCircle2 className="mt-px size-3.5 shrink-0" aria-hidden /> : <XCircle className="mt-px size-3.5 shrink-0" aria-hidden />}
      <span className="text-fg-muted">{text}</span>
    </p>
  )
}

/** Paragraphs separated by newlines; lines starting with "• " become list items. */
function Body({ text, className }: { text: string; className?: string }) {
  const blocks: ReactNode[] = []
  let list: string[] = []
  const flush = () => {
    if (list.length) blocks.push(<ul key={`l${blocks.length}`} className="list-disc space-y-0.5 pl-5">{list.map((x, i) => <li key={i}>{x}</li>)}</ul>)
    list = []
  }
  for (const line of text.split('\n')) {
    if (line.startsWith('• ')) { list.push(line.slice(2)); continue }
    flush()
    if (line.trim()) blocks.push(<p key={`p${blocks.length}`}>{line}</p>)
  }
  flush()
  return <div className={cn('space-y-1.5 text-sm leading-relaxed text-fg-muted', className)}>{blocks}</div>
}

const NOTE: Record<NetSection['note_kind'], { icon: typeof Lightbulb; cls: string; label: string }> = {
  tip: { icon: Lightbulb, cls: 'border-sky-900/60 bg-sky-950/20 text-sky-300', label: 'Məsləhət' },
  warn: { icon: TriangleAlert, cls: 'border-amber-900/60 bg-amber-950/20 text-amber-300', label: 'Diqqət' },
  soc: { icon: ShieldAlert, cls: 'border-violet-900/60 bg-violet-950/20 text-violet-300', label: 'SOC baxışı' },
  pt: { icon: Monitor, cls: 'border-emerald-900/60 bg-emerald-950/20 text-emerald-300', label: 'Packet Tracer' },
}

function SectionView({ s }: { s: NetSection }) {
  const note = NOTE[s.note_kind] ?? NOTE.tip
  return (
    <section className="space-y-2">
      <h4 className="text-sm font-semibold">{s.heading}</h4>
      {s.body && <Body text={s.body} />}
      {s.table.length > 1 && (
        <div className="overflow-x-auto rounded-md border border-line">
          <table className="w-full text-left text-[13px]">
            <thead className="bg-surface-2 text-fg"><tr>{s.table[0]!.map((h, i) => <th key={i} className="px-3 py-1.5 font-medium">{h}</th>)}</tr></thead>
            <tbody>{s.table.slice(1).map((r, i) => <tr key={i} className="border-t border-line align-top">{r.map((c, j) => <td key={j} className="px-3 py-1.5 text-fg-muted">{c}</td>)}</tr>)}</tbody>
          </table>
        </div>
      )}
      {s.code && <pre className="overflow-x-auto rounded-md border border-line bg-[#050b14] px-3 py-2 font-mono text-[12px] leading-relaxed text-emerald-200">{s.code}</pre>}
      {(s.simple || s.example) && (
        <div className="grid gap-2 md:grid-cols-2">
          {s.simple && (
            <div className="rounded-md border border-sky-900/60 bg-sky-950/20 px-3 py-2">
              <p className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-sky-300"><MessageCircle className="size-3.5" aria-hidden /> Sadə dillə</p>
              <Body text={s.simple} className="mt-1 text-[13px]" />
            </div>
          )}
          {s.example && (
            <div className="rounded-md border border-amber-900/60 bg-amber-950/20 px-3 py-2">
              <p className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-amber-300"><Home className="size-3.5" aria-hidden /> Gündəlik həyatdan nümunə</p>
              <Body text={s.example} className="mt-1 text-[13px]" />
            </div>
          )}
        </div>
      )}
      {s.note && (
        <div className={cn('rounded-md border px-3 py-2', note.cls)}>
          <p className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide"><note.icon className="size-3.5" aria-hidden /> {note.label}</p>
          <Body text={s.note} className="mt-1 text-[13px]" />
        </div>
      )}
    </section>
  )
}

const STEP: Record<NetPTLab['steps'][number]['kind'], string> = {
  do: 'Addım', cmd: 'Əmr', sim: 'Simulation', look: 'Baxın', check: 'Yoxlayın', site: 'Real şəbəkədə',
}
const PT_MODE: Record<NetPTLab['mode'], { label: string; tone: 'success' | 'warning' | 'neutral' }> = {
  ok: { label: 'PT-də tam mümkündür', tone: 'success' }, lim: { label: 'PT-də məhduddur', tone: 'warning' }, no: { label: 'PT-də göstərilmir', tone: 'neutral' },
}

function PTCard({ pt, done, onToggle }: { pt: NetPTLab; done: boolean; onToggle: (v: boolean) => Promise<void> }) {
  const [busy, setBusy] = useState(false)
  return (
    <section className="rounded-lg border border-emerald-900/50 bg-emerald-950/10 p-4" aria-label={`Packet Tracer: ${pt.title}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="flex items-center gap-1.5 text-sm font-semibold"><Monitor className="size-4 text-emerald-300" aria-hidden /> Cisco Packet Tracer · {pt.title}</h4>
        <Badge tone={PT_MODE[pt.mode].tone}>{PT_MODE[pt.mode].label}</Badge>
      </div>
      <ol className="mt-2 space-y-1.5 text-[13px]">
        {pt.steps.map((st, i) => (
          <li key={i} className="flex gap-2">
            <span className="w-6 shrink-0 text-right font-mono text-fg-subtle">{i + 1}.</span>
            <span className="w-24 shrink-0 text-[11px] uppercase tracking-wide text-fg-subtle">{STEP[st.kind]}</span>
            {st.kind === 'cmd' ? <code className="rounded bg-[#050b14] px-1.5 py-0.5 font-mono text-[12px] text-emerald-200">{st.text}</code> : <span className="text-fg-muted">{st.text}</span>}
          </li>
        ))}
      </ol>
      <p className="mt-2 text-[13px] text-fg-muted"><span className="font-medium text-fg">Gözlənilən nəticə:</span> {pt.expected}</p>
      {pt.note && <p className="mt-1 text-xs text-fg-subtle">{pt.note}</p>}
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <Button variant={done ? 'secondary' : 'primary'} loading={busy} onClick={async () => { setBusy(true); try { await onToggle(!done) } finally { setBusy(false) } }}>
          {done ? 'Mark as not done' : 'I did this in Packet Tracer'}
        </Button>
        {done && <span className="flex items-center gap-1 text-xs text-emerald-300"><CheckCircle2 className="size-3.5" aria-hidden /> Done (self-reported)</span>}
        <span className="text-[11px] text-fg-subtle">Özünüz qeyd edirsiniz; qiymətləndirilmir və XP vermir.</span>
      </div>
    </section>
  )
}

function LessonNav({ lessons, current, onSelect, status, extra }: {
  lessons: NetLesson[]; current: number; onSelect: (i: number) => void; status: Record<string, boolean>; extra?: ReactNode
}) {
  return (
    <nav aria-label="Lessons" className="space-y-1 lg:sticky lg:top-4 lg:self-start">
      <ol className="space-y-1" lang="az">
        {lessons.map((l, i) => (
          <li key={l.key}>
            <button type="button" onClick={() => onSelect(i)} aria-current={current === i ? 'step' : undefined}
              className={cn('flex w-full items-start gap-2 rounded-md border px-2.5 py-1.5 text-left text-[13px]',
                current === i ? 'border-accent bg-accent-soft text-fg' : 'border-transparent text-fg-muted hover:border-line hover:text-fg')}>
              <span className="mt-px font-mono text-[11px] text-fg-subtle">{String(i + 1).padStart(2, '0')}</span>
              <span className="flex-1">{l.title}</span>
              {status[l.key] && l.questions.length > 0
                ? <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-emerald-400" aria-label="passed" />
                : l.questions.length > 0 ? <Circle className="mt-0.5 size-3.5 shrink-0 text-fg-subtle" aria-label="not passed" /> : null}
            </button>
          </li>
        ))}
      </ol>
      {extra}
    </nav>
  )
}

function Theory({ track, mod, lesson, setLesson, goCheck, reload }: {
  track: string; mod: NetModuleDetail; lesson: number; setLesson: (i: number) => void; goCheck: () => void; reload: () => Promise<void>
}) {
  const [faq, setFaq] = useState(false)
  const ls = mod.theory[lesson]
  const select = (i: number) => { setFaq(false); setLesson(i) }
  return (
    <div className="grid gap-4 lg:grid-cols-[260px_minmax(0,1fr)]">
      <LessonNav lessons={mod.theory} current={faq ? -1 : lesson} onSelect={select} status={mod.lesson_status}
        extra={mod.faq.length > 0 && (
          <button type="button" onClick={() => setFaq(true)} aria-current={faq ? 'step' : undefined}
            className={cn('mt-2 w-full rounded-md border px-2.5 py-1.5 text-left text-[13px]', faq ? 'border-accent bg-accent-soft' : 'border-line text-fg-muted hover:text-fg')}>
            Tez-tez verilən suallar ({mod.faq.length})
          </button>
        )} />
      {faq ? (
        <article lang="az" className="space-y-3 rounded-lg border border-line bg-surface p-5">
          <h3 className="text-base font-semibold">Tez-tez verilən suallar</h3>
          {mod.faq.map((f) => (
            <details key={f.q} className="rounded-md border border-line px-3 py-2">
              <summary className="cursor-pointer text-sm font-medium">{f.q}</summary>
              <Body text={f.a} className="mt-1.5" />
            </details>
          ))}
        </article>
      ) : ls && (
        <article lang="az" className="space-y-5 rounded-lg border border-line bg-surface p-5">
          <header>
            <p className="text-[11px] uppercase tracking-wide text-fg-subtle" lang="en">Lesson {lesson + 1} of {mod.theory.length}</p>
            <h3 className="text-base font-semibold">{ls.title}</h3>
            {ls.short && <p className="mt-1 rounded-md bg-surface-2 px-3 py-2 text-[13px] text-fg-muted"><span className="font-medium text-fg">Qısa məlumat: </span>{ls.short}</p>}
          </header>
          {ls.sections.map((s) => <SectionView key={s.heading} s={s} />)}
          {ls.pt.map((p) => (
            <PTCard key={p.id} pt={p} done={mod.pt_done.includes(p.id)} onToggle={async (v) => { await api.netPt(mod.key, p.id, v, track); await reload() }} />
          ))}
          <div className="flex flex-wrap justify-between gap-2 border-t border-line pt-4" lang="en">
            {lesson > 0 ? <Button variant="ghost" onClick={() => select(lesson - 1)}><ArrowLeft className="size-4" aria-hidden /> Previous lesson</Button> : <span />}
            <div className="flex flex-wrap gap-2">
              {ls.questions.length > 0 && (
                <Button variant={mod.lesson_status[ls.key] ? 'secondary' : 'primary'} onClick={goCheck}>
                  {mod.lesson_status[ls.key] ? 'Check passed · retake' : `Check this lesson (${ls.questions.length} questions)`}
                </Button>
              )}
              {lesson + 1 < mod.theory.length && <Button variant="secondary" onClick={() => select(lesson + 1)}>Next lesson <ArrowRight className="size-4" aria-hidden /></Button>}
            </div>
          </div>
        </article>
      )}
    </div>
  )
}

function Choice({ name, options, value, onChange, disabled, correct }: {
  name: string; options: string[]; value: number | undefined; onChange: (i: number) => void; disabled: boolean; correct?: number | null
}) {
  return (
    <div className="mt-2 space-y-1.5">
      {options.map((o, oi) => {
        const chosen = value === oi
        const graded = correct !== undefined && correct !== null
        return (
          <label key={oi} className={cn('flex cursor-pointer items-start gap-2 rounded-md border px-3 py-2 text-sm',
            graded ? (correct === oi ? 'border-emerald-800 bg-emerald-950/30' : chosen ? 'border-rose-800 bg-rose-950/30' : 'border-line')
              : chosen ? 'border-accent bg-accent-soft' : 'border-line hover:border-line-strong')}>
            <input type="radio" name={name} className="mt-0.5 accent-sky-500" checked={chosen} disabled={disabled} onChange={() => onChange(oi)} />
            <span>{o}</span>
          </label>
        )
      })}
    </div>
  )
}

function Check({ track, mod, lesson, setLesson, reload, goLab }: {
  track: string; mod: NetModuleDetail; lesson: number; setLesson: (i: number) => void; reload: () => Promise<void>; goLab: () => void
}) {
  const withQ = mod.theory.map((l, i) => [l, i] as const).filter(([l]) => l.questions.length > 0)
  const idx = withQ.some(([, i]) => i === lesson) ? lesson : (withQ.find(([l]) => !mod.lesson_status[l.key])?.[1] ?? withQ[0]?.[1] ?? 0)
  const ls = mod.theory[idx]
  const [answers, setAnswers] = useState<Record<string, number>>({})
  const [result, setResult] = useState<NetLessonResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const passedCount = withQ.filter(([l]) => mod.lesson_status[l.key]).length
  const pick = (i: number) => { setLesson(i); setAnswers({}); setResult(null); setError(null) }
  if (!ls) return null
  const byId = Object.fromEntries((result?.results ?? []).map((r) => [r.id, r]))
  const submit = async () => {
    setBusy(true); setError(null)
    try { const r = await api.netLessonCheck(mod.key, ls.key, answers, track); setResult(r); if (r.passed) await reload() } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  const nextOpen = withQ.find(([l, i]) => i !== idx && !mod.lesson_status[l.key])
  return (
    <div className="grid gap-4 lg:grid-cols-[260px_minmax(0,1fr)]">
      <div className="space-y-2">
        <p className="text-xs text-fg-subtle">{passedCount} of {withQ.length} lesson checks passed. The lab opens when all are passed.</p>
        <LessonNav lessons={mod.theory} current={idx} onSelect={pick} status={mod.lesson_status} />
      </div>
      <section className="rounded-lg border border-line bg-surface p-5" aria-labelledby="check-title">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h3 id="check-title" className="text-sm font-semibold">Knowledge check · <span lang="az">{ls.title}</span></h3>
          <p className="text-xs text-fg-subtle">Pass with {ls.pass_mark} of {ls.questions.length} correct.</p>
        </div>
        <ol className="mt-3 space-y-4" lang="az">
          {ls.questions.map((q, qi) => {
            const r = byId[q.id]
            return (
              <li key={q.id}>
                <fieldset>
                  <legend className="text-sm font-medium">{qi + 1}. {q.text}</legend>
                  {q.context && <pre className="mt-1.5 overflow-x-auto whitespace-pre-wrap rounded-md border border-line bg-[#050b14] px-3 py-2 font-mono text-[11.5px] leading-relaxed text-fg-muted">{q.context}</pre>}
                  <Choice name={`${ls.key}-${q.id}`} options={q.options} value={answers[q.id]} disabled={!!result} correct={r?.correct_option}
                    onChange={(oi) => setAnswers((a) => ({ ...a, [q.id]: oi }))} />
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
              {result.passed ? (mod.lab_open ? 'Passed. Every lesson check is done — the practical lab is open.' : 'Passed.') : 'Not passed yet. Re-read the lesson and try again.'}
            </Callout>
            <div className="flex flex-wrap gap-2">
              {result.passed && mod.lab_open && <Button onClick={goLab}>Open the lab <ArrowRight className="size-4" aria-hidden /></Button>}
              {result.passed && !mod.lab_open && nextOpen && <Button onClick={() => pick(nextOpen[1])}>Next lesson check <ArrowRight className="size-4" aria-hidden /></Button>}
              <Button variant="secondary" onClick={() => { setResult(null); setAnswers({}) }}>Try again</Button>
            </div>
          </div>
        ) : (
          <Button className="mt-4" onClick={submit} loading={busy} disabled={ls.questions.some((q) => answers[q.id] === undefined)}>Submit answers</Button>
        )}
      </section>
    </div>
  )
}

function TaskList({ tasks, answers, setAnswers, result, onTool }: {
  tasks: NetTask[]; answers: Record<string, string | number>; setAnswers: (f: (a: Record<string, string | number>) => Record<string, string | number>) => void
  result: NetTaskResult | null; onTool?: (t: NetTool) => void
}) {
  const byId = Object.fromEntries((result?.results ?? []).map((r) => [r.id, r]))
  return (
    <ol className="mt-3 space-y-4" lang="az">
      {tasks.map((t, i) => {
        const r = byId[t.id]
        return (
          <li key={t.id} className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-medium">{i + 1}. {t.prompt}</span>
              <LevelBadge level={t.level} />
              {t.tool !== 'evidence' && onTool ? (
                <button type="button" lang="en" onClick={() => onTool(t.tool)} className="rounded border border-line px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-fg-subtle hover:border-accent hover:text-fg">{TOOL_LABEL[t.tool]}</button>
              ) : <span lang="en" className="rounded border border-line px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-fg-subtle">{TOOL_LABEL[t.tool]}</span>}
            </div>
            {t.evidence && <pre className="overflow-x-auto whitespace-pre-wrap rounded-md border border-line bg-[#050b14] px-3 py-2 font-mono text-[11.5px] leading-relaxed text-fg-muted">{t.evidence}</pre>}
            {t.kind === 'choice' ? (
              <fieldset><legend className="sr-only">{t.prompt}</legend>
                <Choice name={`task-${t.id}`} options={t.options} value={answers[t.id] as number | undefined} disabled={!!result} correct={r ? r.correct_option : undefined}
                  onChange={(oi) => setAnswers((a) => ({ ...a, [t.id]: oi }))} />
              </fieldset>
            ) : (
              <input aria-label={`Answer to task ${i + 1}`} value={String(answers[t.id] ?? '')} disabled={!!result} maxLength={200} spellCheck={false}
                onChange={(e) => setAnswers((a) => ({ ...a, [t.id]: e.target.value }))} placeholder="Cavab"
                className={cn('w-full rounded-md border bg-surface-2 px-3 py-1.5 font-mono text-sm outline-none focus:border-accent',
                  r ? (r.is_correct ? 'border-emerald-800' : 'border-rose-800') : 'border-line-strong')} />
            )}
            {t.hint && !r && (t.level === 'intermediate' ? <Hint text={t.hint} /> : <p className="text-[11px] text-fg-subtle">İpucu: {t.hint}</p>)}
            {r && <Result ok={r.is_correct} text={`${r.is_correct ? '' : `Düzgün cavab: ${r.expected}. `}${r.explanation}`} />}
          </li>
        )
      })}
    </ol>
  )
}

/** Intermediate tasks: the hint is there, but only on request. */
function Hint({ text }: { text: string }) {
  const [open, setOpen] = useState(false)
  return open ? <p className="text-[11px] text-fg-subtle">İpucu: {text}</p>
    : <button type="button" onClick={() => setOpen(true)} className="text-[11px] text-accent hover:underline">Show hint</button>
}

const complete = (tasks: NetTask[], a: Record<string, string | number>) =>
  tasks.every((t) => (t.kind === 'choice' ? typeof a[t.id] === 'number' : String(a[t.id] ?? '').trim() !== ''))
const body = (tasks: NetTask[], a: Record<string, string | number>) =>
  Object.fromEntries(tasks.map((t) => [t.id, t.kind === 'choice' ? Number(a[t.id]) : String(a[t.id]).trim()]))

function Locked({ text, action }: { text: string; action: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-3 rounded-lg border border-line bg-surface p-10 text-center">
      <Lock className="size-6 text-fg-subtle" aria-hidden />
      <p className="text-sm text-fg-muted" lang="az">{text}</p>
      {action}
    </div>
  )
}

function Tools({ tools, capture, device, events }: { tools: NetTool[]; capture: NetPacket[]; device: 'sw1' | 'r1'; events?: WinEventSet }) {
  const [tool, setTool] = useState<NetTool | undefined>(tools[0])
  if (!tool) return null
  return (
    <div className="min-w-0 space-y-2 lg:sticky lg:top-4 lg:self-start">
      {tools.length > 1 && <Segmented label="Lab tool" value={tool as 'terminal'} onChange={setTool} options={tools.map((t) => ({ value: t, label: TOOL_LABEL[t] }))} />}
      {/* every tool stays mounted so terminal history survives switching */}
      <div hidden={tool !== 'terminal'}>{tools.includes('terminal') && <LabTerminal />}</div>
      <div hidden={tool !== 'cli'}>{tools.includes('cli') && <CiscoCli device={device} />}</div>
      <div hidden={tool !== 'capture'}>{tools.includes('capture') && <CaptureViewer packets={capture} />}</div>
      <div hidden={tool !== 'subnet'}>{tools.includes('subnet') && <SubnetCalculator />}</div>
      <div hidden={tool !== 'events'}>{tools.includes('events') && events && <EventViewer set={events} />}</div>
      <ToolBus set={setTool} />
    </div>
  )
}

// task buttons switch the tool panel through a tiny event bus, so the panel owns its own state
const bus = new EventTarget()
function ToolBus({ set }: { set: (t: NetTool) => void }) {
  useEffect(() => {
    const h = (e: Event) => set((e as CustomEvent<NetTool>).detail)
    bus.addEventListener('tool', h)
    return () => bus.removeEventListener('tool', h)
  }, [set])
  return null
}
const showTool = (t: NetTool) => bus.dispatchEvent(new CustomEvent('tool', { detail: t }))

function Lab({ track, mod, reload, goSoc }: { track: string; mod: NetModuleDetail; reload: () => Promise<void>; goSoc: () => void }) {
  const lab = mod.lab!
  const tools = [...new Set(lab.tasks.map((x) => x.tool))].filter((t) => t !== 'evidence')
  const [answers, setAnswers] = useState<Record<string, string | number>>({})
  const [result, setResult] = useState<NetTaskResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = async () => {
    setBusy(true); setError(null)
    try { const r = await api.netLab(mod.key, body(lab.tasks, answers), track); setResult(r); if (r.passed) await reload() } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  return (
    <div className="space-y-4">
      <div className={cn('grid gap-4', tools.length > 0 && 'lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]')}>
        {tools.length > 0 && <Tools tools={tools} capture={lab.capture} device={lab.cli === 'r1' ? 'r1' : 'sw1'} events={lab.events} />}
        <section className="rounded-lg border border-line bg-surface p-5" aria-labelledby="tasks-title">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 id="tasks-title" className="text-sm font-semibold">Practical lab</h3>
            <p className="text-xs text-fg-subtle">Pass with {lab.pass_mark} of {lab.tasks.length} correct.</p>
          </div>
          <p className="mt-0.5 text-xs text-fg-subtle" lang="az">Cavabı alətdə tapın və yazın. Hamısı server tərəfində yoxlanılır; düzgün cavablar yalnız təqdim etdikdən sonra görünür.</p>
          <TaskList tasks={lab.tasks} answers={answers} setAnswers={setAnswers} result={result} onTool={showTool} />
          {error && <Callout tone="error" className="mt-3">{error}</Callout>}
          {result ? (
            <div className="mt-4 space-y-3">
              <Callout tone={result.passed ? 'success' : 'warning'} title={`${result.correct} of ${result.total} correct`}>
                {result.passed ? (mod.soc ? 'Lab passed. The SOC scenario is now open.' : 'Lab passed. This module is complete.') : 'Not passed yet. Check the explanations, use the tools again and retry.'}
              </Callout>
              <div className="flex flex-wrap gap-2">
                {result.passed && mod.soc && <Button onClick={goSoc}>Open the SOC scenario <ArrowRight className="size-4" aria-hidden /></Button>}
                <Button variant="secondary" onClick={() => { setResult(null); setAnswers({}) }}>Try again</Button>
              </div>
            </div>
          ) : <Button className="mt-4" onClick={submit} loading={busy} disabled={!complete(lab.tasks, answers)}>Submit lab</Button>}
        </section>
      </div>

      <div className="grid gap-4 lg:grid-cols-2" lang="az">
        {lab.real_tools.length > 0 && (
          <section className="rounded-lg border border-line bg-surface p-5">
            <h3 className="text-sm font-semibold">Öz kompüterinizdə{track === 'networking' ? ' (Wireshark, terminal)' : ''}</h3>
            <p className="mt-0.5 text-xs text-fg-subtle">Yalnız öz cihazınızda və öz şəbəkənizdə işlədin.</p>
            <ul className="mt-2 space-y-2">
              {lab.real_tools.map((r) => (
                <li key={r.tool + r.command}>
                  <p lang="en" className="text-[11px] uppercase tracking-wide text-fg-subtle">{r.tool}</p>
                  <code className="block overflow-x-auto rounded bg-surface-2 px-2 py-1 font-mono text-xs">{r.command}</code>
                  <p className="mt-0.5 text-xs text-fg-muted">{r.shows}</p>
                </li>
              ))}
            </ul>
          </section>
        )}
        {(lab.platform.length > 0 || track === 'networking') && <section className="rounded-lg border border-line bg-surface p-5">
          <h3 className="text-sm font-semibold">CyberDefense-də</h3>
          <p className="mt-0.5 text-xs text-fg-subtle">Bu mövzunu platformanın SOC alətlərində görün.</p>
          <ul className="mt-2 space-y-1.5 text-sm">
            {lab.platform.map((l) => <li key={l.path + l.label}><Link to={l.path} className="inline-flex items-center gap-1 text-accent hover:underline">{l.label} <ExternalLink className="size-3" aria-hidden /></Link></li>)}
          </ul>
          {track === 'networking' && <Link to="/learning/networking/tools" className="mt-3 inline-block text-xs text-fg-muted hover:text-fg">All network lab tools →</Link>}
        </section>}
      </div>
    </div>
  )
}

function Soc({ track, mod, reload, goDone }: { track: string; mod: NetModuleDetail; reload: () => Promise<void>; goDone: () => void }) {
  const soc = mod.soc!
  const [answers, setAnswers] = useState<Record<string, string | number>>({})
  const [conclusion, setConclusion] = useState('')
  const [result, setResult] = useState<NetSocResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = async () => {
    setBusy(true); setError(null)
    try { const r = await api.netSoc(mod.key, body(soc.tasks, answers), conclusion.trim(), track); setResult(r); if (r.passed) await reload() } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
      <section className="space-y-3 rounded-lg border border-line bg-surface p-5 lg:sticky lg:top-4 lg:max-h-[calc(100vh-2rem)] lg:self-start lg:overflow-y-auto" aria-labelledby="soc-title">
        <div className="flex items-center gap-2">
          <ShieldAlert className="size-4 text-rose-300" aria-hidden />
          <h3 id="soc-title" className="text-sm font-semibold" lang="az">{soc.title}</h3>
          <LevelBadge level={soc.level} />
        </div>
        <Body text={soc.brief} />
        {soc.evidence.map((e) => (
          <div key={e.label}>
            <p className="text-[11px] font-semibold uppercase tracking-wide text-fg-subtle" lang="az">{e.label}</p>
            <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-md border border-line bg-[#050b14] px-3 py-2 font-mono text-[11.5px] leading-relaxed text-fg-muted">{e.text}</pre>
          </div>
        ))}
        <p className="text-[11px] text-fg-subtle">Sintetik lab məlumatıdır; real sistemlərə heç nə göndərilmir.</p>
      </section>
      <section className="rounded-lg border border-line bg-surface p-5" aria-labelledby="soc-q">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h3 id="soc-q" className="text-sm font-semibold">Investigation</h3>
          <p className="text-xs text-fg-subtle">Pass with {soc.pass_mark} of {soc.tasks.length} correct.</p>
        </div>
        <TaskList tasks={soc.tasks} answers={answers} setAnswers={setAnswers} result={result} />
        <div className="mt-4" lang="az">
          <label htmlFor="soc-conclusion" className="text-sm font-medium">Nəticəniz (analitik qeydi)</label>
          <p className="text-xs text-fg-subtle">{soc.conclusion}</p>
          <textarea id="soc-conclusion" value={conclusion} onChange={(e) => setConclusion(e.target.value)} disabled={!!result} rows={6} maxLength={4000}
            className="mt-1 w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-sm outline-none focus:border-accent" />
          <p className="text-[11px] text-fg-subtle" lang="en">{conclusion.trim().length < 20 ? `At least 20 characters (${conclusion.trim().length}/20).` : `${conclusion.trim().length} characters.`}</p>
        </div>
        {error && <Callout tone="error" className="mt-3">{error}</Callout>}
        {result ? (
          <div className="mt-4 space-y-3">
            <Callout tone={result.passed ? 'success' : 'warning'} title={`${result.correct} of ${result.total} correct`}>
              {result.passed ? (mod.report ? 'SOC scenario passed. Now write the incident report to complete the capstone.' : 'SOC scenario passed. The module is complete.') : 'Not passed yet. Compare your notes with the evidence and retry.'}
            </Callout>
            <div className="rounded-md border border-violet-900/60 bg-violet-950/20 px-3 py-2" lang="az">
              <p className="text-[11px] font-semibold uppercase tracking-wide text-violet-300">Mentor nümunə cavabı — öz nəticənizlə müqayisə edin</p>
              <Body text={result.model_answer} className="mt-1" />
              {result.key_points.length > 0 && (
                <ul className="mt-2 list-disc space-y-0.5 pl-5 text-[13px] text-fg-muted">{result.key_points.map((k) => <li key={k}>{k}</li>)}</ul>
              )}
            </div>
            {!!result.solution?.length && (
              <section className="rounded-md border border-violet-900/60 bg-violet-950/10 px-3 py-2" lang="az" aria-label="Mentor solution">
                <p className="text-[11px] font-semibold uppercase tracking-wide text-violet-300">Mentor həlli</p>
                <dl className="mt-1 space-y-2">
                  {result.solution.map((x) => <div key={x.heading}><dt className="text-xs font-semibold">{x.heading}</dt><dd><Body text={x.text} className="text-[13px]" /></dd></div>)}
                </dl>
              </section>
            )}
            <div className="flex flex-wrap gap-2">
              {result.passed && <Button onClick={goDone}>See completion <ArrowRight className="size-4" aria-hidden /></Button>}
              <Button variant="secondary" onClick={() => { setResult(null); setAnswers({}) }}>Try again</Button>
            </div>
          </div>
        ) : <Button className="mt-4" onClick={submit} loading={busy} disabled={!complete(soc.tasks, answers) || conclusion.trim().length < 20}>Submit investigation</Button>}
      </section>
    </div>
  )
}

function Done({ mod, base }: { mod: NetModuleDetail; base: string }) {
  const withQ = mod.theory.filter((l) => l.questions.length > 0)
  const passed = withQ.filter((l) => mod.lesson_status[l.key]).length
  const pts = mod.theory.reduce((a, l) => a + l.pt.length, 0)
  const rows: [string, boolean, string][] = [
    ['Knowledge checks', passed === withQ.length, `${passed} / ${withQ.length} passed`],
    ['Practical lab', mod.lab_passed, mod.lab_best ? `best ${mod.lab_best.correct}/${mod.lab_best.total}` : 'not submitted'],
    ...(mod.soc_tasks > 0 ? [['SOC scenario', mod.soc_passed, mod.soc_best ? `best ${mod.soc_best.correct}/${mod.soc_best.total}` : 'not submitted'] as [string, boolean, string]] : []),
    ...(mod.report ? [['Incident report', !!mod.report_passed, mod.report_best != null ? `best ${mod.report_best}/100` : 'not submitted'] as [string, boolean, string]] : []),
  ]
  const ext = mod.ext ?? []
  const extDone = mod.ext_done ?? []
  return (
    <section className="rounded-lg border border-line bg-surface p-5" aria-labelledby="done-title">
      <div className="flex items-center gap-2">
        <Trophy className={cn('size-5', mod.completed ? 'text-amber-300' : 'text-fg-subtle')} aria-hidden />
        <h3 id="done-title" className="text-sm font-semibold">{mod.completed ? 'Module complete' : 'Completion'}</h3>
      </div>
      <ul className="mt-3 divide-y divide-line rounded-md border border-line">
        {rows.map(([k, ok, v]) => (
          <li key={k} className="flex items-center justify-between gap-2 px-3 py-2 text-sm">
            <span className="flex items-center gap-2">{ok ? <CheckCircle2 className="size-4 text-emerald-400" aria-hidden /> : <Circle className="size-4 text-fg-subtle" aria-hidden />}{k}</span>
            <span className="text-xs text-fg-muted">{v}</span>
          </li>
        ))}
        {pts > 0 && (
          <li className="flex items-center justify-between gap-2 px-3 py-2 text-sm">
            <span className="flex items-center gap-2"><Monitor className="size-4 text-fg-subtle" aria-hidden />Packet Tracer tasks (self-reported, no XP)</span>
            <span className="text-xs text-fg-muted">{mod.pt_done.length} / {pts}</span>
          </li>
        )}
        {ext.length > 0 && (
          <li className="flex items-center justify-between gap-2 px-3 py-2 text-sm">
            <span className="flex items-center gap-2">{ext.filter((e) => e.required).every((e) => extDone.includes(e.id)) ? <CheckCircle2 className="size-4 text-emerald-400" aria-hidden /> : <Monitor className="size-4 text-fg-subtle" aria-hidden />}Real tool tasks (self-reported, no XP; required for the certificate)</span>
            <span className="text-xs text-fg-muted">{extDone.length} / {ext.length}</span>
          </li>
        )}
      </ul>
      <p className="mt-3 text-sm">XP earned in this module: <span className="font-semibold tabular-nums">{mod.xp_earned}</span> / {mod.xp_possible}</p>
      <p className="mt-1 text-xs text-fg-subtle">XP is given once each for a passed lesson check (5), the lab (40) and the SOC scenario (60){mod.report ? ' and the incident report (80)' : ''}. Retakes, clicks and real tool tasks earn nothing.</p>
      {mod.completed && mod.nav.next && (
        <Link to={`${base}/${mod.nav.next}`} className="mt-4 inline-flex items-center gap-1 rounded-md bg-accent-strong px-3 py-1.5 text-sm font-medium text-white hover:bg-sky-500">
          Next module <ArrowRight className="size-4" aria-hidden />
        </Link>
      )}
    </section>
  )
}

export function NetworkModulePage() {
  const { user } = useAuth()
  const { moduleKey = '', track = 'networking' } = useParams()
  const base = trackBase(track)
  const [sp, setSp] = useSearchParams()
  const [mod, setMod] = useState<NetModuleDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [lesson, setLesson] = useState(0)
  const raw = sp.get('part') as Part | null
  const part: Part = raw && PARTS.includes(raw) ? raw : 'theory'
  const go = (p: Part) => { setSp(p === 'theory' ? {} : { part: p }); window.scrollTo?.({ top: 0 }) }
  const reload = () => api.netModule(moduleKey, track).then(setMod, (e: Error) => setError(e.message))
  useEffect(() => {
    let live = true
    api.netModule(moduleKey, track).then((m) => { if (live) { setMod(m); setError(null); setLesson(0) } }, (e: Error) => live && setError(e.message))
    return () => { live = false }
  }, [moduleKey, track])

  if (!user) return null
  if (error && mod?.key !== moduleKey) return <div className="mx-auto max-w-[1280px] px-6 py-6"><Callout tone="error">{error}</Callout></div>
  if (!mod || mod.key !== moduleKey) return <div className="flex justify-center p-10"><Spinner /></div>
  const checks = mod.theory.filter((l) => l.questions.length > 0)
  const checksPassed = checks.filter((l) => mod.lesson_status[l.key]).length
  const trackTitle = mod.track?.title ?? 'Networking'
  const tabs: { value: Part; label: string }[] = [
    { value: 'theory', label: 'Theory' },
    { value: 'check', label: `Knowledge check ${checksPassed}/${checks.length}` },
    { value: 'lab', label: mod.lab_open ? 'Practical lab' : 'Practical lab (locked)' },
    ...(mod.soc_tasks > 0 ? [{ value: 'soc' as Part, label: mod.soc_open ? 'SOC scenario' : 'SOC scenario (locked)' }] : []),
    ...(mod.report ? [{ value: 'report' as Part, label: 'Incident report' }] : []),
    ...(mod.ext?.length ? [{ value: 'tools' as Part, label: `Real tools ${mod.ext_done?.length ?? 0}/${mod.ext.length}` }] : []),
    { value: 'done', label: 'Completion' },
  ]

  return (
    <div className="mx-auto max-w-[1280px] space-y-4 px-6 py-6">
      <div>
        <BackLink to={base} label={`Back to ${trackTitle} modules`} />
        <p className="text-xs text-fg-subtle"><Link to="/learning" className="hover:text-fg">Learning Center</Link> / <Link to={base} className="hover:text-fg">{trackTitle}</Link> / Module {mod.num}</p>
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-xl font-semibold"><span aria-hidden className="mr-1.5">{mod.icon}</span>{mod.title}</h2>
          {mod.status === 'draft' && <Badge tone="warning">Short version</Badge>}
          {mod.completed ? <Badge tone="success"><CheckCircle2 className="size-3" aria-hidden /> Completed</Badge>
            : mod.soc_open ? <Badge tone="accent">SOC scenario open</Badge> : mod.lab_open && <Badge tone="accent">Lab open</Badge>}
          <span className="text-xs tabular-nums text-fg-subtle">XP {mod.xp_earned}/{mod.xp_possible}</span>
        </div>
        <p className="text-sm text-fg-subtle">{mod.title_az}</p>
        <p className="mt-2 max-w-3xl text-sm text-fg-muted" lang="az">{mod.summary}</p>
        {mod.status === 'draft' && <p className="mt-1 text-xs text-amber-300" lang="az">Bu modulun qısa versiyasıdır; tam versiya (daha çox alt başlıq, Packet Tracer və SOC ssenarisi) hazırlanır.</p>}
      </div>

      <Tabs label="Module parts" value={part} onChange={go} tabs={tabs.map((t, i) => ({ ...t, label: `${i + 1} · ${t.label}` }))} />

      {part === 'theory' && <Theory track={track} mod={mod} lesson={lesson} setLesson={setLesson} goCheck={() => go('check')} reload={reload} />}
      {part === 'check' && <Check key={mod.key} track={track} mod={mod} lesson={lesson} setLesson={setLesson} reload={reload} goLab={() => go('lab')} />}
      {part === 'lab' && (mod.lab ? <Lab key={mod.key} track={track} mod={mod} reload={reload} goSoc={() => go('soc')} />
        : <Locked text={`Praktiki lab bütün bilik yoxlamaları keçildikdən sonra açılır (${checksPassed}/${checks.length}).`} action={<Button onClick={() => go('check')}>Go to the knowledge check</Button>} />)}
      {part === 'soc' && (mod.soc ? <Soc key={mod.key} track={track} mod={mod} reload={reload} goDone={() => go('done')} />
        : <Locked text="SOC ssenarisi praktiki lab keçildikdən sonra açılır." action={<Button onClick={() => go('lab')}>Go to the lab</Button>} />)}
      {part === 'report' && mod.report && <ReportForm key={mod.key} track={track} moduleKey={mod.key} report={mod.report} reload={reload} />}
      {part === 'tools' && mod.ext && (
        <ExtTasks tasks={mod.ext} done={mod.ext_done ?? []} onToggle={async (id, v) => { await api.trackExt(track, mod.key, id, v); await reload() }} />
      )}
      {part === 'done' && <Done mod={mod} base={base} />}

      {mod.history.length > 0 && (
        <p className="text-[11px] text-fg-subtle">
          <BookOpen className="mr-1 inline size-3" aria-hidden />Previous attempts: {mod.history.slice(0, 5).map((h) => `${PART_NAME[h.part] ?? h.part}${h.item ? ` ${h.item}` : ''} ${h.correct}/${h.total}${h.passed ? ' ✓' : ''} (${formatDateTime(h.created_at, user.timezone)})`).join(' · ')}
        </p>
      )}

      <nav className="flex justify-between text-sm" aria-label="Module navigation">
        {mod.nav.previous ? <Link to={`${base}/${mod.nav.previous}`} className="inline-flex items-center gap-1 text-fg-muted hover:text-fg"><ArrowLeft className="size-4" aria-hidden /> Previous module</Link> : <span />}
        {mod.nav.next ? <Link to={`${base}/${mod.nav.next}`} className="inline-flex items-center gap-1 text-fg-muted hover:text-fg">Next module<ArrowRight className="size-4" aria-hidden /></Link> : <span />}
      </nav>
    </div>
  )
}

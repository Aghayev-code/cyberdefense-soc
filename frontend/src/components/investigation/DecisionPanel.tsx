import { CheckCircle2, CircleAlert, Lightbulb, XCircle } from 'lucide-react'
import { useState } from 'react'
import { api } from '../../lib/api'
import { cn } from '../../lib/cn'
import type { DecisionAssessment, DecisionPoint, InvestigationWorkspace } from '../../lib/types'
import { Button } from '../ui/Button'
import { Panel } from './shared'

const ASSESS: Record<DecisionAssessment, { label: string; icon: typeof CheckCircle2; cls: string }> = {
  appropriate: { label: 'Appropriate step', icon: CheckCircle2, cls: 'border-emerald-900 bg-emerald-950/40 text-emerald-300' },
  partly_appropriate: { label: 'Partly appropriate', icon: CircleAlert, cls: 'border-amber-900 bg-amber-950/40 text-amber-300' },
  not_appropriate: { label: 'Not the right step now', icon: XCircle, cls: 'border-rose-900 bg-rose-950/40 text-rose-300' },
}

function Feedback({ a }: { a: NonNullable<DecisionPoint['answer']> }) {
  const s = ASSESS[a.feedback.assessment]
  const Icon = s.icon
  const rows: [string, string][] = [
    ['Niyə?', a.feedback.why], ['Nəticəsi', a.feedback.consequence], ['Hansı sübut lazımdır', a.feedback.evidence],
    ['Hələ məlum olmayan', a.feedback.missing], ['Növbəti addım', a.feedback.next_step],
  ]
  return (
    <div className="mt-3 space-y-2" role="status">
      <p className={cn('inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-medium', s.cls)}>
        <Icon className="size-3.5" aria-hidden /> {s.label} · {a.points}/{a.max} points
      </p>
      <dl className="grid gap-x-3 gap-y-1.5 text-xs sm:grid-cols-[150px_1fr]">
        {rows.map(([k, v]) => <div key={k} className="contents"><dt className="text-fg-subtle">{k}</dt><dd className="text-fg-muted">{v}</dd></div>)}
      </dl>
    </div>
  )
}

function DecisionCard({ d, index, ws, onChange }: { d: DecisionPoint; index: number; ws: InvestigationWorkspace; onChange: (ds: DecisionPoint[]) => void }) {
  const [choice, setChoice] = useState<string>('')
  const [busy, setBusy] = useState<'answer' | 'hint' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const editable = ws.can_edit && !d.answer
  const run = async (what: 'answer' | 'hint') => {
    setBusy(what)
    setError(null)
    try {
      const r = what === 'answer' ? await api.answerDecision(ws.public_id, d.id, choice) : await api.decisionHint(ws.public_id, d.id)
      onChange(r.decisions)
    } catch (x) { setError(x instanceof Error ? x.message : 'Could not save.') } finally { setBusy(null) }
  }
  return (
    <li className="rounded-md border border-line p-3">
      <p className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Decision {index + 1} · {d.stage_label}</p>
      <fieldset className="mt-1">
        <legend className="text-sm font-medium">{d.prompt}</legend>
        <div className="mt-2 space-y-1.5">
          {d.options.map((o) => {
            const picked = d.answer?.choice === o.id
            return (
              <label key={o.id} className={cn('flex items-start gap-2 rounded border px-2 py-1.5 text-xs', picked ? 'border-accent bg-accent-soft/40' : 'border-line',
                editable ? 'cursor-pointer hover:border-line-strong' : 'cursor-default', !editable && !picked && 'opacity-60')}>
                <input type="radio" name={`dec-${d.id}`} className="mt-0.5" value={o.id} disabled={!editable || busy !== null}
                  checked={picked || (!d.answer && choice === o.id)} onChange={() => setChoice(o.id)} />
                <span>{o.text}</span>
              </label>
            )
          })}
        </div>
      </fieldset>
      {d.hint && <p className="mt-2 flex gap-1.5 rounded border border-sky-900 bg-sky-950/30 px-2 py-1.5 text-xs text-sky-200"><Lightbulb className="mt-0.5 size-3.5 shrink-0" aria-hidden /><span><span className="font-medium">Michael Carter:</span> {d.hint}</span></p>}
      {editable && (
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <Button size="sm" disabled={!choice} loading={busy === 'answer'} onClick={() => void run('answer')}>Confirm decision</Button>
          {!d.hint_used && <Button size="sm" variant="ghost" loading={busy === 'hint'} onClick={() => void run('hint')}><Lightbulb className="size-3.5" aria-hidden /> Hint (costs 1 point)</Button>}
          <span className="text-[11px] text-fg-subtle">Your first choice is final and is scored.</span>
        </div>
      )}
      {!d.answer && !ws.can_edit && <p className="mt-2 text-xs text-fg-subtle">Not answered.</p>}
      {d.answer && <Feedback a={d.answer} />}
      {error && <p className="mt-2 text-xs text-red-300" role="alert">{error}</p>}
    </li>
  )
}

export function DecisionPanel({ ws, onChange }: { ws: InvestigationWorkspace; onChange: (ds: DecisionPoint[]) => void }) {
  const answered = ws.decisions.filter((d) => d.answer)
  const points = answered.reduce((n, d) => n + (d.answer?.points ?? 0), 0)
  const max = ws.decisions.length * 2
  return (
    <Panel id="decisions" n={2} title="Decision Points"
      description={`${answered.length} of ${ws.decisions.length} decided${answered.length ? ` · ${points}/${max} points` : ''}. Choose how you would proceed at each step; feedback is about the investigative step, not the final verdict, which is assessed only after you submit.`}>
      {ws.decisions.length === 0
        ? <p className="text-xs text-fg-muted">No decision points for this alert.</p>
        : <ol className="space-y-3">{ws.decisions.map((d, i) => <DecisionCard key={d.id} d={d} index={i} ws={ws} onChange={onChange} />)}</ol>}
    </Panel>
  )
}

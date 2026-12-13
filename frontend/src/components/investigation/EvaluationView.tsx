import { useState, type FormEvent } from 'react'
import { OUTCOME_LABEL, OUTCOME_TONE, VERDICT_LABEL } from '../../config/investigation'
import { api } from '../../lib/api'
import { cn } from '../../lib/cn'
import { formatDateTime } from '../../lib/format'
import type { Evaluation, ExplanationLanguage, InvestigationWorkspace } from '../../lib/types'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { MentorNote } from '../ui/MentorNote'
import { SkillsView } from './SkillsView'

function Bar({ label, points, max }: { label: string; points: number | null; max: number }) {
  const pct = points === null ? 0 : Math.max(0, Math.min(100, (points / max) * 100))
  return (
    <div>
      <div className="flex justify-between text-xs"><span className="text-fg-muted">{label}</span><span className="font-mono">{points ?? '–'} / {max}</span></div>
      <div className="mt-1 h-1.5 rounded bg-surface-3"><div className="h-1.5 rounded bg-accent" style={{ width: `${pct}%` }} /></div>
    </div>
  )
}

function formatDuration(s: number | null) {
  if (s === null) return '–'
  const m = Math.floor(s / 60)
  return m >= 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m} min ${s % 60} s`
}

const ESC_TEXT: Record<Evaluation['escalation_quality'], string> = {
  correct: 'Escalation decision correct',
  missed: 'Escalation was required but not made',
  unnecessary: 'Escalated without need',
  'n/a': 'Not assessed',
}

export function EvaluationView({ ws, language, canReview, timeZone, onUpdate }: {
  ws: InvestigationWorkspace
  language: ExplanationLanguage
  canReview: boolean
  timeZone: string
  onUpdate: (w: InvestigationWorkspace) => void
}) {
  const ev = ws.evaluation
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  if (!ev) return null
  const label = OUTCOME_LABEL[ev.outcome] ?? { en: ev.outcome, az: ev.outcome }
  const tone = OUTCOME_TONE[ev.outcome] ?? 'info'
  const toneClass = { success: 'border-emerald-700/60 bg-emerald-950/30', warning: 'border-amber-700/60 bg-amber-950/20', error: 'border-red-800/60 bg-red-950/30', info: 'border-line bg-surface-2' }[tone]
  const review = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try { onUpdate(await api.reviewInvestigation(ws.public_id, note.trim())); setNote('') } catch (x) { setError(x instanceof Error ? x.message : 'Could not save review.') } finally { setBusy(false) }
  }
  const list = (items: { en: string; az: string }[], lang: ExplanationLanguage) => <ul className="list-disc space-y-1 pl-5">{items.map((s, i) => <li key={i}>{s[lang]}</li>)}</ul>

  return (
    <section id="evaluation" aria-labelledby="evaluation-h" className="scroll-mt-20 space-y-4">
      <div className={cn('rounded-lg border p-5', toneClass)}>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <p className="text-[11px] uppercase tracking-wider text-fg-subtle">Mentor evaluation</p>
            <h3 id="evaluation-h" className="mt-1 text-lg font-semibold">{label.en}</h3>
            <p className="text-sm text-fg-muted">{label.az}</p>
          </div>
          {ev.total !== null && <div className="text-right"><div className="font-mono text-3xl font-semibold">{ev.total}</div><div className="text-[11px] text-fg-subtle">of 100</div></div>}
        </div>
        <dl className="mt-4 grid gap-3 text-xs sm:grid-cols-4">
          <div><dt className="text-fg-subtle">Your verdict</dt><dd className="mt-0.5 font-medium">{VERDICT_LABEL[ev.verdict]}{ev.escalated && ' · escalated'}</dd></div>
          <div><dt className="text-fg-subtle">Expected verdict</dt><dd className="mt-0.5 font-medium">{ev.expected_verdict ? VERDICT_LABEL[ev.expected_verdict] : 'No answer key'}{ev.escalation_required && ' · escalate'}</dd></div>
          <div><dt className="text-fg-subtle">Escalation</dt><dd className="mt-0.5">{ESC_TEXT[ev.escalation_quality]}{ev.escalation_penalty ? ` (−${ev.escalation_penalty})` : ''}</dd></div>
          <div><dt className="text-fg-subtle">Time spent</dt><dd className="mt-0.5">{formatDuration(ev.duration_seconds)}<span className="block text-[10.5px] text-fg-subtle">Not scored: accuracy matters, not speed.</span></dd></div>
        </dl>
      </div>

      {ev.graded && (
        <div className="grid gap-4 lg:grid-cols-3">
          <div className="space-y-3 rounded-lg border border-line bg-surface p-4">
            <Bar label="Classification" points={ev.components.classification.points} max={ev.components.classification.max} />
            <Bar label="Evidence" points={ev.components.evidence.points} max={ev.components.evidence.max} />
            <Bar label="Justification" points={ev.components.justification.points} max={ev.components.justification.max} />
            <p className="pt-1 text-[11px] text-fg-subtle">
              {ev.evidence_stats.relevant} of {ev.evidence_stats.log_events} collected log event(s) were relevant · {ev.evidence_stats.beyond_alert} found by pivoting · {ev.evidence_stats.context_items} context item(s) · checklist {ev.checklist.done}/{ev.checklist.total}
            </p>
          </div>
          <div className="rounded-lg border border-line bg-surface p-4 text-sm">
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-fg-subtle">What you did well</h4>
            {ev.strengths.length ? list(ev.strengths, language) : <p className="text-xs text-fg-muted">–</p>}
          </div>
          <div className="rounded-lg border border-line bg-surface p-4 text-sm">
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-fg-subtle">What to improve</h4>
            {ev.improvements.length ? list(ev.improvements, language) : <p className="text-xs text-fg-muted">Nothing significant.</p>}
          </div>
        </div>
      )}

      {ev.skills && <SkillsView skills={ev.skills} quality={ev.quality_score} language={language} timeZone={timeZone} />}

      <MentorNote defaultLanguage={language} title="Michael Carter · Senior SOC Analyst · debrief"
        az={<div className="space-y-2 whitespace-pre-line">{ev.explanation.az}</div>}
        en={<div className="space-y-2 whitespace-pre-line">{ev.explanation.en}</div>} />

      {ev.key_points.length > 0 && (
        <div className="rounded-lg border border-line bg-surface p-4">
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-fg-subtle">Key facts in this case</h4>
          <ul className="list-disc space-y-1 pl-5 text-sm">{ev.key_points.map((k, i) => <li key={i}>{k}</li>)}</ul>
          {ev.components.justification.entities_expected.length > 0 && (
            <p className="mt-3 text-xs text-fg-muted">
              Identifiers a strong justification names: {ev.components.justification.entities_expected.map((e) => (
                <span key={e} className={cn('mr-2 font-mono', ev.components.justification.entities_mentioned.includes(e) ? 'text-emerald-300' : 'text-fg-subtle line-through')}>{e}</span>
              ))}
            </p>
          )}
        </div>
      )}

      {ws.review && (
        <Callout tone="info" title={`Senior review · ${ws.review.by?.full_name ?? ''} · ${formatDateTime(ws.review.at, timeZone)}`}>
          <p className="whitespace-pre-wrap">{ws.review.note}</p>
        </Callout>
      )}
      {canReview && (
        <form onSubmit={review} className="rounded-lg border border-line bg-surface p-4">
          <label htmlFor="review-note" className="text-xs font-medium">{ws.review ? 'Update review note' : 'Add senior review note'}</label>
          <textarea id="review-note" rows={3} value={note} onChange={(e) => setNote(e.target.value)}
            className="mt-1 w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-sm outline-none focus:border-accent" />
          {error && <p className="text-xs text-red-300" role="alert">{error}</p>}
          <Button type="submit" size="sm" className="mt-2" disabled={note.trim().length < 5} loading={busy}>Save review</Button>
        </form>
      )}
    </section>
  )
}

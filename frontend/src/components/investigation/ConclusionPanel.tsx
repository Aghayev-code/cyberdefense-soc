import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { VERDICT_HELP, VERDICT_LABEL } from '../../config/investigation'
import { api } from '../../lib/api'
import { cn } from '../../lib/cn'
import { formatDateTime } from '../../lib/format'
import type { ConclusionKey, InvestigationWorkspace, Verdict } from '../../lib/types'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { Field } from '../ui/Field'
import { Modal } from '../ui/Modal'
import { Panel } from './shared'

const textarea = 'w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-sm outline-none focus:border-accent disabled:opacity-60'
const VERDICTS: Verdict[] = ['true_positive', 'benign_positive', 'false_positive', 'inconclusive']

const HELP: Record<ConclusionKey, string> = {
  alert_summary: 'Which rule fired, on which user/host/IP, when, and what it detected.',
  objective: 'The question this investigation had to answer, e.g. “was the logon after the failures made by the user or by an attacker?”.',
  evidence_summary: 'The evidence you relied on, by ID, and what each item shows.',
  timeline_findings: 'What happened in order, with times or event IDs.',
  related_events: 'Events outside the alert that you found related (or that you checked and ruled out).',
  reasoning: 'Why the facts lead to your classification. Name entities, cite evidence, and say what you could not confirm.',
  next_steps: 'What should happen now: containment to recommend, who to inform, what to monitor.',
}

type Parts = Partial<Record<ConclusionKey, string>>

/** Pre-fill helpers draw only on the analyst's own recorded work. */
function findingsText(ws: InvestigationWorkspace): string {
  return ws.findings.map((f) => {
    const ev = ws.evidence.filter((e) => !e.retracted_at && e.finding_ids.includes(f.id)).map((e) => e.public_id)
    return `${f.id}: ${f.text}${ev.length ? ` (${ev.join(', ')})` : ' (no evidence linked)'}`
  }).join('\n')
}
function timelineText(ws: InvestigationWorkspace, timeZone: string): string {
  return ws.evidence.filter((e) => !e.retracted_at && e.observed_at && e.relevance !== 'irrelevant')
    .sort((a, b) => (a.observed_at! < b.observed_at! ? -1 : 1))
    .map((e) => `${formatDateTime(e.observed_at!, timeZone)} · ${e.source_ref ?? e.public_id}: ${e.description}`).join('\n')
}

export function VerdictPanel({ ws, timeZone, onSubmitted }: { ws: InvestigationWorkspace; timeZone: string; onSubmitted: (w: InvestigationWorkspace) => void }) {
  const [parts, setParts] = useState<Parts>(ws.conclusion ?? {})
  const [verdict, setVerdict] = useState<Verdict | null>(null)
  const [escalate, setEscalate] = useState(false)
  const [reason, setReason] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [saved, setSaved] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle')
  const [error, setError] = useState<string | null>(null)
  const timer = useRef<number | undefined>(undefined)
  useEffect(() => () => window.clearTimeout(timer.current), [])

  if (ws.submission) {
    const s = ws.submission
    const has = ws.conclusion_parts.some((p) => ws.conclusion[p.key])
    return (
      <Panel id="verdict" n={12} title="Conclusion & Verdict" description="Submitted; the conclusion is locked.">
        <dl className="space-y-2 text-sm">
          <div><dt className="text-xs text-fg-subtle">Classification</dt><dd className="font-medium">{VERDICT_LABEL[s.verdict]}</dd></div>
          <div><dt className="text-xs text-fg-subtle">Escalation</dt><dd>{s.escalate ? `Escalated to Tier 2: ${s.escalation_reason}` : 'Not escalated'}</dd></div>
          {ws.incident && <div><dt className="text-xs text-fg-subtle">Incident</dt><dd><Link to={`/incidents/${ws.incident.public_id}`} className="font-mono text-accent hover:underline">{ws.incident.public_id}</Link> <span className="text-xs text-fg-muted">({ws.incident.status})</span></dd></div>}
          {has
            ? ws.conclusion_parts.map((p) => <div key={p.key}><dt className="text-xs text-fg-subtle">{p.label}</dt><dd className="whitespace-pre-wrap text-xs text-fg-muted">{ws.conclusion[p.key]}</dd></div>)
            : <div><dt className="text-xs text-fg-subtle">Justification</dt><dd className="whitespace-pre-wrap text-xs text-fg-muted">{s.justification}</dd></div>}
        </dl>
      </Panel>
    )
  }
  if (!ws.can_edit) {
    return <Panel id="verdict" n={12} title="Conclusion & Verdict"><p className="text-xs text-fg-muted">The assigned analyst has not submitted yet.</p></Panel>
  }

  const save = (next: Parts) => {
    window.clearTimeout(timer.current)
    setSaved('idle')
    timer.current = window.setTimeout(() => {
      setSaved('saving')
      api.updateInvestigation(ws.public_id, { conclusion_draft: next }).then(() => setSaved('saved'), () => setSaved('error'))
    }, 1200)
  }
  const set = (k: ConclusionKey, v: string) => { const next = { ...parts, [k]: v }; setParts(next); save(next) }
  const append = (k: ConclusionKey, text: string) => { if (text) set(k, parts[k]?.trim() ? `${parts[k]!.trim()}\n${text}` : text) }

  const active = ws.evidence.filter((e) => !e.retracted_at).length
  const short = ws.conclusion_parts.filter((p) => (parts[p.key] ?? '').trim().length < p.min)
  const problems = [
    ...short.map((p) => `${p.label}: at least ${p.min} characters (${(parts[p.key] ?? '').trim().length}).`),
    !verdict && 'Choose a classification.',
    escalate && reason.trim().length < 20 && 'Escalation reason needs at least 20 characters.',
  ].filter(Boolean) as string[]

  const submit = async () => {
    if (!verdict) return
    setBusy(true)
    setError(null)
    window.clearTimeout(timer.current)
    try {
      const conclusion = Object.fromEntries(ws.conclusion_parts.map((p) => [p.key, (parts[p.key] ?? '').trim()]))
      onSubmitted(await api.submitInvestigation(ws.public_id, { verdict, conclusion, escalate, escalation_reason: escalate ? reason.trim() : null }))
      setConfirm(false)
    } catch (x) {
      setError(x instanceof Error ? x.message : 'Submission failed.')
      setConfirm(false)
    } finally { setBusy(false) }
  }

  const section = (i: number, key: ConclusionKey, extra?: React.ReactNode) => {
    const p = ws.conclusion_parts.find((x) => x.key === key)!
    const n = (parts[key] ?? '').trim().length
    return (
      <div key={key}>
        <Field label={`${i}. ${p.label}`} htmlFor={`c-${key}`} hint={HELP[key]}>
          <textarea id={`c-${key}`} rows={key === 'reasoning' ? 5 : 3} maxLength={key === 'reasoning' ? 6000 : 4000} className={textarea}
            value={parts[key] ?? ''} onChange={(e) => set(key, e.target.value)} />
        </Field>
        <div className="mt-1 flex flex-wrap items-center gap-3 text-[11px]">
          <span className={n >= p.min ? 'text-fg-subtle' : 'text-amber-300'}>{n} / min {p.min} characters</span>
          {extra}
        </div>
      </div>
    )
  }

  return (
    <Panel id="verdict" n={12} title="Conclusion & Verdict"
      description="Write the investigation conclusion in eight parts. The draft is saved as you type; it is graded only after you submit and cannot be changed afterwards.">
      <div className="space-y-4">
        {section(1, 'alert_summary')}
        {section(2, 'objective')}
        {section(3, 'evidence_summary', ws.findings.length > 0 &&
          <button type="button" className="text-accent hover:underline" onClick={() => append('evidence_summary', findingsText(ws))}>Insert my findings with evidence IDs</button>)}
        {section(4, 'timeline_findings', ws.evidence.some((e) => !e.retracted_at && e.observed_at) &&
          <button type="button" className="text-accent hover:underline" onClick={() => append('timeline_findings', timelineText(ws, timeZone))}>Insert collected events in time order</button>)}
        {section(5, 'related_events')}
        {section(6, 'reasoning')}
        <fieldset>
          <legend className="mb-2 text-xs font-medium">7. Classification</legend>
          <div className="grid gap-2 md:grid-cols-2">
            {VERDICTS.map((v) => (
              <label key={v} className={cn('flex cursor-pointer gap-2 rounded-md border p-3 text-xs', verdict === v ? 'border-accent bg-accent-soft' : 'border-line hover:border-line-strong')}>
                <input type="radio" name="verdict" value={v} checked={verdict === v} onChange={() => setVerdict(v)} className="mt-0.5" />
                <span><span className="block text-sm font-medium">{VERDICT_LABEL[v]}</span><span className="text-fg-muted">{VERDICT_HELP[v]}</span></span>
              </label>
            ))}
          </div>
        </fieldset>
        {section(8, 'next_steps')}
        <div className="rounded-md border border-line p-3">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={escalate} onChange={(e) => setEscalate(e.target.checked)} /> Escalate to Tier 2 / incident response
          </label>
          {escalate && (
            <div className="mt-3">
              <Field label="Escalation reason" htmlFor="esc-reason" hint="What Tier 2 needs to act on: scope, affected accounts and hosts, urgency.">
                <textarea id="esc-reason" rows={3} className={textarea} value={reason} onChange={(e) => setReason(e.target.value)} />
              </Field>
            </div>
          )}
        </div>
      </div>
      <p className="mt-2 text-[11px] text-fg-subtle" aria-live="polite">
        {saved === 'saving' ? 'Saving draft…' : saved === 'saved' ? 'Draft saved.' : saved === 'error' ? 'Could not save the draft; it will retry on your next edit.' : ' '}
      </p>
      {active === 0 && <Callout tone="warning" className="mt-3">You have not collected any evidence. A conclusion without evidence will be graded as incomplete.</Callout>}
      {active === 1 && <Callout tone="info" className="mt-3">Only one evidence item: a classification should not rest on a single isolated indicator.</Callout>}
      {error && <Callout tone="error" className="mt-3">{error}</Callout>}
      <div className="mt-4 flex flex-wrap items-center gap-3">
        <Button disabled={problems.length > 0} onClick={() => setConfirm(true)}>Submit investigation</Button>
        {problems.length > 0 && <span className="text-xs text-fg-subtle">{problems[0]}{problems.length > 1 && ` (+${problems.length - 1} more)`}</span>}
      </div>
      <Modal open={confirm} onClose={() => setConfirm(false)} title="Submit investigation?">
        <p className="text-sm text-fg-muted">
          Classification <span className="font-medium text-fg">{verdict && VERDICT_LABEL[verdict]}</span>, {escalate ? 'escalated to Tier 2' : 'not escalated'}, with {active} evidence item(s).
          The alert will be {escalate ? 'escalated' : 'resolved'} and your work graded. This cannot be undone.
        </p>
        <div className="mt-4 flex justify-end gap-2">
          <Button variant="ghost" onClick={() => setConfirm(false)}>Keep working</Button>
          <Button onClick={() => void submit()} loading={busy}>Submit</Button>
        </div>
      </Modal>
    </Panel>
  )
}

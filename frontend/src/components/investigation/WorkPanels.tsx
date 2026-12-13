import { ChevronDown, ChevronRight, Search, ShieldCheck, ShieldAlert, Star, Undo2 } from 'lucide-react'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { EVIDENCE_TYPE_LABEL, VERDICT_HELP, VERDICT_LABEL } from '../../config/investigation'
import { api } from '../../lib/api'
import { cn } from '../../lib/cn'
import { formatDateTime } from '../../lib/format'
import type { EvidenceRecord, IntelLookup, InvestigationWorkspace, Verdict } from '../../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { Field, Input } from '../ui/Field'
import { Modal } from '../ui/Modal'
import { IntelVerdict } from './ContextPanels'
import { AnnotationEditor, describeCustody, FindingsManager, matchesFilter, RELEVANCE, RelevanceBadge, type EvidenceFilter } from './EvidenceParts'
import { Panel, type CollectRequest } from './shared'

const textarea = 'w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-sm outline-none focus:border-accent disabled:opacity-60'

// ------------------------------------------------------------------ evidence

function EvidenceItem({ e, ws, timeZone, onUpdate }: { e: EvidenceRecord; ws: InvestigationWorkspace; timeZone: string; onUpdate: (w: InvestigationWorkspace) => void }) {
  const [open, setOpen] = useState(false)
  const [check, setCheck] = useState<{ intact: boolean; sha256: string } | null>(null)
  const [retracting, setRetracting] = useState(false)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const findingText = (id: string) => { const f = ws.findings.find((x) => x.id === id); return f ? `${id} (“${f.text}”)` : id }
  const verify = async () => {
    setBusy(true)
    try { setCheck(await api.verifyEvidence(ws.public_id, e.public_id)); onUpdate(await api.investigation(ws.public_id)) } catch (x) { setError(x instanceof Error ? x.message : 'Verification failed.') } finally { setBusy(false) }
  }
  const retract = async (ev: FormEvent) => {
    ev.preventDefault()
    setBusy(true)
    setError(null)
    try { onUpdate(await api.retractEvidence(ws.public_id, e.public_id, reason.trim())); setRetracting(false) } catch (x) { setError(x instanceof Error ? x.message : 'Could not retract.') } finally { setBusy(false) }
  }
  return (
    <li id={e.public_id} className={cn('rounded-md border border-line scroll-mt-24', e.retracted_at && 'opacity-60')}>
      <div className="flex flex-wrap items-start justify-between gap-2 px-3 py-2">
        <button type="button" onClick={() => setOpen(!open)} className="flex min-w-0 flex-1 items-start gap-2 text-left" aria-expanded={open}>
          {open ? <ChevronDown className="mt-0.5 size-3.5 shrink-0" aria-hidden /> : <ChevronRight className="mt-0.5 size-3.5 shrink-0" aria-hidden />}
          <span className="min-w-0">
            {e.important && <Star className="mr-1 inline size-3.5 fill-amber-300 text-amber-300" aria-label="Important" />}
            <span className="font-mono text-xs text-fg">{e.public_id}</span>
            <Badge className="ml-2">{EVIDENCE_TYPE_LABEL[e.evidence_type]}</Badge>
            {e.retracted_at ? <Badge tone="danger" className="ml-1">retracted</Badge> : <span className="ml-1"><RelevanceBadge value={e.relevance} /></span>}
            <span className="mt-0.5 block text-xs text-fg-muted">{e.description}</span>
            {(e.observed_at || e.username || e.hostname) && (
              <span className="block text-[11px] text-fg-subtle">
                {e.observed_at && <>Observed {formatDateTime(e.observed_at, timeZone)}</>}
                {e.username && <> · user <span className="font-mono">{e.username}</span></>}
                {e.hostname && <> · host <span className="font-mono">{e.hostname}</span></>}
              </span>
            )}
            {e.related_finding && <span className="block text-[11px] text-fg-subtle">Finding: {e.related_finding}</span>}
            {e.finding_ids.length > 0 && <span className="block text-[11px] text-fg-subtle">Supports {e.finding_ids.join(', ')}</span>}
            {e.analyst_notes && !open && <span className="block truncate text-[11px] italic text-fg-subtle">Note: {e.analyst_notes}</span>}
          </span>
        </button>
        <span className="text-[11px] text-fg-subtle">{formatDateTime(e.collected_at, timeZone)} · {e.collected_by?.username ?? 'system'}</span>
      </div>
      {open && (
        <div className="space-y-3 border-t border-line px-3 py-3 text-xs">
          {!e.retracted_at && <AnnotationEditor e={e} ws={ws} onUpdate={onUpdate} />}
          <div><span className="text-fg-subtle">Source:</span> {e.source}{e.source_ref && <> · <span className="font-mono">{e.source_ref}</span></>}</div>
          <pre className="max-h-56 overflow-auto whitespace-pre-wrap rounded bg-surface-2 p-2 font-mono text-[11px]">{e.content}</pre>
          <div className="font-mono text-[10.5px] text-fg-subtle break-all">SHA-256 {e.sha256}</div>
          <div>
            <h5 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">History (chain of custody)</h5>
            <ol className="space-y-0.5">
              {e.custody.map((c, i) => (
                <li key={i} className="text-fg-muted">{formatDateTime(c.at, timeZone)} · <span className="text-fg">{c.actor?.username ?? 'system'}</span>: {describeCustody(c, findingText)}</li>
              ))}
            </ol>
            <p className="mt-1 text-[11px] text-fg-subtle">Notes, relevance and links are your annotations: they are logged here but never change the collected content or its hash.</p>
          </div>
          {e.retracted_at && <p className="text-fg-muted">Retracted: {e.retraction_reason}</p>}
          <div className="flex flex-wrap items-center gap-3">
            <Button size="sm" variant="secondary" onClick={() => void verify()} loading={busy && !retracting}><ShieldCheck className="size-3.5" aria-hidden /> Verify integrity</Button>
            {check && (check.intact
              ? <span className="inline-flex items-center gap-1 text-emerald-300"><ShieldCheck className="size-3.5" aria-hidden /> Content matches the hash recorded at collection.</span>
              : <span className="inline-flex items-center gap-1 text-red-300"><ShieldAlert className="size-3.5" aria-hidden /> Content no longer matches its recorded hash.</span>)}
            {ws.can_edit && !e.retracted_at && !retracting && <Button size="sm" variant="ghost" onClick={() => setRetracting(true)}><Undo2 className="size-3.5" aria-hidden /> Retract</Button>}
          </div>
          {retracting && (
            <form onSubmit={retract} className="flex flex-wrap items-end gap-2">
              <div className="min-w-64 flex-1"><Field label="Reason for retraction (kept in custody log)" htmlFor={`r-${e.public_id}`}><Input id={`r-${e.public_id}`} value={reason} onChange={(x) => setReason(x.target.value)} /></Field></div>
              <Button type="submit" size="sm" variant="danger" disabled={reason.trim().length < 5} loading={busy}>Retract</Button>
              <Button size="sm" variant="ghost" onClick={() => setRetracting(false)}>Cancel</Button>
            </form>
          )}
          {error && <p className="text-red-300" role="alert">{error}</p>}
        </div>
      )}
    </li>
  )
}

export function EvidencePanel({ ws, timeZone, onUpdate, requestCollect }: { ws: InvestigationWorkspace; timeZone: string; onUpdate: (w: InvestigationWorkspace) => void; requestCollect: (r: CollectRequest) => void }) {
  const [lookupValue, setLookupValue] = useState('')
  const [lookup, setLookup] = useState<IntelLookup | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [observation, setObservation] = useState('')
  const [filter, setFilter] = useState<EvidenceFilter>('all')
  const active = ws.evidence.filter((e) => !e.retracted_at).length
  const count = (f: EvidenceFilter) => ws.evidence.filter((e) => matchesFilter(e, f)).length
  const filters: { key: EvidenceFilter; label: string }[] = [
    { key: 'all', label: 'All' }, { key: 'important', label: 'Important' },
    ...RELEVANCE.map((r) => ({ key: r.key as EvidenceFilter, label: r.label })),
    { key: 'unclassified', label: 'Unclassified' }, { key: 'retracted', label: 'Removed' },
  ]
  const shown = ws.evidence.filter((e) => matchesFilter(e, filter))

  const doLookup = async (ev: FormEvent) => {
    ev.preventDefault()
    if (!lookupValue.trim()) return
    setBusy(true)
    setError(null)
    try { setLookup(await api.investigationIntel(ws.public_id, lookupValue.trim())) } catch (x) { setError(x instanceof Error ? x.message : 'Lookup failed.') } finally { setBusy(false) }
  }

  return (
    <Panel id="evidence" n={10} title="Evidence Collection"
      description={`${active} item(s) in evidence. Each item is hashed (SHA-256) at collection; retracting removes it from the case but keeps it in the record with your reason. Classify each item's relevance and link it to the findings it supports.`}>
      <FindingsManager ws={ws} onUpdate={onUpdate} />
      {ws.evidence.length === 0
        ? <p className="mb-4 text-xs text-fg-muted">Nothing collected yet. Use “Collect” on log events, “Save as evidence” on context records, a threat-intel lookup below, or record an observation.</p>
        : <>
          <div role="group" aria-label="Filter evidence" className="mb-2 flex flex-wrap gap-1.5">
            {filters.map((f) => (
              <button key={f.key} type="button" aria-pressed={filter === f.key} onClick={() => setFilter(f.key)}
                className={cn('rounded-full border px-2.5 py-0.5 text-[11px]', filter === f.key ? 'border-accent bg-accent-soft text-fg' : 'border-line text-fg-muted hover:text-fg')}>
                {f.label} <span className="text-fg-subtle">{count(f.key)}</span>
              </button>
            ))}
          </div>
          {shown.length === 0
            ? <p className="mb-4 text-xs text-fg-muted">No evidence in this group.</p>
            : <ul className="mb-4 space-y-2">{shown.map((e) => <EvidenceItem key={e.public_id} e={e} ws={ws} timeZone={timeZone} onUpdate={onUpdate} />)}</ul>}
        </>}
      {ws.can_edit && (
        <div className="grid gap-4 lg:grid-cols-2">
          <div className="rounded-md border border-line p-3">
            <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Threat-intel lookup</h4>
            <form onSubmit={doLookup} className="flex gap-2">
              <Input aria-label="Indicator to look up" value={lookupValue} onChange={(e) => setLookupValue(e.target.value)} placeholder="IP, domain, SHA-256…" />
              <Button type="submit" variant="secondary" loading={busy}><Search className="size-4" aria-hidden /> Look up</Button>
            </form>
            {error && <p className="mt-2 text-xs text-red-300" role="alert">{error}</p>}
            {lookup && (
              <div className="mt-2 space-y-1.5 text-xs">
                <p className="text-fg-muted">{lookup.summary}</p>
                {lookup.matches.map((m) => <p key={m.public_id}><IntelVerdict verdict={m.verdict} /> <span className="ml-1">{m.description}</span></p>)}
                <button type="button" className="text-accent hover:underline" onClick={() => requestCollect({
                  title: 'Save threat-intel lookup as evidence',
                  subject: `Lookup ${lookup.value}: ${lookup.summary}`,
                  run: async (d, f) => onUpdate(await api.addIntelEvidence(ws.public_id, { value: lookup.value, description: d, related_finding: f })),
                })}>Save this lookup as evidence</button>
              </div>
            )}
          </div>
          <div className="rounded-md border border-line p-3">
            <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Analyst observation</h4>
            <textarea aria-label="Observation" rows={3} className={textarea} value={observation} onChange={(e) => setObservation(e.target.value)}
              placeholder="A fact you established that is not a single log line, e.g. the change ticket number confirmed with the service desk." />
            <Button size="sm" variant="secondary" className="mt-2" disabled={observation.trim().length < 5} onClick={() => requestCollect({
              title: 'Record observation as evidence',
              subject: observation.trim().slice(0, 160),
              run: async (d, f) => { onUpdate(await api.addObservation(ws.public_id, { content: observation.trim(), description: d, related_finding: f })); setObservation('') },
            })}>Add to evidence</Button>
          </div>
        </div>
      )}
    </Panel>
  )
}

// ------------------------------------------------------------------ notes + checklist

export function NotesPanel({ ws, timeZone, onSaved }: { ws: InvestigationWorkspace; timeZone: string; onSaved: (patch: Partial<InvestigationWorkspace>) => void }) {
  const [notes, setNotes] = useState(ws.notes)
  const [state, setState] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle')
  const timer = useRef<number | undefined>(undefined)
  const latest = useRef(notes)

  const save = async (text: string) => {
    setState('saving')
    try {
      const r = await api.updateInvestigation(ws.public_id, { notes: text })
      onSaved({ notes: text, notes_updated_at: r.notes_updated_at })
      setState('saved')
    } catch { setState('error') }
  }
  useEffect(() => () => window.clearTimeout(timer.current), [])
  const change = (v: string) => {
    setNotes(v)
    latest.current = v
    setState('idle')
    window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => void save(latest.current), 1200)
  }
  const toggle = async (id: string, done: boolean) => {
    const before = ws.checklist
    onSaved({ checklist: { ...before, [id]: { done, at: new Date().toISOString() } } })
    try {
      const r = await api.updateInvestigation(ws.public_id, { checklist: { [id]: done } })
      onSaved({ checklist: r.checklist })
    } catch {
      onSaved({ checklist: before })
      setState('error')
    }
  }
  const pb = ws.playbook
  const done = pb ? pb.checks.filter((c) => ws.checklist[c.id]?.done).length : 0
  return (
    <Panel id="notes" n={11} title="Investigation Notes" description="Working notes are saved automatically. The playbook checklist records which steps you completed.">
      <div className="grid gap-4 lg:grid-cols-[1fr_minmax(0,420px)]">
        <div>
          <textarea aria-label="Investigation notes" rows={12} className={cn(textarea, 'font-mono text-xs')} value={notes} disabled={!ws.can_edit}
            onChange={(e) => change(e.target.value)} placeholder="Hypotheses, pivots you ran, what you ruled out…" />
          <p className="mt-1 text-[11px] text-fg-subtle" aria-live="polite">
            {state === 'saving' ? 'Saving…' : state === 'error' ? 'Could not save, retrying on next edit.' : ws.notes_updated_at ? `Saved ${formatDateTime(ws.notes_updated_at, timeZone)}` : 'Not saved yet'}
          </p>
        </div>
        {pb ? (
          <div>
            <h4 className="text-xs font-semibold">{pb.name} <span className="ml-1 font-normal text-fg-subtle">{done}/{pb.checks.length}</span></h4>
            <p className="mb-2 text-[11px] text-fg-muted">{pb.objective}</p>
            <ul className="space-y-1.5">
              {pb.checks.map((c) => (
                <li key={c.id}>
                  <label className="flex cursor-pointer items-start gap-2 text-xs">
                    <input type="checkbox" className="mt-0.5" disabled={!ws.can_edit} checked={!!ws.checklist[c.id]?.done} onChange={(e) => void toggle(c.id, e.target.checked)} />
                    <span>{c.text}<span className="block text-[11px] text-fg-subtle">{c.hint}</span></span>
                  </label>
                </li>
              ))}
            </ul>
          </div>
        ) : <p className="text-xs text-fg-muted">No playbook is mapped to this rule; follow the general triage steps in the Learning Center.</p>}
      </div>
    </Panel>
  )
}

// ------------------------------------------------------------------ verdict

const VERDICTS: Verdict[] = ['true_positive', 'benign_positive', 'false_positive', 'inconclusive']

export function VerdictPanel({ ws, onSubmitted }: { ws: InvestigationWorkspace; onSubmitted: (w: InvestigationWorkspace) => void }) {
  const [verdict, setVerdict] = useState<Verdict | null>(null)
  const [justification, setJustification] = useState('')
  const [escalate, setEscalate] = useState(false)
  const [reason, setReason] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  if (ws.submission) {
    const s = ws.submission
    return (
      <Panel id="verdict" n={12} title="Final Verdict & Escalation" description="Submitted; the decision is locked.">
        <dl className="space-y-2 text-sm">
          <div><dt className="text-xs text-fg-subtle">Verdict</dt><dd className="font-medium">{VERDICT_LABEL[s.verdict]}</dd></div>
          <div><dt className="text-xs text-fg-subtle">Escalation</dt><dd>{s.escalate ? `Escalated to Tier 2: ${s.escalation_reason}` : 'Not escalated'}</dd></div>
          {ws.incident && <div><dt className="text-xs text-fg-subtle">Incident</dt><dd><Link to={`/incidents/${ws.incident.public_id}`} className="font-mono text-accent hover:underline">{ws.incident.public_id}</Link> <span className="text-xs text-fg-muted">({ws.incident.status})</span></dd></div>}
          <div><dt className="text-xs text-fg-subtle">Justification</dt><dd className="whitespace-pre-wrap text-xs text-fg-muted">{s.justification}</dd></div>
        </dl>
      </Panel>
    )
  }
  if (!ws.can_edit) {
    return <Panel id="verdict" n={12} title="Final Verdict & Escalation"><p className="text-xs text-fg-muted">The assigned analyst has not submitted yet.</p></Panel>
  }

  const active = ws.evidence.filter((e) => !e.retracted_at).length
  const problems = [
    !verdict && 'Choose a verdict.',
    justification.trim().length < 50 && `Justification needs at least 50 characters (${justification.trim().length}).`,
    escalate && reason.trim().length < 20 && 'Escalation reason needs at least 20 characters.',
  ].filter(Boolean) as string[]

  const submit = async () => {
    if (!verdict) return
    setBusy(true)
    setError(null)
    try {
      onSubmitted(await api.submitInvestigation(ws.public_id, { verdict, justification: justification.trim(), escalate, escalation_reason: escalate ? reason.trim() : null }))
      setConfirm(false)
    } catch (x) {
      setError(x instanceof Error ? x.message : 'Submission failed.')
      setConfirm(false)
    } finally { setBusy(false) }
  }

  return (
    <Panel id="verdict" n={12} title="Final Verdict & Escalation" description="Your conclusion is graded only after you submit. It cannot be changed afterwards.">
      <fieldset>
        <legend className="mb-2 text-xs font-medium">Verdict</legend>
        <div className="grid gap-2 md:grid-cols-2">
          {VERDICTS.map((v) => (
            <label key={v} className={cn('flex cursor-pointer gap-2 rounded-md border p-3 text-xs', verdict === v ? 'border-accent bg-accent-soft' : 'border-line hover:border-line-strong')}>
              <input type="radio" name="verdict" value={v} checked={verdict === v} onChange={() => setVerdict(v)} className="mt-0.5" />
              <span><span className="block text-sm font-medium">{VERDICT_LABEL[v]}</span><span className="text-fg-muted">{VERDICT_HELP[v]}</span></span>
            </label>
          ))}
        </div>
      </fieldset>
      <div className="mt-4">
        <Field label="Justification" htmlFor="justification" hint="State the facts that support the verdict: who, what, where, when. Reference evidence IDs (EVD-…) and event codes.">
          <textarea id="justification" rows={6} className={textarea} value={justification} onChange={(e) => setJustification(e.target.value)} />
        </Field>
        <p className="mt-1 text-[11px] text-fg-subtle">{justification.trim().length} characters · {active} evidence item(s)</p>
      </div>
      <div className="mt-4 rounded-md border border-line p-3">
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
      {active === 0 && <Callout tone="warning" className="mt-3">You have not collected any evidence. A verdict without evidence will be graded as incomplete.</Callout>}
      {error && <Callout tone="error" className="mt-3">{error}</Callout>}
      <div className="mt-4 flex items-center gap-3">
        <Button disabled={problems.length > 0} onClick={() => setConfirm(true)}>Submit investigation</Button>
        {problems.length > 0 && <span className="text-xs text-fg-subtle">{problems[0]}</span>}
      </div>
      <Modal open={confirm} onClose={() => setConfirm(false)} title="Submit investigation?">
        <p className="text-sm text-fg-muted">
          Verdict <span className="font-medium text-fg">{verdict && VERDICT_LABEL[verdict]}</span>, {escalate ? 'escalated to Tier 2' : 'not escalated'}, with {active} evidence item(s).
          The alert will be {escalate ? 'escalated' : 'resolved'} and your answer graded. This cannot be undone.
        </p>
        <div className="mt-4 flex justify-end gap-2">
          <Button variant="ghost" onClick={() => setConfirm(false)}>Keep working</Button>
          <Button onClick={() => void submit()} loading={busy}>Submit</Button>
        </div>
      </Modal>
    </Panel>
  )
}

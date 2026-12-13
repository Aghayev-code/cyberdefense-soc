import { Pencil, Plus, Star, Trash2 } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { api } from '../../lib/api'
import { cn } from '../../lib/cn'
import type { CustodyRecord, EvidenceRecord, EvidenceRelevance, InvestigationWorkspace } from '../../lib/types'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import { Input } from '../ui/Field'

export const RELEVANCE: { key: EvidenceRelevance; label: string; tone: 'success' | 'accent' | 'warning' | 'neutral'; help: string }[] = [
  { key: 'confirmed', label: 'Confirmed', tone: 'success', help: 'Directly shows what happened and you checked it against another source.' },
  { key: 'supporting', label: 'Supporting', tone: 'accent', help: 'Adds weight to a finding but does not prove it on its own.' },
  { key: 'unverified', label: 'Unverified', tone: 'warning', help: 'Could matter, but you have not been able to check it yet.' },
  { key: 'irrelevant', label: 'Irrelevant', tone: 'neutral', help: 'Looked into and ruled out; kept so the record shows what you excluded.' },
]
export const RELEVANCE_BY_KEY = Object.fromEntries(RELEVANCE.map((r) => [r.key, r])) as Record<EvidenceRelevance, (typeof RELEVANCE)[number]>

export function RelevanceBadge({ value }: { value: EvidenceRelevance | null }) {
  if (!value) return <Badge>unclassified</Badge>
  const r = RELEVANCE_BY_KEY[value]
  return <Badge tone={r.tone}>{r.label.toLowerCase()}</Badge>
}

const err = (x: unknown, fallback: string) => (x instanceof Error ? x.message : fallback)

/** One readable sentence per chain-of-custody entry. */
export function describeCustody(c: CustodyRecord, findingText: (id: string) => string): string {
  const d = c.details
  switch (c.action) {
    case 'collected': return 'Collected into the investigation; content hashed.'
    case 'verified': return d.result === 'intact' ? 'Integrity verified: content matches the recorded hash.' : 'Integrity check FAILED: content no longer matches its hash.'
    case 'retracted': return `Retracted from the case${typeof d.reason === 'string' ? `: “${d.reason}”` : '.'}`
    case 'exported': return 'Exported with an incident report.'
    case 'annotated': {
      const parts: string[] = []
      const rel = d.relevance as { from: EvidenceRelevance | null; to: EvidenceRelevance | null } | undefined
      if (rel) parts.push(`relevance ${rel.from ? RELEVANCE_BY_KEY[rel.from].label : 'unclassified'} → ${rel.to ? RELEVANCE_BY_KEY[rel.to].label : 'unclassified'}`)
      const imp = d.important as { to: boolean } | undefined
      if (imp) parts.push(imp.to ? 'marked important' : 'no longer marked important')
      if (d.notes) parts.push('notes updated')
      const f = d.findings as { from: string[]; to: string[] } | undefined
      if (f) {
        const added = f.to.filter((x) => !f.from.includes(x))
        const removed = f.from.filter((x) => !f.to.includes(x))
        if (added.length) parts.push(`linked to ${added.map(findingText).join(', ')}`)
        if (removed.length) parts.push(`unlinked from ${removed.map(findingText).join(', ')}`)
      }
      const text = parts.join('; ')
      return text ? `${text.charAt(0).toUpperCase()}${text.slice(1)}.` : 'Annotation updated.'
    }
    default: return c.action
  }
}

/** Relevance, importance, notes and finding links for one evidence item. The collected content never changes. */
export function AnnotationEditor({ e, ws, onUpdate }: { e: EvidenceRecord; ws: InvestigationWorkspace; onUpdate: (w: InvestigationWorkspace) => void }) {
  const [notes, setNotes] = useState(e.analyst_notes)
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const editable = ws.can_edit && !e.retracted_at
  const send = async (what: string, body: Parameters<typeof api.annotateEvidence>[2]) => {
    setBusy(what)
    setError(null)
    try { onUpdate(await api.annotateEvidence(ws.public_id, e.public_id, body)) } catch (x) { setError(err(x, 'Could not save.')) } finally { setBusy(null) }
  }
  const toggleFinding = (id: string) => {
    const next = e.finding_ids.includes(id) ? e.finding_ids.filter((x) => x !== id) : [...e.finding_ids, id]
    void send('findings', { finding_ids: next })
  }
  return (
    <div className="space-y-3 rounded-md border border-line bg-surface-2/40 p-3">
      <fieldset>
        <legend className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">How relevant is this?</legend>
        <div className="grid gap-1.5 sm:grid-cols-2">
          {RELEVANCE.map((r) => (
            <label key={r.key} className={cn('flex cursor-pointer items-start gap-2 rounded border px-2 py-1.5', e.relevance === r.key ? 'border-accent bg-accent-soft/40' : 'border-line', !editable && 'cursor-default opacity-70')}>
              <input type="radio" name={`rel-${e.public_id}`} className="mt-0.5" checked={e.relevance === r.key} disabled={!editable || busy !== null}
                onChange={() => void send('relevance', { relevance: r.key })} />
              <span><span className="font-medium text-fg">{r.label}</span><span className="block text-[11px] text-fg-muted">{r.help}</span></span>
            </label>
          ))}
        </div>
        {editable && e.relevance && <button type="button" className="mt-1 text-[11px] text-fg-subtle hover:text-fg hover:underline" onClick={() => void send('relevance', { relevance: 'none' })}>Clear classification</button>}
      </fieldset>
      <div>
        <Button size="sm" variant={e.important ? 'primary' : 'secondary'} aria-pressed={e.important} disabled={!editable} loading={busy === 'important'}
          onClick={() => void send('important', { important: !e.important })}>
          <Star className={cn('size-3.5', e.important && 'fill-current')} aria-hidden /> {e.important ? 'Marked important' : 'Mark as important'}
        </Button>
      </div>
      <div>
        <h5 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Supports finding(s)</h5>
        {ws.findings.length === 0
          ? <p className="text-[11px] text-fg-muted">No findings yet. Write your findings in “Findings” above, then link the evidence that supports each one.</p>
          : <ul className="space-y-1">{ws.findings.map((f) => (
            <li key={f.id}><label className="flex cursor-pointer items-start gap-2">
              <input type="checkbox" className="mt-0.5" checked={e.finding_ids.includes(f.id)} disabled={!editable || busy !== null} onChange={() => toggleFinding(f.id)} />
              <span><span className="font-mono text-fg-subtle">{f.id}</span> {f.text}</span>
            </label></li>))}</ul>}
      </div>
      <div>
        <label htmlFor={`n-${e.public_id}`} className="mb-1 block text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Analyst notes</label>
        <textarea id={`n-${e.public_id}`} rows={2} maxLength={2000} disabled={!editable} value={notes} onChange={(x) => setNotes(x.target.value)}
          className="w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-xs outline-none focus:border-accent disabled:opacity-60"
          placeholder="Why this matters, what you checked, what is still open…" />
        {editable && <Button size="sm" variant="secondary" className="mt-1" disabled={notes === e.analyst_notes} loading={busy === 'notes'}
          onClick={() => void send('notes', { notes })}>Save notes</Button>}
      </div>
      {error && <p className="text-red-300" role="alert">{error}</p>}
    </div>
  )
}

/** Short, numbered statements of what the analyst has established; evidence items link to them. */
export function FindingsManager({ ws, onUpdate }: { ws: InvestigationWorkspace; onUpdate: (w: InvestigationWorkspace) => void }) {
  const [text, setText] = useState('')
  const [editing, setEditing] = useState<{ id: string; text: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const run = async (fn: () => Promise<InvestigationWorkspace>, after?: () => void) => {
    setBusy(true)
    setError(null)
    try { onUpdate(await fn()); after?.() } catch (x) { setError(err(x, 'Could not save the finding.')) } finally { setBusy(false) }
  }
  const add = (ev: FormEvent) => { ev.preventDefault(); void run(() => api.addFinding(ws.public_id, text.trim()), () => setText('')) }
  const support = (id: string) => ws.evidence.filter((e) => !e.retracted_at && e.finding_ids.includes(id))
  return (
    <section aria-label="Findings" className="mb-4 rounded-md border border-line p-3">
      <h4 className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Findings</h4>
      <p className="mb-2 text-[11px] text-fg-muted">A finding is one fact you established, e.g. “j.smith logged in from 203.0.113.7 after 14 failures”. Link evidence to each finding; a finding with no evidence is still an assumption.</p>
      {ws.findings.length === 0 && <p className="mb-2 text-xs text-fg-subtle">No findings recorded yet.</p>}
      <ul className="mb-2 space-y-1.5">
        {ws.findings.map((f) => {
          const ev = support(f.id)
          return (
            <li key={f.id} className="rounded border border-line px-2 py-1.5 text-xs">
              {editing?.id === f.id ? (
                <form className="flex gap-2" onSubmit={(x) => { x.preventDefault(); void run(() => api.editFinding(ws.public_id, f.id, editing.text.trim()), () => setEditing(null)) }}>
                  <Input aria-label={`Edit finding ${f.id}`} value={editing.text} maxLength={300} onChange={(x) => setEditing({ id: f.id, text: x.target.value })} />
                  <Button type="submit" size="sm" disabled={editing.text.trim().length < 5} loading={busy}>Save</Button>
                  <Button size="sm" variant="ghost" onClick={() => setEditing(null)}>Cancel</Button>
                </form>
              ) : (
                <div className="flex items-start gap-2">
                  <span className="font-mono text-fg-subtle">{f.id}</span>
                  <span className="min-w-0 flex-1">{f.text}
                    <span className={cn('block text-[11px]', ev.length ? 'text-fg-muted' : 'text-amber-300')}>
                      {ev.length ? `Supported by ${ev.map((e) => e.public_id).join(', ')}` : 'No evidence linked yet'}
                    </span>
                  </span>
                  {ws.can_edit && <>
                    <button type="button" aria-label={`Edit ${f.id}`} className="text-fg-subtle hover:text-fg" onClick={() => setEditing({ id: f.id, text: f.text })}><Pencil className="size-3.5" aria-hidden /></button>
                    <button type="button" aria-label={`Delete ${f.id}`} className="text-fg-subtle hover:text-red-300" disabled={busy} onClick={() => void run(() => api.deleteFinding(ws.public_id, f.id))}><Trash2 className="size-3.5" aria-hidden /></button>
                  </>}
                </div>
              )}
            </li>
          )
        })}
      </ul>
      {ws.can_edit && ws.findings.length < 20 && (
        <form onSubmit={add} className="flex gap-2">
          <Input aria-label="New finding" value={text} maxLength={300} onChange={(x) => setText(x.target.value)} placeholder="State one fact you established…" />
          <Button type="submit" size="sm" variant="secondary" disabled={text.trim().length < 5} loading={busy}><Plus className="size-3.5" aria-hidden /> Add finding</Button>
        </form>
      )}
      {error && <p className="mt-1 text-xs text-red-300" role="alert">{error}</p>}
    </section>
  )
}

export type EvidenceFilter = 'all' | 'important' | EvidenceRelevance | 'unclassified' | 'retracted'

export function matchesFilter(e: EvidenceRecord, f: EvidenceFilter): boolean {
  if (f === 'all') return true
  if (f === 'retracted') return !!e.retracted_at
  if (e.retracted_at) return false
  if (f === 'important') return e.important
  if (f === 'unclassified') return !e.relevance
  return e.relevance === f
}

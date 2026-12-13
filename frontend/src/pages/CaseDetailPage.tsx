import { ArrowLeft, FilePlus2, Paperclip, X } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { AlertStatusBadge, PriorityBadge } from '../components/alerts/AlertBadges'
import { CaseStatusBadge, IncidentStatusBadge, Section, textareaClass } from '../components/cases/shared'
import { SeverityBadge } from '../components/soc/badges'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Field, Input, Select } from '../components/ui/Field'
import { MentorNote } from '../components/ui/MentorNote'
import { Modal } from '../components/ui/Modal'
import { Spinner } from '../components/ui/Spinner'
import { CASE_STATUS_LABEL } from '../config/cases'
import { EVIDENCE_TYPE_LABEL, VERDICT_HELP, VERDICT_LABEL } from '../config/investigation'
import { api } from '../lib/api'
import { cn } from '../lib/cn'
import { formatDateTime } from '../lib/format'
import type { CaseDetail, Verdict } from '../lib/types'

const ENTRY_LABEL: Record<string, string> = { created: 'Case opened', note: 'Note', status: 'Status', link: 'Linked', unlink: 'Removed', evidence: 'Evidence attached',
  assessment: 'Final assessment', report: 'Report', updated: 'Updated' }

export function CaseDetailPage() {
  const { caseId = '' } = useParams()
  const { user } = useAuth()
  const navigate = useNavigate()
  const [c, setC] = useState<CaseDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [closing, setClosing] = useState(false)
  const [unlink, setUnlink] = useState<{ kind: 'alert' | 'incident' | 'evidence'; id: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const load = useCallback(() => { api.case(caseId).then(setC, (e: Error) => setError(e.message)) }, [caseId])
  useEffect(load, [load])
  if (!user) return null
  if (error && !c) return <div className="mx-auto max-w-[1500px] px-6 py-6"><Callout tone="error" title="Case unavailable">{error}</Callout></div>
  if (!c) return <div className="flex justify-center p-16"><Spinner /></div>
  const run = async (fn: () => Promise<CaseDetail | void>) => {
    setBusy(true)
    setError(null)
    try { const r = await fn(); if (r) setC(r) } catch (e) { setError(e instanceof Error ? e.message : 'Action failed.') } finally { setBusy(false) }
  }
  const unlinkBtn = (kind: 'alert' | 'incident' | 'evidence', id: string) => c.can_edit && (
    <button type="button" onClick={() => setUnlink({ kind, id })} className="rounded p-0.5 text-fg-subtle hover:bg-surface-3 hover:text-fg" aria-label={`Remove ${id} from case`}><X className="size-3.5" aria-hidden /></button>
  )

  return (
    <div className="mx-auto max-w-[1500px] space-y-4 px-6 py-6">
      <Link to="/cases" className="inline-flex items-center gap-1 text-xs text-fg-muted hover:text-fg"><ArrowLeft className="size-3.5" aria-hidden /> Cases</Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2"><span className="font-mono text-sm text-fg-subtle">{c.public_id}</span><SeverityBadge severity={c.severity} /><CaseStatusBadge status={c.status} /></div>
          <h2 className="mt-1.5 text-xl font-semibold">{c.title}</h2>
          <p className="mt-1 text-xs text-fg-subtle">Opened {formatDateTime(c.created_at, user.timezone)} by {c.created_by?.full_name} · owner {c.owner?.full_name}
            {c.closed_at && <> · closed {formatDateTime(c.closed_at, user.timezone)} by {c.closed_by?.full_name}</>}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {c.can_edit && (
            <div className="w-44"><Select aria-label="Case status" value={c.status} onChange={(e) => run(() => api.editCase(c.public_id, { status: e.target.value as 'open' }))}>
              {(['open', 'in_progress', 'pending_review'] as const).map((s) => <option key={s} value={s}>{CASE_STATUS_LABEL[s]}</option>)}
            </Select></div>
          )}
          {c.can_edit && <Button variant="secondary" onClick={() => setClosing(true)}>Close case</Button>}
          {c.can_reopen && <Button variant="secondary" loading={busy} onClick={() => { const r = window.prompt('Reason for reopening?')?.trim(); if (r && r.length >= 5) void run(() => api.reopenCase(c.public_id, r)) }}>Reopen</Button>}
          {user.permissions.includes('reports:create') && (
            <Button variant="secondary" loading={busy} onClick={() => run(async () => { const r = await api.createReport({ case_id: c.public_id }); navigate(`/reports/${r.public_id}`) })}><FilePlus2 className="size-4" aria-hidden /> Write report</Button>
          )}
        </div>
      </div>
      {error && <Callout tone="error">{error}</Callout>}

      <div className="grid gap-4 xl:grid-cols-[1fr_420px]">
        <div className="space-y-4">
          <Section title="Description"><p className="whitespace-pre-wrap text-sm">{c.description}</p></Section>
          {c.final_assessment && (
            <Section title="Final assessment">
              <p className="text-sm font-medium">{c.final_verdict && VERDICT_LABEL[c.final_verdict]}</p>
              <p className="mt-1 whitespace-pre-wrap text-sm text-fg-muted">{c.final_assessment}</p>
            </Section>
          )}
          <Section title={`Related alerts and incidents (${c.alerts.length + c.incidents.length})`} actions={c.can_edit && <LinkButton c={c} onLinked={setC} />}>
            {c.alerts.length + c.incidents.length === 0 && <p className="text-xs text-fg-muted">Nothing linked yet. A case needs at least one alert or incident before it can be closed.</p>}
            <ul className="divide-y divide-line/60">
              {c.incidents.map((i) => (
                <li key={i.public_id} className="flex items-center gap-2 py-2 text-sm">
                  <span className="w-16 text-[11px] uppercase text-fg-subtle">Incident</span>
                  <Link to={`/incidents/${i.public_id}`} className="font-mono text-xs text-accent hover:underline">{i.public_id}</Link>
                  <span className="min-w-0 flex-1 truncate">{i.title}</span><IncidentStatusBadge status={i.status} />{unlinkBtn('incident', i.public_id)}
                </li>
              ))}
              {c.alerts.map((a) => (
                <li key={a.public_id} className="flex items-center gap-2 py-2 text-sm">
                  <span className="w-16 text-[11px] uppercase text-fg-subtle">Alert</span><PriorityBadge priority={a.priority} />
                  <Link to={`/alerts/${a.public_id}`} className="font-mono text-xs text-accent hover:underline">{a.public_id}</Link>
                  <span className="min-w-0 flex-1 truncate">{a.title}</span><AlertStatusBadge status={a.status} />{unlinkBtn('alert', a.public_id)}
                </li>
              ))}
            </ul>
            {c.investigations.length > 0 && (
              <div className="mt-3 border-t border-line pt-2 text-xs text-fg-muted">
                Investigations: {c.investigations.map((i) => (
                  <span key={i.public_id} className="mr-3"><Link to={`/investigations/${i.public_id}`} className="font-mono text-accent hover:underline">{i.public_id}</Link>
                    {' '}{i.analyst?.full_name}{i.verdict ? ` · ${VERDICT_LABEL[i.verdict]}` : ' · open'}</span>
                ))}
              </div>
            )}
          </Section>
          <Section title={`Evidence (${c.evidence.length})`}>
            {c.evidence.length === 0 && <p className="text-xs text-fg-muted">No evidence attached. Attach items collected in the linked investigations.</p>}
            <ul className="space-y-2">
              {c.evidence.map((e) => (
                <li key={e.public_id} className="flex items-start gap-2 rounded-md border border-line px-3 py-2 text-xs">
                  <div className="min-w-0 flex-1">
                    <div><span className="font-mono">{e.public_id}</span> <span className="text-fg-subtle">· {EVIDENCE_TYPE_LABEL[e.evidence_type]} · from {e.investigation}</span></div>
                    <div className="text-sm">{e.description}</div>
                    <div className="truncate font-mono text-[10.5px] text-fg-subtle">SHA-256 {e.sha256} · {e.collected_by?.full_name}, {formatDateTime(e.collected_at, user.timezone)}</div>
                  </div>
                  {unlinkBtn('evidence', e.public_id)}
                </li>
              ))}
            </ul>
            {c.can_edit && c.available_evidence.length > 0 && (
              <div className="mt-3 border-t border-line pt-3">
                <div className="mb-1 text-xs font-medium">Available from linked investigations</div>
                <ul className="space-y-1">
                  {c.available_evidence.map((e) => (
                    <li key={e.public_id} className="flex items-center gap-2 text-xs">
                      <button type="button" className="inline-flex items-center gap-1 text-accent hover:underline" onClick={() => run(() => api.linkCase(c.public_id, { evidence_ids: [e.public_id] }))}>
                        <Paperclip className="size-3" aria-hidden /> Attach</button>
                      <span className="font-mono">{e.public_id}</span><span className="truncate text-fg-muted">{e.description}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </Section>
        </div>
        <div className="space-y-4">
          <Section title="Case timeline">
            <ol className="max-h-[520px] space-y-3 overflow-auto">
              {c.entries.map((e, i) => (
                <li key={i} className={cn('border-l-2 pl-3 text-sm', e.kind === 'note' ? 'border-accent/60' : 'border-line')}>
                  <div className="text-[11px] text-fg-subtle">{formatDateTime(e.created_at, user.timezone)} · {e.actor?.full_name ?? 'system'} · {ENTRY_LABEL[e.kind] ?? e.kind}</div>
                  <p className="whitespace-pre-wrap text-xs">{e.text}</p>
                </li>
              ))}
            </ol>
            {c.status !== 'closed' && <NoteForm onSubmit={(t) => run(() => api.caseNote(c.public_id, t))} />}
          </Section>
          {c.reports.length > 0 && (
            <Section title="Reports">
              <ul className="space-y-1 text-sm">{c.reports.map((r) => (
                <li key={r.public_id}><Link to={`/reports/${r.public_id}`} className="font-mono text-xs text-accent hover:underline">{r.public_id}</Link> {r.status}{r.quality_score !== null && ` · quality ${r.quality_score}/100`}</li>
              ))}</ul>
            </Section>
          )}
          <MentorNote defaultLanguage={user.explanation_language}
            az="Case qeydləri faktlara əsaslanmalıdır: nə gördün, harada, nə vaxt və hansı sübuta əsasən. Case-i bağlamazdan əvvəl final assessment yaz: nəticə, əsas sübutlar və görülən tədbirlər. Hesabat bu qeydlərdən qurulacaq."
            en="Case notes should be factual: what you saw, where, when and based on which evidence. Before closing, write the final assessment: the conclusion, the key evidence and the actions taken. The report is built from these records." />
        </div>
      </div>

      <Modal open={closing} onClose={() => setClosing(false)} title={`Close ${c.public_id}`}>
        {closing && <CloseForm onCancel={() => setClosing(false)} onSubmit={(v, a) => run(async () => { const r = await api.closeCase(c.public_id, v, a); setClosing(false); return r })} />}
      </Modal>
      <Modal open={unlink !== null} onClose={() => setUnlink(null)} title={unlink ? `Remove ${unlink.id}` : ''}>
        {unlink && <ReasonForm label="Why is it not part of this case? (kept in the timeline)" action="Remove" onCancel={() => setUnlink(null)}
          onSubmit={(reason) => run(async () => { const r = await api.unlinkCase(c.public_id, unlink.kind, unlink.id, reason); setUnlink(null); return r })} />}
      </Modal>
    </div>
  )
}

function NoteForm({ onSubmit }: { onSubmit: (text: string) => Promise<void> }) {
  const [text, setText] = useState('')
  const submit = async (e: FormEvent) => { e.preventDefault(); await onSubmit(text.trim()); setText('') }
  return (
    <form onSubmit={(e) => void submit(e)} className="mt-4 space-y-2 border-t border-line pt-3">
      <textarea aria-label="Case note" rows={3} className={textareaClass} value={text} onChange={(e) => setText(e.target.value)} placeholder="Add a factual note…" />
      <Button type="submit" size="sm" disabled={text.trim().length < 5}>Add note</Button>
    </form>
  )
}

function ReasonForm({ label, action, onSubmit, onCancel }: { label: string; action: string; onSubmit: (r: string) => void; onCancel: () => void }) {
  const [reason, setReason] = useState('')
  return (
    <form onSubmit={(e) => { e.preventDefault(); onSubmit(reason.trim()) }} className="space-y-3">
      <Field label={label} htmlFor="reason"><Input id="reason" value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
      <div className="flex justify-end gap-2"><Button variant="ghost" onClick={onCancel}>Cancel</Button><Button type="submit" disabled={reason.trim().length < 5}>{action}</Button></div>
    </form>
  )
}

function CloseForm({ onSubmit, onCancel }: { onSubmit: (v: Verdict, a: string) => void; onCancel: () => void }) {
  const [verdict, setVerdict] = useState<Verdict | ''>('')
  const [assessment, setAssessment] = useState('')
  return (
    <form onSubmit={(e) => { e.preventDefault(); if (verdict) onSubmit(verdict, assessment.trim()) }} className="space-y-3">
      <Field label="Final verdict" htmlFor="case-verdict" hint={verdict ? VERDICT_HELP[verdict] : undefined}>
        <Select id="case-verdict" value={verdict} onChange={(e) => setVerdict(e.target.value as Verdict)}><option value="">Choose…</option>
          {(Object.keys(VERDICT_LABEL) as Verdict[]).map((v) => <option key={v} value={v}>{VERDICT_LABEL[v]}</option>)}</Select>
      </Field>
      <Field label="Final assessment" htmlFor="case-assessment" hint={`Conclusion, key evidence and actions taken (at least 50 characters; ${assessment.trim().length} now).`}>
        <textarea id="case-assessment" rows={6} className={textareaClass} value={assessment} onChange={(e) => setAssessment(e.target.value)} />
      </Field>
      <div className="flex justify-end gap-2"><Button variant="ghost" onClick={onCancel}>Cancel</Button><Button type="submit" disabled={!verdict || assessment.trim().length < 50}>Close case</Button></div>
    </form>
  )
}

function LinkButton({ c, onLinked }: { c: CaseDetail; onLinked: (c: CaseDetail) => void }) {
  const [open, setOpen] = useState(false)
  const [q, setQ] = useState('')
  const [options, setOptions] = useState<Awaited<ReturnType<typeof api.caseLinkOptions>> | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    if (!open) return
    const t = window.setTimeout(() => api.caseLinkOptions(q.trim()).then(setOptions, () => setOptions(null)), 200)
    return () => window.clearTimeout(t)
  }, [open, q])
  const linked = new Set([...c.alerts.map((a) => a.public_id), ...c.incidents.map((i) => i.public_id)])
  const link = async (body: { alert_ids?: string[]; incident_ids?: string[] }) => {
    try { onLinked(await api.linkCase(c.public_id, body)) } catch (x) { setError(x instanceof Error ? x.message : 'Could not link.') }
  }
  return (
    <>
      <Button size="sm" variant="ghost" onClick={() => setOpen(true)}>Link…</Button>
      <Modal open={open} onClose={() => setOpen(false)} title="Link alerts or incidents">
        <Input aria-label="Search alerts and incidents to link" placeholder="Search by title or ID" value={q} onChange={(e) => setQ(e.target.value)} />
        {error && <p className="mt-2 text-xs text-red-300">{error}</p>}
        <ul className="mt-2 max-h-80 overflow-auto text-xs">
          {options?.incidents.filter((i) => !linked.has(i.public_id)).map((i) => (
            <li key={i.public_id} className="flex items-center gap-2 py-1"><Button size="sm" variant="ghost" onClick={() => void link({ incident_ids: [i.public_id] })}>Link</Button>
              <span className="font-mono">{i.public_id}</span><span className="truncate">{i.title}</span></li>
          ))}
          {options?.alerts.filter((a) => !linked.has(a.public_id)).map((a) => (
            <li key={a.public_id} className="flex items-center gap-2 py-1"><Button size="sm" variant="ghost" onClick={() => void link({ alert_ids: [a.public_id] })}>Link</Button>
              <span className="font-mono">{a.public_id}</span><span className="truncate">{a.title}</span></li>
          ))}
        </ul>
      </Modal>
    </>
  )
}

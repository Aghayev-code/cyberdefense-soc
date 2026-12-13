import { ArrowLeft, Check, Download, Lock, X } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { textareaClass } from '../components/cases/shared'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { MentorNote } from '../components/ui/MentorNote'
import { Modal } from '../components/ui/Modal'
import { Spinner } from '../components/ui/Spinner'
import { EVIDENCE_TYPE_LABEL, VERDICT_LABEL } from '../config/investigation'
import { api } from '../lib/api'
import { cn } from '../lib/cn'
import { formatDateTime } from '../lib/format'
import type { ReportDetail, ReportFacts } from '../lib/types'

export function ReportEditorPage() {
  const { reportId = '' } = useParams()
  const { user } = useAuth()
  const [rep, setRep] = useState<ReportDetail | null>(null)
  const [draft, setDraft] = useState<Record<string, string>>({})
  const [state, setState] = useState<'idle' | 'dirty' | 'saving' | 'saved' | 'error'>('idle')
  const [error, setError] = useState<string | null>(null)
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const timer = useRef<number | undefined>(undefined)
  const pending = useRef<Record<string, string>>({})

  const load = useCallback(() => {
    api.report(reportId).then((r) => { setRep(r); setDraft(r.sections) }, (e: Error) => setError(e.message))
  }, [reportId])
  useEffect(load, [load])
  useEffect(() => () => window.clearTimeout(timer.current), [])

  const flush = async () => {
    const body = pending.current
    if (!Object.keys(body).length) return
    pending.current = {}
    setState('saving')
    try { const r = await api.updateReport(reportId, { sections: body }); setRep(r); setState('saved') } catch (e) { setState('error'); setError(e instanceof Error ? e.message : 'Save failed.') }
  }
  const change = (key: string, value: string) => {
    setDraft((d) => ({ ...d, [key]: value }))
    pending.current = { ...pending.current, [key]: value }
    setState('dirty')
    window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => void flush(), 1200)
  }

  if (!user) return null
  if (error && !rep) return <div className="mx-auto max-w-[1500px] px-6 py-6"><Callout tone="error" title="Report unavailable">{error}</Callout></div>
  if (!rep) return <div className="flex justify-center p-16"><Spinner /></div>
  const f = rep.facts
  const finalize = async () => {
    setBusy(true)
    setError(null)
    try { window.clearTimeout(timer.current); await flush(); setRep(await api.finalizeReport(rep.public_id)); setConfirm(false) } catch (e) { setError(e instanceof Error ? e.message : 'Could not finalize.'); setConfirm(false) } finally { setBusy(false) }
  }

  return (
    <div className="mx-auto max-w-[1500px] space-y-4 px-6 py-6">
      <Link to="/reports" className="inline-flex items-center gap-1 text-xs text-fg-muted hover:text-fg"><ArrowLeft className="size-3.5" aria-hidden /> Reports</Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2"><span className="font-mono text-sm text-fg-subtle">{rep.public_id}</span>
            <span className={cn('rounded border px-1.5 py-0.5 text-[11px]', rep.status === 'final' ? 'border-emerald-700/60 text-emerald-300' : 'border-amber-700/60 text-amber-300')}>{rep.status === 'final' ? 'Final' : 'Draft'}</span></div>
          <h2 className="mt-1.5 text-xl font-semibold">{rep.title}</h2>
          <p className="mt-1 text-xs text-fg-subtle">For {rep.source.kind} <Link to={`/${rep.source.kind === 'case' ? 'cases' : 'incidents'}/${rep.source.public_id}`} className="font-mono text-accent hover:underline">{rep.source.public_id}</Link> · by {rep.author?.full_name}
            {rep.finalized_at && <> · finalized {formatDateTime(rep.finalized_at, user.timezone)}</>}</p>
        </div>
        <div className="flex items-center gap-2">
          {rep.can_edit && <span className="text-xs text-fg-subtle" aria-live="polite">{state === 'saving' ? 'Saving…' : state === 'dirty' ? 'Unsaved changes' : state === 'saved' ? 'Saved' : state === 'error' ? 'Save failed' : ''}</span>}
          <a href={api.reportPdfUrl(rep.public_id)} className="inline-flex h-9 items-center gap-1.5 rounded-md border border-line-strong px-3 text-sm hover:bg-surface-2"><Download className="size-4" aria-hidden /> {rep.status === 'final' ? 'Download PDF' : 'Preview PDF'}</a>
          {rep.can_edit && <Button onClick={() => setConfirm(true)}><Lock className="size-4" aria-hidden /> Finalize</Button>}
        </div>
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {rep.pdf_sha256 && <p className="font-mono text-[11px] text-fg-subtle">PDF SHA-256 recorded at finalization: {rep.pdf_sha256}</p>}

      <div className="grid gap-5 xl:grid-cols-[1fr_340px]">
        <div className="space-y-4">
          {rep.section_meta.map((m, i) => (
            <section key={m.key} id={m.key} className="rounded-lg border border-line bg-surface">
              <header className="flex items-baseline justify-between gap-2 border-b border-line px-5 py-2.5">
                <h3 className="text-sm font-semibold"><span className="mr-2 font-mono text-xs text-fg-subtle">{String(i + 1).padStart(2, '0')}</span>{m.title}</h3>
                <span className="text-[11px] text-fg-subtle">{m.kind === 'narrative' ? 'Written by you' : 'From the records'}</span>
              </header>
              <div className="space-y-3 px-5 py-4">
                {m.kind === 'narrative' && (rep.can_edit ? (
                  <div>
                    <textarea aria-label={m.title} rows={m.key === 'analysis' ? 8 : 4} className={textareaClass} value={draft[m.key] ?? ''} placeholder={m.guidance ?? ''} onChange={(e) => change(m.key, e.target.value)} />
                    <p className="mt-1 text-[11px] text-fg-subtle">{(draft[m.key] ?? '').trim().length} / {m.min_length}+ characters{m.key === 'recommended_actions' && ' · one action per line'}</p>
                  </div>
                ) : <p className="whitespace-pre-wrap text-sm">{rep.sections[m.key] || <span className="text-fg-subtle">Not written.</span>}</p>)}
                <Facts k={m.key} f={f} timeZone={user.timezone} />
              </div>
            </section>
          ))}
        </div>
        <aside className="space-y-4">
          <div className="sticky top-20 space-y-4">
            <div className="rounded-lg border border-line bg-surface p-4">
              <div className="flex items-baseline justify-between"><h3 className="text-sm font-semibold">Report quality</h3><span className="font-mono text-2xl">{rep.quality.score}<span className="text-sm text-fg-subtle">/{rep.quality.max}</span></span></div>
              <ul className="mt-3 space-y-1.5">
                {rep.quality.checks.map((c) => (
                  <li key={c.id} className="flex items-start gap-2 text-xs">
                    {c.ok ? <Check className="mt-0.5 size-3.5 shrink-0 text-emerald-300" aria-label="met" /> : <X className="mt-0.5 size-3.5 shrink-0 text-fg-subtle" aria-label="not met" />}
                    <span className={c.ok ? '' : 'text-fg-muted'}>{c.label}</span><span className="ml-auto font-mono text-fg-subtle">{c.points}/{c.max}</span>
                  </li>
                ))}
              </ul>
            </div>
            {rep.can_edit && f.suggested_actions.length > 0 && (
              <div className="rounded-lg border border-line bg-surface p-4 text-xs">
                <h4 className="mb-1 font-semibold">Playbook prompts</h4>
                <ul className="list-disc space-y-0.5 pl-4 text-fg-muted">{f.suggested_actions.map((s) => <li key={s}>{s}</li>)}</ul>
              </div>
            )}
            <MentorNote defaultLanguage={user.explanation_language}
              az="Yaxşı hesabat qısa executive summary ilə başlayır: rəhbərlik üçün nə baş verdi, nə qədər ciddidir, indi vəziyyət necədir. Analysis bölməsində hər iddianı sübut ID-si (EVD-…) ilə əsaslandır. Tövsiyələr konkret olsun: kim, nəyi edəcək."
              en="A good report opens with a short executive summary for management: what happened, how serious it is, and the current status. In the analysis, back every claim with an evidence ID (EVD-…). Keep recommendations concrete: who does what." />
          </div>
        </aside>
      </div>
      <Modal open={confirm} onClose={() => setConfirm(false)} title="Finalize report?">
        <p className="text-sm text-fg-muted">The facts are frozen, the PDF hash is recorded, and the report can no longer be edited. Current quality score: {rep.quality.score}/100.</p>
        <div className="mt-4 flex justify-end gap-2"><Button variant="ghost" onClick={() => setConfirm(false)}>Keep editing</Button><Button loading={busy} onClick={() => void finalize()}>Finalize</Button></div>
      </Modal>
    </div>
  )
}

function Table({ head, rows, mono = [] }: { head: string[]; rows: (string | number | null)[][]; mono?: number[] }) {
  if (!rows.length) return <p className="text-xs text-fg-subtle">No records.</p>
  return (
    <div className="overflow-x-auto rounded-md border border-line">
      <table className="w-full text-xs">
        <thead><tr className="border-b border-line bg-surface-2 text-left text-[10.5px] uppercase tracking-wider text-fg-subtle">{head.map((h) => <th key={h} className="px-3 py-1.5 font-medium">{h}</th>)}</tr></thead>
        <tbody>{rows.map((r, i) => <tr key={i} className="border-b border-line/50 align-top">{r.map((c, j) => <td key={j} className={cn('px-3 py-1.5', mono.includes(j) && 'font-mono')}>{c ?? '–'}</td>)}</tr>)}</tbody>
      </table>
    </div>
  )
}

function Facts({ k, f, timeZone }: { k: string; f: ReportFacts; timeZone: string }) {
  const t = (iso: string | null) => formatDateTime(iso, timeZone)
  switch (k) {
    case 'incident_overview':
      return <Table head={['Record', 'Owner', 'Alerts', 'Incidents', 'Hosts', 'Accounts']} mono={[0]}
        rows={[[f.source.public_id, f.source.owner, f.alerts.map((a) => a.public_id).join(', '), f.incidents.map((i) => i.public_id).join(', '),
          f.assets.map((a) => a.hostname).join(', '), f.identities.map((i) => i.username).join(', ')]]} />
    case 'detection_details':
      return <Table head={['Alert', 'Rule', 'Severity', 'Priority', 'Window', 'Entities']} mono={[0]}
        rows={f.alerts.map((a) => [a.public_id, `${a.rule_id} ${a.rule_title}`, a.severity, a.priority, `${t(a.first_event_at)} → ${t(a.last_event_at)}`, a.entities.join(', ')])} />
    case 'investigation_timeline':
      return <Table head={['Time', 'Source', 'Activity']} rows={f.timeline.map((e) => [t(e.at), e.source, e.text])} />
    case 'evidence':
      return <Table head={['ID', 'Type', 'Description', 'Collected', 'SHA-256']} mono={[0, 4]}
        rows={f.evidence.map((e) => [e.public_id, EVIDENCE_TYPE_LABEL[e.type], e.description, `${t(e.collected_at)} · ${e.collected_by ?? ''}`, `${e.sha256.slice(0, 16)}…`])} />
    case 'mitre_mapping':
      return <Table head={['Technique', 'Name', 'Tactic', 'Basis']} mono={[0]} rows={f.techniques.map((x) => [x.id, x.name, x.tactics.join(', '), x.basis])} />
    case 'impact_assessment':
      return <Table head={['Host', 'Criticality', 'Function']} mono={[0]} rows={f.assets.map((a) => [a.hostname, a.criticality, a.function])} />
    case 'final_verdict':
      return <Table head={['Investigation', 'Analyst', 'Verdict', 'Escalated']} mono={[0]}
        rows={f.investigations.map((i) => [i.public_id, i.analyst, VERDICT_LABEL[i.verdict], i.escalated ? 'yes' : 'no'])} />
    default:
      return null
  }
}

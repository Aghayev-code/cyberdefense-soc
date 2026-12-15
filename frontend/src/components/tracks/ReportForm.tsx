import { CheckCircle2, Circle, FileText, Lock } from 'lucide-react'
import { useState } from 'react'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { api } from '../../lib/api'
import { cn } from '../../lib/cn'
import type { ReportResult, ReportReveal, ReportView } from '../../lib/types'

const MAX = 6000

function Reveal({ r }: { r: ReportReveal }) {
  if (!r.model_report?.length) return null
  return (
    <section className="rounded-lg border border-violet-900/60 bg-violet-950/20 p-4" lang="az" aria-label="Mentor model report">
      <p className="text-[11px] font-semibold uppercase tracking-wide text-violet-300">Mentorun nümunə hesabatı — öz hesabatınızla müqayisə edin</p>
      <dl className="mt-2 space-y-2">
        {r.model_report.map((s) => (
          <div key={s.key}>
            <dt className="text-xs font-semibold" lang="en">{s.title}</dt>
            <dd className="whitespace-pre-wrap text-[13px] text-fg-muted">{s.text}</dd>
          </div>
        ))}
      </dl>
      {!!r.not_iocs?.length && (
        <div className="mt-3">
          <p className="text-xs font-semibold">IOC olmayanlar</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5 text-[13px] text-fg-muted">
            {r.not_iocs.map((x) => <li key={x.value}><code className="font-mono">{x.value}</code> — {x.why}</li>)}
          </ul>
        </div>
      )}
    </section>
  )
}

function Rubric({ r }: { r: Omit<ReportResult, 'submissions'> }) {
  return (
    <section className="rounded-lg border border-line bg-surface p-4" aria-label="Rubric result">
      <Callout tone={r.passed ? 'success' : 'warning'} title={`Score ${r.score} / 100 (pass mark ${r.pass_mark})`}>
        <span lang="az">{r.passed
          ? 'Hesabat keçdi. Capstone tamamlandı.'
          : 'Hələ keçməyib. Aşağıdakı qeydlərə görə hesabatı tamamlayıb yenidən göndərin.'}</span>
      </Callout>
      <ul className="mt-3 divide-y divide-line rounded-md border border-line">
        {r.sections.map((s) => (
          <li key={s.key} className="px-3 py-2">
            <div className="flex items-center justify-between gap-2 text-sm">
              <span className="flex items-center gap-2">
                {s.points === s.max ? <CheckCircle2 className="size-4 text-emerald-400" aria-hidden /> : <Circle className="size-4 text-fg-subtle" aria-hidden />}
                {s.title}
              </span>
              <span className="font-mono text-xs tabular-nums text-fg-muted">{s.points}/{s.max}</span>
            </div>
            {s.notes.length > 0 && (
              <ul className="mt-1 list-disc space-y-0.5 pl-8 text-xs text-fg-muted" lang="az">{s.notes.map((n) => <li key={n}>{n}</li>)}</ul>
            )}
          </li>
        ))}
      </ul>
    </section>
  )
}

/** The ten-section capstone incident report: drafts are saved, submissions are graded on the server by a rubric. */
export function ReportForm({ track, moduleKey, report, reload }: {
  track: string; moduleKey: string; report: ReportView; reload: () => Promise<void>
}) {
  const [sections, setSections] = useState<Record<string, string>>(report.draft)
  const [saved, setSaved] = useState<string | null>(null)
  const [result, setResult] = useState<ReportResult | null>(null)
  const [busy, setBusy] = useState<'save' | 'submit' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const total = Object.values(sections).reduce((a, v) => a + v.trim().length, 0)
  const last = result ?? report.last
  const reveal: ReportReveal = result ?? report

  const save = async () => {
    setBusy('save'); setError(null)
    try { await api.reportSave(track, moduleKey, sections); setSaved('Qaralama saxlanıldı.') } catch (e) { setError((e as Error).message) } finally { setBusy(null) }
  }
  const submit = async () => {
    setBusy('submit'); setError(null); setSaved(null)
    try {
      const r = await api.reportSubmit(track, moduleKey, sections)
      setResult(r)
      await reload()
    } catch (e) { setError((e as Error).message) } finally { setBusy(null) }
  }

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-line bg-surface px-5 py-3" lang="az">
        <h3 className="flex items-center gap-1.5 text-sm font-semibold"><FileText className="size-4" aria-hidden /> <span lang="en">Incident report</span></h3>
        <p className="mt-0.5 text-xs text-fg-subtle">
          Araşdırmanızın nəticələrini peşəkar SOC hesabatı kimi yazın. Hesabat serverdə avtomatik rubrika ilə yoxlanılır: faktları və
          strukturu (IOC-lər, MITRE texnikaları, zaman xətti, severity, hökm, tövsiyələr) yoxlayır, yazı üslubunu yox — bu insan və ya
          süni intellekt rəyi deyil. Keçid balı {report.form.pass_mark}/100. Mentorun nümunə hesabatı keçdikdən (və ya 3 göndərişdən)
          sonra açılır. IOC-ləri defang edilmiş formada da yaza bilərsiniz (example[.]com, hxxp://).
        </p>
        {report.submissions > 0 && (
          <p className="mt-1 text-xs text-fg-muted" lang="en">Submitted {report.submissions} time(s) · best score {report.best_score ?? '—'}</p>
        )}
      </div>

      {!report.open && (
        <Callout tone="info"><span className="inline-flex items-center gap-1.5" lang="az"><Lock className="size-3.5" aria-hidden /> Hesabatı göndərmək SOC ssenarisi keçildikdən sonra mümkündür. Qaralamanı indidən yaza və saxlaya bilərsiniz.</span></Callout>
      )}

      <form className="space-y-3 rounded-lg border border-line bg-surface p-5" onSubmit={(e) => { e.preventDefault(); void submit() }} aria-label="Incident report form">
        {report.form.sections.map((s, i) => (
          <div key={s.key}>
            <label htmlFor={`rep-${s.key}`} className="text-sm font-medium"><span className="font-mono text-fg-subtle">{i + 1}.</span> {s.title}</label>
            <p className="text-xs text-fg-subtle" lang="az">{s.hint}{s.key === 'actions' && ` Ən azı ${report.form.min_actions} addım.`}</p>
            <textarea id={`rep-${s.key}`} value={sections[s.key] ?? ''} maxLength={MAX} spellCheck={false}
              rows={['timeline', 'iocs', 'actions', 'findings'].includes(s.key) ? 6 : 3}
              onChange={(e) => { setSaved(null); setSections((v) => ({ ...v, [s.key]: e.target.value })) }}
              className={cn('mt-1 w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-sm outline-none focus:border-accent',
                ['timeline', 'iocs', 'mitre'].includes(s.key) && 'font-mono text-[13px]')} />
          </div>
        ))}
        {error && <Callout tone="error">{error}</Callout>}
        {saved && <p className="text-xs text-emerald-300" lang="az">{saved}</p>}
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" onClick={save} loading={busy === 'save'}>Save draft</Button>
          <Button type="submit" loading={busy === 'submit'} disabled={!report.open || total < 200}>Submit report</Button>
          {report.open && total < 200 && <span className="text-xs text-fg-subtle" lang="az">Göndərmək üçün hesabatı yazın ({total}/200 simvol).</span>}
        </div>
      </form>

      {last && <Rubric r={last} />}
      <Reveal r={reveal} />
    </div>
  )
}

import { CheckCircle2, Laptop, Wrench } from 'lucide-react'
import { useState } from 'react'
import { Badge } from '../ui/Badge'
import { Button } from '../ui/Button'
import type { ExtTask } from '../../lib/types'

const STEP: Record<ExtTask['steps'][number]['kind'], string> = {
  do: 'Addım', cmd: 'Əmr', look: 'Baxın', check: 'Yoxlayın', site: 'Real mühitdə',
}

function ExtCard({ t, done, onToggle }: { t: ExtTask; done: boolean; onToggle: (v: boolean) => Promise<void> }) {
  const [busy, setBusy] = useState(false)
  const [ticked, setTicked] = useState<boolean[]>(() => t.checklist.map(() => done))
  const ready = ticked.every(Boolean)
  return (
    <section className="rounded-lg border border-line bg-surface p-4" aria-label={`Real tool task: ${t.title}`} lang="az">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="flex items-center gap-1.5 text-sm font-semibold"><Laptop className="size-4 text-sky-300" aria-hidden /> <span lang="en">{t.tool}</span> · {t.title}</h4>
        <div className="flex gap-1">
          {t.required ? <Badge tone="accent">Sertifikat üçün tələb olunur</Badge> : <Badge>İstəyə bağlı</Badge>}
          {done && <Badge tone="success"><CheckCircle2 className="size-3" aria-hidden /> Done</Badge>}
        </div>
      </div>
      {t.setup.length > 0 && (
        <div className="mt-2">
          <p className="text-[11px] font-semibold uppercase tracking-wide text-fg-subtle">Hazırlıq</p>
          <ol className="mt-1 list-decimal space-y-0.5 pl-5 text-[13px] text-fg-muted">{t.setup.map((x, i) => <li key={i}>{x}</li>)}</ol>
        </div>
      )}
      <p className="mt-3 text-[11px] font-semibold uppercase tracking-wide text-fg-subtle">Addımlar</p>
      <ol className="mt-1 space-y-1.5 text-[13px]">
        {t.steps.map((st, i) => (
          <li key={i} className="flex gap-2">
            <span className="w-6 shrink-0 text-right font-mono text-fg-subtle">{i + 1}.</span>
            <span className="w-24 shrink-0 text-[11px] uppercase tracking-wide text-fg-subtle">{STEP[st.kind]}</span>
            {st.kind === 'cmd'
              ? <code className="min-w-0 overflow-x-auto rounded bg-[#050b14] px-1.5 py-0.5 font-mono text-[12px] text-emerald-200">{st.text}</code>
              : <span className="text-fg-muted">{st.text}</span>}
          </li>
        ))}
      </ol>
      <p className="mt-2 text-[13px] text-fg-muted"><span className="font-medium text-fg">Gözlənilən nəticə:</span> {t.expected}</p>
      {t.note && <p className="mt-1 text-xs text-fg-subtle">{t.note}</p>}
      <fieldset className="mt-3">
        <legend className="text-[11px] font-semibold uppercase tracking-wide text-fg-subtle">Yoxlama siyahısı</legend>
        <ul className="mt-1 space-y-1">
          {t.checklist.map((c, i) => (
            <li key={i}>
              <label className="flex items-start gap-2 text-[13px] text-fg-muted">
                <input type="checkbox" className="mt-0.5 accent-sky-500" checked={ticked[i]} disabled={done}
                  onChange={(e) => setTicked((v) => v.map((x, j) => (j === i ? e.target.checked : x)))} />
                {c}
              </label>
            </li>
          ))}
        </ul>
      </fieldset>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <Button variant={done ? 'secondary' : 'primary'} loading={busy} disabled={!done && !ready}
          onClick={async () => { setBusy(true); try { await onToggle(!done) } finally { setBusy(false) } }}>
          <span lang="en">{done ? 'Mark as not done' : 'I completed this task'}</span>
        </Button>
        <span className="text-[11px] text-fg-subtle">Özünüz qeyd edirsiniz; qiymətləndirilmir və XP vermir.{!done && !ready && ' Əvvəlcə yoxlama siyahısını tamamlayın.'}</span>
      </div>
    </section>
  )
}

/** Real-tool tasks of a module: done on the analyst's own computer, self-reported, never XP. */
export function ExtTasks({ tasks, done, onToggle }: { tasks: ExtTask[]; done: string[]; onToggle: (id: string, v: boolean) => Promise<void> }) {
  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-line bg-surface px-5 py-3" lang="az">
        <h3 className="flex items-center gap-1.5 text-sm font-semibold"><Wrench className="size-4" aria-hidden /> Real alət tapşırıqları</h3>
        <p className="mt-0.5 text-xs text-fg-subtle">
          Bu tapşırıqları öz kompüterinizdə, yalnız öz sisteminizdə və ya verilən sintetik nümunə fayllarla edin. Bitirəndə özünüz qeyd
          edirsiniz: XP vermir, amma tələb olunanlar trek sertifikatı üçün lazımdır. {done.length} / {tasks.length} qeyd olunub.
        </p>
      </div>
      {tasks.map((t) => <ExtCard key={t.id} t={t} done={done.includes(t.id)} onToggle={(v) => onToggle(t.id, v)} />)}
    </div>
  )
}

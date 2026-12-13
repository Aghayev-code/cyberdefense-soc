import { ExternalLink } from 'lucide-react'
import type { ExplanationLanguage, MitreTechnique } from '../../lib/types'
import { MentorNote } from '../ui/MentorNote'

/** Defensive ATT&CK reference: what the technique looks like in logs and how to investigate it. */
export function TechniqueCard({ t, language, children }: { t: MitreTechnique; language: ExplanationLanguage; children?: React.ReactNode }) {
  return (
    <article className="rounded-lg border border-line bg-surface-2/40">
      <header className="flex flex-wrap items-start justify-between gap-2 border-b border-line px-4 py-2.5">
        <div>
          <h4 className="text-sm font-semibold">
            <span className="mr-2 font-mono text-accent">{t.id}</span>
            {t.name}
          </h4>
          <p className="mt-0.5 text-[11px] text-fg-subtle">
            Tactic: {t.tactics.map((x) => `${x.name} (${x.id})`).join(', ')}
          </p>
        </div>
        <a href={t.url} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-[11px] text-fg-muted hover:text-fg">
          attack.mitre.org <ExternalLink className="size-3" aria-hidden />
        </a>
      </header>
      <div className="grid gap-3 px-4 py-3 text-xs md:grid-cols-2">
        <div>
          <p className="text-fg-muted">{t.description}</p>
          <h5 className="mt-2 text-[10.5px] font-medium uppercase tracking-wider text-fg-subtle">What it looks like in logs</h5>
          <ul className="mt-1 list-disc space-y-0.5 pl-4 text-fg-muted">{t.log_evidence.map((x) => <li key={x}>{x}</li>)}</ul>
        </div>
        <div>
          <h5 className="text-[10.5px] font-medium uppercase tracking-wider text-fg-subtle">Investigation recommendations</h5>
          <ul className="mt-1 list-disc space-y-0.5 pl-4 text-fg-muted">{t.investigation.map((x) => <li key={x}>{x}</li>)}</ul>
        </div>
      </div>
      {children}
      <div className="px-4 pb-3">
        <MentorNote defaultLanguage={language} title={`Michael Carter · ${t.id}`} en={<p>{t.description}</p>} az={<p>{t.az}</p>} />
      </div>
    </article>
  )
}

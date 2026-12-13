import { Link } from 'react-router-dom'
import { cn } from '../../lib/cn'
import { formatDateTime } from '../../lib/format'
import type { ExplanationLanguage, SkillCategory, SkillEvaluation } from '../../lib/types'

export const SKILL_ORDER: SkillCategory[] = ['evidence_collection', 'log_analysis', 'correlation', 'timeline', 'decision_making', 'classification', 'reasoning']
const QUALITY = { best: ['Best step', 'text-emerald-300'], acceptable: ['Acceptable', 'text-amber-300'], poor: ['Poor step', 'text-rose-300'] } as const

function tone(score: number) {
  return score >= 75 ? 'bg-emerald-400' : score >= 60 ? 'bg-sky-400' : score >= 40 ? 'bg-amber-400' : 'bg-rose-400'
}

export function SkillsView({ skills, quality, language, timeZone }: { skills: SkillEvaluation; quality: number | null | undefined; language: ExplanationLanguage; timeZone: string }) {
  const other: ExplanationLanguage = language === 'az' ? 'en' : 'az'
  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-line bg-surface p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-fg-subtle">Skill breakdown</h4>
          <p className="text-xs text-fg-muted">
            Skills average <span className="font-mono text-fg">{skills.overall ?? '–'}</span>/100
            {quality != null && <> · quality score for XP <span className="font-mono text-fg">{quality}</span>/100</>}
          </p>
        </div>
        <ul className="mt-3 space-y-3">
          {SKILL_ORDER.map((k) => {
            const c = skills.categories[k]
            return (
              <li key={k}>
                <div className="flex justify-between gap-2 text-xs">
                  <span><span className="font-medium text-fg">{c.label.en}</span> <span className="text-fg-subtle">· {c.label.az}</span></span>
                  <span className="font-mono">{c.score ?? 'not graded'}{c.score !== null && ' / 100'}</span>
                </div>
                <div className="mt-1 h-1.5 rounded bg-surface-3" role="meter" aria-label={c.label.en} aria-valuemin={0} aria-valuemax={100} aria-valuenow={c.score ?? 0}>
                  {c.score !== null && <div className={cn('h-1.5 rounded', tone(c.score))} style={{ width: `${c.score}%` }} />}
                </div>
                <p className="mt-1 text-[11px] text-fg-muted">{c.explanation[language]}</p>
                <p className="text-[11px] text-fg-subtle">{c.explanation[other]}</p>
              </li>
            )
          })}
        </ul>
        <p className="mt-3 text-[11px] text-fg-subtle">{skills.note[language]}</p>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-line bg-surface p-4">
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-fg-subtle">Your decisions</h4>
          <ol className="space-y-2 text-xs">
            {skills.decisions.map((d) => (
              <li key={d.id}>
                <p className="font-medium">{d.prompt}</p>
                {d.choice
                  ? <p className="text-fg-muted">You chose: {d.choice} <span className={QUALITY[d.quality!][1]}>· {QUALITY[d.quality!][0]}</span> · {d.points}/2{d.hint_used && ' · hint used'}</p>
                  : <p className="text-amber-300">Not answered.</p>}
                {d.quality !== 'best' && <p className="text-fg-subtle">Best step: {d.best_option}</p>}
              </li>
            ))}
          </ol>
        </div>
        <div className="rounded-lg border border-line bg-surface p-4">
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-fg-subtle">Evidence you missed</h4>
          {skills.missed_evidence.length === 0
            ? <p className="text-xs text-fg-muted">You collected every event of the activity.</p>
            : <ul className="space-y-1 text-xs">{skills.missed_evidence.map((m) => (
              <li key={m.event_id}><span className="font-mono text-fg-subtle">{formatDateTime(m.timestamp, timeZone)}</span> <span className="font-mono">{m.event_id}</span>{m.in_alert && <span className="text-fg-subtle"> (in the alert)</span>} · <span className="text-fg-muted">{m.summary}</span></li>))}
            </ul>}
          <h4 className="mb-2 mt-4 text-xs font-semibold uppercase tracking-wider text-fg-subtle">Unnecessary or wrong steps</h4>
          {skills.unnecessary_steps.length === 0
            ? <p className="text-xs text-fg-muted">None.</p>
            : <ul className="list-disc space-y-1 pl-5 text-xs text-fg-muted">{skills.unnecessary_steps.map((u, i) => <li key={i}>{u[language]}</li>)}</ul>}
        </div>
      </div>

      {skills.recommended_topics.length > 0 && (
        <div className="rounded-lg border border-line bg-surface p-4">
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-fg-subtle">Recommended learning</h4>
          <ul className="flex flex-wrap gap-2 text-xs">
            {skills.recommended_topics.map((t) => (
              <li key={t.key}><Link to={`/learning/topics/${t.key}`} className="inline-block rounded border border-line px-2.5 py-1 text-accent hover:border-accent">
                {t.title} <span className="text-fg-subtle">· for {skills.categories[t.because].label.en.toLowerCase()}</span></Link></li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

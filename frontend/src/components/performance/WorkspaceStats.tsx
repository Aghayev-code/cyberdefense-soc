import { Link } from 'react-router-dom'
import type { ExplanationLanguage, WorkspaceStats as Stats } from '../../lib/types'
import { formatDateTime } from '../../lib/format'
import { SKILL_ORDER } from '../investigation/SkillsView'
import { Card } from '../ui/Card'
import { EmptyState } from '../ui/EmptyState'

const LEVELS = ['beginner', 'intermediate', 'advanced'] as const
const TOPIC_FOR: Record<string, string> = {
  evidence_collection: 'evidence-handling', log_analysis: 'log-analysis', correlation: 'siem', timeline: 'log-analysis',
  decision_making: 'alert-triage', classification: 'false-positives', reasoning: 'reporting',
}

function Bar({ label, sub, value }: { label: string; sub: string; value: number | null }) {
  return (
    <div>
      <div className="flex justify-between gap-2 text-xs"><span><span className="text-fg">{label}</span> <span className="text-fg-subtle">· {sub}</span></span>
        <span className="font-mono">{value ?? '—'}{value !== null && ' / 100'}</span></div>
      <div className="mt-1 h-1.5 rounded bg-surface-3" role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={value ?? 0}>
        {value !== null && <div className="h-1.5 rounded bg-accent" style={{ width: `${value}%` }} />}
      </div>
    </div>
  )
}

const pct = (v: number | null) => (v === null ? '—' : `${Math.round(v)}%`)

export function WorkspaceStats({ w, language, timeZone }: { w: Stats; language: ExplanationLanguage; timeZone: string }) {
  if (w.assessed === 0) {
    return (
      <Card title="Investigation skills" description="Seven skills measured from your submitted investigations; separate from XP.">
        <EmptyState title="No skill-assessed investigations yet.">
          Submit an investigation with the eight-part conclusion to see your skill profile. <Link to="/learning?tab=scenarios" className="text-accent hover:underline">Start a scenario</Link>
        </EmptyState>
      </Card>
    )
  }
  return (
    <section aria-label="Investigation skills" className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {[
          ['Skill-assessed', String(w.assessed), `average skills ${w.average_skills ?? '—'}/100`],
          ['Classification accuracy', w.accuracy.classification === null ? '—' : `${Math.round(w.accuracy.classification * 100)}%`, 'correct verdicts'],
          ['Evidence accuracy', pct(w.accuracy.evidence), 'relevance classes right'],
          ['Correlation accuracy', pct(w.accuracy.correlation), 'judgements right'],
          ['Decision score', pct(w.accuracy.decisions), 'decision points'],
          ['Average quality', w.average_quality === null ? '—' : String(w.average_quality), 'basis for XP'],
          ['Improvement', w.improvement === null ? '—' : `${w.improvement > 0 ? '+' : ''}${w.improvement}`, 'later vs earlier half'],
        ].map(([label, value, hint]) => (
          <div key={label} className="rounded-lg border border-line bg-surface px-4 py-3">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">{label}</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums">{value}</div>
            <div className="mt-0.5 text-[11px] text-fg-subtle">{hint}</div>
          </div>
        ))}
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Investigation skills" description="Average score per skill across skill-assessed investigations. Not XP.">
          <div className="space-y-3">
            {SKILL_ORDER.map((k) => <Bar key={k} label={w.categories[k].label.en} sub={w.categories[k].label.az} value={w.categories[k].average} />)}
          </div>
        </Card>
        <div className="space-y-4">
          <Card title="Weakest skills" description="Below 75 on average; practise these first.">
            {w.weakest.length === 0 ? <p className="text-xs text-fg-muted">No weak skill right now.</p> : (
              <ul className="space-y-1.5 text-xs">{w.weakest.map((x) => (
                <li key={x.key} className="flex justify-between gap-2"><span>{x.label[language]} <span className="font-mono text-fg-subtle">{x.average}</span></span>
                  <Link to={`/learning/topics/${TOPIC_FOR[x.key]}`} className="text-accent hover:underline">Study the topic</Link></li>))}
              </ul>)}
          </Card>
          <Card title="Progress by difficulty">
            <table className="w-full text-xs"><thead className="text-left text-fg-subtle"><tr><th className="py-1 font-medium">Level</th><th className="font-medium">Scenarios</th><th className="font-medium">Avg quality</th></tr></thead>
              <tbody>{LEVELS.map((l) => (
                <tr key={l} className="border-t border-line"><td className="py-1.5 capitalize">{l}</td><td>{w.by_difficulty[l].scenarios_completed} / {w.by_difficulty[l].scenarios_total}</td><td className="font-mono">{w.by_difficulty[l].average_quality ?? '—'}</td></tr>))}
              </tbody></table>
          </Card>
        </div>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Frequent mistakes" description="Collected from your evaluations.">
          {w.frequent_mistakes.length === 0 ? <p className="text-xs text-fg-muted">None recorded.</p> : (
            <ul className="space-y-1.5 text-xs">{w.frequent_mistakes.map((m, i) => (
              <li key={i} className="flex gap-2"><span className="font-mono text-fg-subtle">×{m.count}</span><span className="text-fg-muted">{m.text[language]}</span></li>))}
            </ul>)}
        </Card>
        <Card title="Skills over time" bodyClassName="p-0">
          <table className="w-full text-xs"><thead className="text-left text-fg-subtle"><tr><th className="px-4 py-2 font-medium">Investigation</th><th className="font-medium">Submitted</th><th className="font-medium">Skills</th><th className="pr-4 font-medium">Quality</th></tr></thead>
            <tbody>{[...w.trend].reverse().map((t) => (
              <tr key={t.id} className="border-t border-line"><td className="px-4 py-1.5"><Link to={`/investigations/${t.id}`} className="font-mono text-accent hover:underline">{t.id}</Link></td>
                <td className="text-fg-muted">{formatDateTime(t.submitted_at, timeZone)}</td><td className="font-mono">{t.skills ?? '—'}</td><td className="pr-4 font-mono">{t.quality ?? '—'}</td></tr>))}
            </tbody></table>
        </Card>
      </div>
    </section>
  )
}

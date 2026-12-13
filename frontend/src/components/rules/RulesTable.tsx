import { Search } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { CATEGORY_LABEL } from '../../config/soc'
import { api } from '../../lib/api'
import { timeAgo } from '../../lib/format'
import type { RuleSummary } from '../../lib/types'
import { SeverityBadge } from '../soc/badges'
import { Callout } from '../ui/Callout'
import { EmptyState } from '../ui/EmptyState'
import { Input, Select } from '../ui/Field'
import { Spinner } from '../ui/Spinner'
import { EnabledText, SourceBadge } from './RuleBadges'

export function RulesTable() {
  const [rules, setRules] = useState<RuleSummary[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [q, setQ] = useState('')
  const [source, setSource] = useState('')
  const [state, setState] = useState('')
  const navigate = useNavigate()

  useEffect(() => {
    api.rules().then(setRules, (e: Error) => setError(e.message))
  }, [])

  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return (rules ?? []).filter(
      (r) =>
        (!source || r.source === source) &&
        (!state || (state === 'enabled') === r.enabled) &&
        (!needle || `${r.rule_id} ${r.title} ${r.mitre.map((m) => `${m.id} ${m.name}`).join(' ')}`.toLowerCase().includes(needle)),
    )
  }, [rules, q, source, state])

  if (error) return <Callout tone="error">{error}</Callout>
  if (!rules) return <div className="flex justify-center p-10"><Spinner /></div>

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">
        <div className="relative min-w-60 flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-fg-subtle" aria-hidden />
          <Input aria-label="Filter rules" className="pl-9" placeholder="Filter by name, rule ID or ATT&CK technique" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <div className="w-40"><Select aria-label="Rule source" value={source} onChange={(e) => setSource(e.target.value)}>
          <option value="">All sources</option>
          <option value="native">Native</option>
          <option value="sigma">Sigma import</option>
        </Select></div>
        <div className="w-36"><Select aria-label="Rule state" value={state} onChange={(e) => setState(e.target.value)}>
          <option value="">Any state</option>
          <option value="enabled">Enabled</option>
          <option value="disabled">Disabled</option>
        </Select></div>
      </div>
      <div className="overflow-hidden rounded-lg border border-line bg-surface">
        {shown.length === 0 ? (
          <EmptyState title="No rules match this filter" />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
                  <th className="px-4 py-2 font-medium">Rule</th>
                  <th className="px-2 py-2 font-medium">Source</th>
                  <th className="px-2 py-2 font-medium">Severity</th>
                  <th className="px-2 py-2 font-medium">Log source</th>
                  <th className="px-2 py-2 font-medium">Logic</th>
                  <th className="px-2 py-2 font-medium">ATT&CK</th>
                  <th className="px-2 py-2 text-right font-medium">Alerts (open)</th>
                  <th className="px-2 py-2 font-medium">Last match</th>
                  <th className="px-4 py-2 font-medium">State</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.rule_id} tabIndex={0} className="cursor-pointer border-b border-line/60 last:border-0 hover:bg-surface-2"
                    onClick={() => navigate(`/detection-rules/${r.rule_id}`)} onKeyDown={(e) => e.key === 'Enter' && navigate(`/detection-rules/${r.rule_id}`)}>
                    <td className="px-4 py-2">
                      <p className="font-medium">{r.title}</p>
                      <p className="font-mono text-[11px] text-fg-subtle">{r.rule_id} · v{r.version}</p>
                    </td>
                    <td className="px-2 py-2"><SourceBadge source={r.source} /></td>
                    <td className="px-2 py-2"><SeverityBadge severity={r.level} /></td>
                    <td className="whitespace-nowrap px-2 py-2 text-xs text-fg-muted">{CATEGORY_LABEL[r.category]}</td>
                    <td className="max-w-64 px-2 py-2 text-xs text-fg-muted">{r.logic}</td>
                    <td className="px-2 py-2">
                      <div className="flex flex-wrap gap-1">
                        {r.mitre.map((m) => (
                          <span key={m.id} title={m.name} className="rounded border border-line-strong px-1 font-mono text-[10.5px] text-fg-muted">{m.id}</span>
                        ))}
                      </div>
                    </td>
                    <td className="px-2 py-2 text-right tabular-nums">{r.alert_count} <span className="text-fg-subtle">({r.open_alert_count})</span></td>
                    <td className="whitespace-nowrap px-2 py-2 text-xs text-fg-muted">{r.last_match_at ? timeAgo(r.last_match_at) : 'Never'}</td>
                    <td className="px-4 py-2"><EnabledText enabled={r.enabled} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <p className="text-xs text-fg-subtle">
        Enabled rules run automatically after every ingestion. Matching events become evidence of the alert; an event already
        used by an alert of the same rule is never counted twice.
      </p>
    </div>
  )
}

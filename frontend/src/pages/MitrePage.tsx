import { ExternalLink, Search } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { Badge } from '../components/ui/Badge'
import { Callout } from '../components/ui/Callout'
import { EmptyState } from '../components/ui/EmptyState'
import { Input } from '../components/ui/Field'
import { MentorNote } from '../components/ui/MentorNote'
import { Spinner } from '../components/ui/Spinner'
import { api } from '../lib/api'
import { cn } from '../lib/cn'
import { formatDateTime } from '../lib/format'
import type { MitreTechniqueRow } from '../lib/types'

function List({ title, items }: { title: string; items: string[] }) {
  return (
    <div>
      <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">{title}</h4>
      <ul className="list-disc space-y-1 pl-4 text-sm text-fg-muted">{items.map((x, i) => <li key={i}>{x}</li>)}</ul>
    </div>
  )
}

export function MitrePage() {
  const { user } = useAuth()
  const [sp, setSp] = useSearchParams()
  const [data, setData] = useState<{ tactics: { id: string; name: string }[]; techniques: MitreTechniqueRow[] } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [q, setQ] = useState('')
  const [coveredOnly, setCoveredOnly] = useState(false)
  useEffect(() => { api.mitreMatrix().then(setData, (e: Error) => setError(e.message)) }, [])

  const groups = useMemo(() => {
    if (!data) return []
    const needle = q.trim().toLowerCase()
    return data.tactics.map((t) => ({
      tactic: t,
      techniques: data.techniques
        .filter((x) => x.tactics.some((y) => y.id === t.id))
        .filter((x) => !coveredOnly || x.rules.length > 0)
        .filter((x) => !needle || `${x.id} ${x.name}`.toLowerCase().includes(needle))
        .sort((a, b) => a.id.localeCompare(b.id)),
    })).filter((g) => g.techniques.length > 0)
  }, [data, q, coveredOnly])

  if (!user) return null
  const selectedId = sp.get('t') ?? data?.techniques.find((t) => t.alert_count > 0)?.id ?? data?.techniques[0]?.id
  const sel = data?.techniques.find((t) => t.id === selectedId)
  const covered = data?.techniques.filter((t) => t.rules.some((r) => r.enabled)).length ?? 0

  return (
    <div className="mx-auto max-w-[1400px] space-y-4 px-6 py-6">
      <div>
        <h2 className="text-xl font-semibold">MITRE ATT&CK</h2>
        <p className="mt-1 max-w-3xl text-sm text-fg-muted">
          The techniques referenced by platform rules and scenarios, with what they look like in logs and how to investigate them.
          A classification and investigation reference only; it contains no instructions for carrying out any technique.
        </p>
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {!data ? <div className="flex justify-center p-10"><Spinner /></div> : (
        <div className="grid gap-4 lg:grid-cols-[360px_1fr]">
          <aside className="rounded-lg border border-line bg-surface">
            <div className="space-y-2 border-b border-line p-3">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-fg-subtle" aria-hidden />
                <Input aria-label="Filter techniques" placeholder="Filter by ID or name" value={q} onChange={(e) => setQ(e.target.value)} className="pl-8" />
              </div>
              <label className="flex items-center gap-2 text-xs text-fg-muted">
                <input type="checkbox" checked={coveredOnly} onChange={(e) => setCoveredOnly(e.target.checked)} className="accent-sky-500" />
                Only techniques with a detection rule
              </label>
              <p className="text-[11px] text-fg-subtle">{covered} of {data.techniques.length} techniques covered by an enabled rule</p>
            </div>
            <nav aria-label="Techniques by tactic" className="max-h-[70vh] overflow-y-auto py-2">
              {groups.length === 0 && <EmptyState title="No technique matches the filter." />}
              {groups.map((g) => (
                <div key={g.tactic.id} className="py-1">
                  <h3 className="px-3 py-1 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">{g.tactic.name} <span className="font-mono font-normal">{g.tactic.id}</span></h3>
                  {g.techniques.map((t) => (
                    <button key={`${g.tactic.id}-${t.id}`} type="button" onClick={() => setSp({ t: t.id })}
                      aria-current={t.id === selectedId ? 'true' : undefined}
                      className={cn('flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left text-sm hover:bg-surface-2',
                        t.id === selectedId && 'bg-accent-soft text-fg')}>
                      <span className="min-w-0"><span className="font-mono text-xs text-fg-subtle">{t.id}</span> <span className="truncate">{t.name}</span></span>
                      <span className="flex shrink-0 gap-1">
                        {t.rules.length > 0 && <Badge>{t.rules.length} rule{t.rules.length > 1 ? 's' : ''}</Badge>}
                        {t.alert_count > 0 && <Badge tone="warning">{t.alert_count}</Badge>}
                      </span>
                    </button>
                  ))}
                </div>
              ))}
            </nav>
          </aside>

          {sel && (
            <article className="space-y-4 rounded-lg border border-line bg-surface p-5" aria-labelledby="technique-title">
              <header className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <p className="font-mono text-xs text-fg-subtle">{sel.id}{sel.parent && <> · sub-technique of {sel.parent}</>}</p>
                  <h3 id="technique-title" className="text-lg font-semibold">{sel.name}</h3>
                  <div className="mt-1 flex flex-wrap gap-1">{sel.tactics.map((t) => <Badge key={t.id} tone="accent">{t.name}</Badge>)}</div>
                </div>
                <a href={sel.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-xs text-accent hover:underline">
                  attack.mitre.org <ExternalLink className="size-3" aria-hidden />
                </a>
              </header>
              <p className="text-sm">{sel.description}</p>
              <div className="grid gap-4 md:grid-cols-2">
                <List title="How it appears in logs" items={sel.log_evidence} />
                <List title="Investigation recommendations" items={sel.investigation} />
              </div>
              <div className="grid gap-4 md:grid-cols-3">
                <div>
                  <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Related detection rules</h4>
                  {sel.rules.length === 0 ? <p className="text-xs text-fg-subtle">No rule maps to this technique yet: a detection gap.</p> : (
                    <ul className="space-y-1 text-sm">{sel.rules.map((r) => (
                      <li key={r.rule_id}><Link to={`/detection-rules/${r.rule_id}`} className="font-mono text-xs text-accent hover:underline">{r.rule_id}</Link> {r.title}{!r.enabled && <Badge className="ml-1">disabled</Badge>}</li>
                    ))}</ul>
                  )}
                </div>
                <div>
                  <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Related alerts ({sel.alert_count})</h4>
                  {sel.recent_alerts.length === 0 ? <p className="text-xs text-fg-subtle">No alert has been raised for this technique.</p> : (
                    <ul className="space-y-1 text-sm">{sel.recent_alerts.map((a) => (
                      <li key={a.public_id}>
                        <Link to={`/alerts/${a.public_id}`} className="font-mono text-xs text-accent hover:underline">{a.public_id}</Link>{' '}
                        <span className="text-fg-muted">{a.title}</span>
                        <span className="block text-[11px] text-fg-subtle">{a.severity} · {a.status} · {formatDateTime(a.created_at, user.timezone)}</span>
                      </li>
                    ))}</ul>
                  )}
                  {sel.alert_count > sel.recent_alerts.length && <p className="mt-1 text-[11px] text-fg-subtle">Showing the {sel.recent_alerts.length} most recent.</p>}
                </div>
                <div>
                  <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Training scenarios</h4>
                  {sel.scenarios.length === 0 ? <p className="text-xs text-fg-subtle">No scenario uses this technique's rules.</p> : (
                    <ul className="space-y-1 text-sm">{sel.scenarios.map((s) => (
                      <li key={s.key}><Link to={`/learning/scenarios/${s.key}`} className="font-mono text-xs text-accent hover:underline">{s.key}</Link> {s.title}</li>
                    ))}</ul>
                  )}
                </div>
              </div>
              <MentorNote defaultLanguage={user.explanation_language} az={sel.az} en={sel.description} />
            </article>
          )}
        </div>
      )}
    </div>
  )
}

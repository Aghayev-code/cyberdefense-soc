import { Search } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../../lib/api'
import type { GlossaryEntry } from '../../lib/types'
import { Callout } from '../ui/Callout'
import { EmptyState } from '../ui/EmptyState'
import { Spinner } from '../ui/Spinner'

/** Every key term from the twelve topics in one searchable list, each linked back to the topics that teach it. */
export function Glossary() {
  const [items, setItems] = useState<GlossaryEntry[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [q, setQ] = useState('')
  useEffect(() => { api.glossary().then((r) => setItems(r.items), (e: Error) => setError(e.message)) }, [])
  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return (items ?? []).filter((i) => !needle || i.term.toLowerCase().includes(needle) || i.definitions.some((d) => d.toLowerCase().includes(needle)))
  }, [items, q])

  if (error) return <Callout tone="error">{error}</Callout>
  if (!items) return <div className="flex justify-center p-10"><Spinner /></div>
  return (
    <div className="space-y-3">
      <label className="flex max-w-md items-center gap-2 rounded-md border border-line-strong bg-surface-2 px-3 py-1.5 text-sm focus-within:border-accent">
        <Search className="size-4 text-fg-subtle" aria-hidden />
        <span className="sr-only">Search the glossary</span>
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search terms (e.g. SIEM, hash, lateral)…" className="w-full bg-transparent outline-none" />
      </label>
      <p className="text-xs text-fg-subtle">{shown.length} of {items.length} terms · definitions in Azerbaijani</p>
      {shown.length === 0 ? <EmptyState title="No term matches your search." /> : (
        <dl className="grid gap-2 md:grid-cols-2" aria-label="Glossary">
          {shown.map((i) => (
            <div key={i.term} className="rounded-lg border border-line bg-surface px-4 py-3">
              <dt className="text-sm font-semibold">{i.term}</dt>
              {i.definitions.map((d) => <dd key={d} lang="az" className="mt-1 text-xs leading-relaxed text-fg-muted">{d}</dd>)}
              <dd className="mt-2 flex flex-wrap gap-1.5 text-[11px]">
                {i.topics.map((t) => <Link key={t.key} to={`/learning/topics/${t.key}`} className="rounded border border-line px-1.5 py-0.5 text-accent hover:border-accent">{t.title}</Link>)}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  )
}

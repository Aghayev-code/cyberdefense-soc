import { Search } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../../lib/api'
import { formatNumber } from '../../lib/format'
import type { ExplanationLanguage, WindowsEventRef } from '../../lib/types'
import { Callout } from '../ui/Callout'
import { MentorNote } from '../ui/MentorNote'
import { Spinner } from '../ui/Spinner'

export function ReferenceTab({ language }: { language: ExplanationLanguage }) {
  const [data, setData] = useState<{ disclaimer: { en: string; az: string }; events: WindowsEventRef[] } | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    api.windowsEventReference().then(setData, (e: Error) => setError(e.message))
  }, [])

  if (error) return <Callout tone="error">{error}</Callout>
  if (!data) return <div className="flex justify-center p-10"><Spinner /></div>

  return (
    <div className="space-y-4">
      <Callout tone="warning" title="Context matters">
        <p>{data.disclaimer.en}</p>
        <p className="mt-1 text-xs opacity-90" lang="az">{data.disclaimer.az}</p>
      </Callout>
      <nav aria-label="Event IDs" className="flex flex-wrap gap-1.5">
        {data.events.map((e) => (
          <a key={e.event_id} href={`#evt-${e.event_id}`} className="rounded border border-line-strong px-2 py-0.5 font-mono text-xs text-fg-muted hover:text-fg">
            {e.event_id}
          </a>
        ))}
      </nav>
      {data.events.map((e) => (
        <article key={e.event_id} id={`evt-${e.event_id}`} className="scroll-mt-20 rounded-lg border border-line bg-surface">
          <header className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-5 py-3">
            <div>
              <h3 className="text-sm font-semibold">
                <span className="mr-2 font-mono text-accent">{e.event_id}</span>
                {e.name}
              </h3>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {e.mitre.map((t) => (
                  <span key={t.id} className="rounded border border-line-strong px-1.5 py-0.5 font-mono text-[10.5px] text-fg-muted" title={t.name}>
                    {t.id} · {t.name}
                  </span>
                ))}
              </div>
            </div>
            <div className="text-right text-xs">
              <p className="text-fg-subtle">Observed in stored data</p>
              {e.observed_count > 0 ? (
                <Link to={`/logs?event_code=${e.event_id}&category=windows`} className="inline-flex items-center gap-1 text-accent hover:underline">
                  <Search className="size-3" aria-hidden /> {formatNumber(e.observed_count)} events
                </Link>
              ) : (
                <p className="text-fg-muted">None yet</p>
              )}
            </div>
          </header>
          <div className="grid gap-4 px-5 py-4 text-sm lg:grid-cols-2">
            <div className="space-y-3">
              <Block title="What it means">{e.meaning}</Block>
              <Block title="Why a SOC cares">{e.why_care}</Block>
            </div>
            <div>
              <h4 className="mb-1 text-[11px] font-medium uppercase tracking-wider text-fg-subtle">Investigation context</h4>
              <ul className="list-disc space-y-1 pl-4 text-fg-muted">
                {e.investigation_context.map((c) => <li key={c}>{c}</li>)}
              </ul>
            </div>
          </div>
          <div className="px-5 pb-4">
            <MentorNote defaultLanguage={language} title={`Michael Carter · ${e.event_id}`} en={<p>{e.why_care}</p>} az={<p>{e.az}</p>} />
          </div>
        </article>
      ))}
    </div>
  )
}

function Block({ title, children }: { title: string; children: string }) {
  return (
    <div>
      <h4 className="mb-1 text-[11px] font-medium uppercase tracking-wider text-fg-subtle">{title}</h4>
      <p className="text-fg-muted">{children}</p>
    </div>
  )
}

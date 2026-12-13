import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { Callout } from '../components/ui/Callout'
import { MentorNote } from '../components/ui/MentorNote'
import { Spinner } from '../components/ui/Spinner'
import { api } from '../lib/api'
import type { Playbook } from '../lib/types'

function List({ title, items }: { title: string; items: string[] }) {
  return (
    <div>
      <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">{title}</h4>
      <ul className="list-disc space-y-0.5 pl-4 text-xs text-fg-muted">{items.map((x, i) => <li key={i}>{x}</li>)}</ul>
    </div>
  )
}

export function PlaybooksPage() {
  const { user } = useAuth()
  const [books, setBooks] = useState<Playbook[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => { api.playbooks().then(setBooks, (e: Error) => setError(e.message)) }, [])
  if (!user) return null
  return (
    <div className="mx-auto max-w-[1200px] space-y-4 px-6 py-6">
      <div>
        <h2 className="text-xl font-semibold">Playbooks</h2>
        <p className="mt-1 text-sm text-fg-muted">Standard investigation procedures. An investigation opened from an alert follows the playbook mapped to its rule, and its checklist is recorded.</p>
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {!books ? <div className="flex justify-center p-10"><Spinner /></div> : (
        <>
          <nav aria-label="Playbooks" className="flex flex-wrap gap-2">
            {books.map((b) => <a key={b.key} href={`#${b.key}`} className="rounded-full border border-line-strong px-3 py-1 text-xs text-fg-muted hover:border-accent hover:text-fg">{b.name}</a>)}
          </nav>
          {books.map((b) => (
            <section key={b.key} id={b.key} className="scroll-mt-20 rounded-lg border border-line bg-surface">
              <header className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-5 py-3">
                <div>
                  <h3 className="text-base font-semibold">{b.name}</h3>
                  <p className="mt-0.5 text-xs text-fg-muted">Triggered by {b.trigger_text} · rules {b.triggers.join(', ')}</p>
                </div>
                <div className="text-right text-xs text-fg-muted">
                  <div>{b.investigations ?? 0} investigation(s)</div>
                  {!!b.open_alerts && <Link to={`/alerts?rule=${b.triggers[0]}`} className="text-accent hover:underline">{b.open_alerts} open alert(s)</Link>}
                </div>
              </header>
              <div className="space-y-4 px-5 py-4">
                <p className="text-sm"><span className="text-fg-subtle">Objective: </span>{b.objective}</p>
                <div>
                  <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Investigation steps</h4>
                  <ol className="list-decimal space-y-1 pl-5 text-sm">{b.checks.map((c) => <li key={c.id}>{c.text}<span className="block text-xs text-fg-subtle">{c.hint}</span></li>)}</ol>
                </div>
                <div className="grid gap-4 md:grid-cols-3">
                  <List title="Logs to review" items={b.logs} />
                  <List title="Evidence to collect" items={b.evidence} />
                  <List title="Escalate when" items={b.escalation_criteria} />
                </div>
                <div className="grid gap-4 md:grid-cols-2">
                  <div>
                    <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Possible outcomes</h4>
                    <dl className="space-y-1 text-xs">{Object.entries(b.outcomes).map(([k, v]) => <div key={k}><dt className="inline font-medium">{k}: </dt><dd className="inline text-fg-muted">{v}</dd></div>)}</dl>
                  </div>
                  <List title="Document" items={b.documentation} />
                </div>
                <p className="text-xs text-fg-muted">ATT&CK reference: <span className="font-mono">{b.mitre.join(', ')}</span></p>
                <MentorNote defaultLanguage={user.explanation_language} az={b.az_summary} en={b.objective} />
              </div>
            </section>
          ))}
        </>
      )}
    </div>
  )
}

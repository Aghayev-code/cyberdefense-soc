import { BookOpen, CheckCircle2, FlaskConical, Lock, Wrench } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Badge } from '../components/ui/Badge'
import { Callout } from '../components/ui/Callout'
import { Spinner } from '../components/ui/Spinner'
import { api } from '../lib/api'
import type { NetModuleSummary } from '../lib/types'

export function NetworkingTrackPage() {
  const [mods, setMods] = useState<NetModuleSummary[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => { api.networking().then((r) => setMods(r.modules), (e: Error) => setError(e.message)) }, [])
  const done = mods?.filter((m) => m.practice_passed).length ?? 0

  return (
    <div className="mx-auto max-w-[1200px] space-y-4 px-6 py-6">
      <div>
        <p className="text-xs text-fg-subtle"><Link to="/learning" className="hover:text-fg">Learning Center</Link> / Track</p>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-xl font-semibold">Networking</h2>
          <Link to="/learning/networking/tools" className="inline-flex items-center gap-1.5 rounded-md border border-line-strong px-3 py-1.5 text-sm hover:border-accent">
            <Wrench className="size-4" aria-hidden /> Network lab tools
          </Link>
        </div>
        <p className="mt-1 max-w-3xl text-sm text-fg-muted" lang="az">
          Şəbəkənin əsasları 9 modulda. Hər modulun iki hissəsi var: əvvəl qısa nəzəriyyə və sual, sonra praktika — lab terminalı,
          Wireshark üslubunda paket capture, subnet kalkulyatoru, Cisco Packet Tracer tapşırıqları və CyberDefense-dəki uyğun yerlər.
        </p>
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {!mods ? <div className="flex justify-center p-10"><Spinner /></div> : (
        <>
          <div className="rounded-lg border border-line bg-surface px-5 py-4">
            <div className="flex justify-between text-xs text-fg-muted"><span>Modules completed (theory + practice)</span><span className="tabular-nums">{done} / {mods.length}</span></div>
            <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-surface-3" role="progressbar" aria-label="Modules completed" aria-valuenow={Math.round((done / mods.length) * 100)} aria-valuemin={0} aria-valuemax={100}>
              <div className="h-full rounded-full bg-accent" style={{ width: `${(done / mods.length) * 100}%` }} />
            </div>
          </div>
          <ol className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {mods.map((m) => (
              <li key={m.key}>
                <Link to={`/learning/networking/${m.key}`} className="flex h-full flex-col rounded-lg border border-line bg-surface p-4 transition-colors hover:border-accent">
                  <div className="flex items-start justify-between gap-2">
                    <span className="font-mono text-[11px] text-fg-subtle"><span aria-hidden className="mr-1 text-base">{m.icon}</span>{String(m.num).padStart(2, '0')}</span>
                    {m.practice_passed ? <Badge tone="success"><CheckCircle2 className="size-3" aria-hidden /> Completed</Badge>
                      : m.theory_passed ? <Badge tone="accent">Practice open</Badge> : <Badge>Not started</Badge>}
                  </div>
                  <h3 className="mt-1 text-sm font-semibold">{m.title}</h3>
                  <p className="text-xs text-fg-subtle">{m.title_az}</p>
                  <p className="mt-2 flex-1 text-xs leading-relaxed text-fg-muted" lang="az">{m.summary}</p>
                  <ul className="mt-2 flex flex-wrap gap-1" aria-label="Lessons" lang="az">
                    {m.lessons.map((l) => <li key={l.key} className="rounded border border-line px-1.5 py-0.5 text-[11px] text-fg-muted">{l.title}</li>)}
                  </ul>
                  <div className="mt-3 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-fg-subtle">
                    <span className={m.theory_passed ? 'text-emerald-300' : ''}><BookOpen className="mr-1 inline size-3" aria-hidden />Theory · {m.questions} questions</span>
                    <span className={m.practice_passed ? 'text-emerald-300' : ''}>
                      {m.theory_passed ? <FlaskConical className="mr-1 inline size-3" aria-hidden /> : <Lock className="mr-1 inline size-3" aria-hidden />}
                      Practice · {m.tasks} tasks{m.practice_best && ` · best ${m.practice_best.correct}/${m.practice_best.total}`}
                    </span>
                  </div>
                </Link>
              </li>
            ))}
          </ol>
        </>
      )}
    </div>
  )
}

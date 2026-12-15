import { Award, CheckCircle2, Clock, FlaskConical, Lock, ShieldAlert, Wrench } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Badge } from '../components/ui/Badge'
import { Callout } from '../components/ui/Callout'
import { Spinner } from '../components/ui/Spinner'
import { api } from '../lib/api'
import { cn } from '../lib/cn'
import type { NetModuleSummary, TrackDetail } from '../lib/types'
import { BackLink } from '../components/ui/BackLink'

function StatusBadge({ m }: { m: NetModuleSummary }) {
  if (m.status === 'planned') return <Badge><Clock className="size-3" aria-hidden /> Hazırlanır</Badge>
  if (m.completed) return <Badge tone="success"><CheckCircle2 className="size-3" aria-hidden /> Completed</Badge>
  if (m.soc_open) return <Badge tone="accent">SOC scenario open</Badge>
  if (m.lab_open) return <Badge tone="accent">Lab open</Badge>
  const passed = Object.values(m.lesson_status).filter(Boolean).length
  return passed > 0 ? <Badge tone="accent">{passed}/{m.lessons.length} lessons</Badge> : <Badge>Not started</Badge>
}

function ModuleCard({ m, base }: { m: NetModuleSummary; base: string }) {
  const body = (
    <>
      <div className="flex items-start justify-between gap-2">
        <span className="font-mono text-[11px] text-fg-subtle"><span aria-hidden className="mr-1 text-base">{m.icon}</span>{String(m.num).padStart(2, '0')}</span>
        <div className="flex flex-wrap justify-end gap-1">
          {m.status === 'draft' && <Badge tone="warning">Short version</Badge>}
          <StatusBadge m={m} />
        </div>
      </div>
      <h3 className="mt-1 text-sm font-semibold">{m.title}</h3>
      <p className="text-xs text-fg-subtle">{m.title_az}</p>
      <p className="mt-2 flex-1 text-xs leading-relaxed text-fg-muted" lang="az">{m.summary}</p>
      {m.status !== 'planned' && (
        <div className="mt-3 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-fg-subtle">
          <span className={m.lessons_passed ? 'text-emerald-300' : ''}>{m.lessons.length} lessons · {m.questions} questions</span>
          {m.pt_tasks > 0 && <span>{m.pt_tasks} Packet Tracer</span>}
          <span className={m.lab_passed ? 'text-emerald-300' : ''}>
            {m.lab_open ? <FlaskConical className="mr-1 inline size-3" aria-hidden /> : <Lock className="mr-1 inline size-3" aria-hidden />}
            Lab · {m.lab_tasks} tasks{m.lab_best && ` · best ${m.lab_best.correct}/${m.lab_best.total}`}
          </span>
          {m.soc_tasks > 0 && (
            <span className={m.soc_passed ? 'text-emerald-300' : ''}><ShieldAlert className="mr-1 inline size-3" aria-hidden />SOC · {m.soc_tasks} tasks</span>
          )}
          {!!m.ext_tasks && <span>{m.ext_tasks} real tool tasks</span>}
          {m.capstone && <span className={m.report_passed ? 'text-emerald-300' : ''}>Incident report</span>}
          <span className="tabular-nums">XP {m.xp_earned}/{m.xp_possible}</span>
        </div>
      )}
    </>
  )
  const cls = 'flex h-full flex-col rounded-lg border bg-surface p-4'
  return m.status === 'planned'
    ? <div className={cn(cls, 'border-dashed border-line opacity-70')} aria-disabled="true">{body}</div>
    : <Link to={`${base}/${m.key}`} className={cn(cls, 'border-line transition-colors hover:border-accent')}>{body}</Link>
}

/** A learning track: Networking at /learning/networking, the SOC expansion tracks at /learning/tracks/:track. */
export function NetworkingTrackPage() {
  const { track = 'networking' } = useParams()
  const isNet = track === 'networking'
  const base = isNet ? '/learning/networking' : `/learning/tracks/${track}`
  const [data, setData] = useState<TrackDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    let live = true
    api.track(track).then((d) => { if (live) { setData(d); setError(null) } }, (e: Error) => { if (live) setError(e.message) })
    return () => { live = false }
  }, [track])
  const mods = data?.key === track ? data.modules : []
  const active = mods.filter((m) => m.status !== 'planned')
  const done = active.filter((m) => m.completed).length
  const xp = active.reduce((a, m) => a + m.xp_earned, 0)
  // Networking: a certificate when every available module is done. Other tracks: every module of the roadmap.
  const certReady = isNet ? active.length > 0 && done === active.length : mods.length > 0 && done === mods.length
  const remaining = (isNet ? active.length : mods.length) - done

  return (
    <div className="mx-auto max-w-[1200px] space-y-4 px-4 py-6 sm:px-6">
      <div>
        <BackLink to="/learning" label="Back to Learning Center" />
        <p className="text-xs text-fg-subtle"><Link to="/learning" className="hover:text-fg">Learning Center</Link> / Track</p>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-xl font-semibold">{!isNet && data?.icon && <span aria-hidden className="mr-1.5">{data.icon}</span>}{isNet ? 'Networking' : data?.title ?? ''}</h2>
          {isNet && (
            <Link to="/learning/networking/tools" className="inline-flex items-center gap-1.5 rounded-md border border-line-strong px-3 py-1.5 text-sm hover:border-accent">
              <Wrench className="size-4" aria-hidden /> Network lab tools
            </Link>
          )}
        </div>
        {isNet ? (
          <p className="mt-1 max-w-3xl text-sm text-fg-muted" lang="az">
            Şəbəkə yol xəritəsi: 5 bölmədə 23 modul. Hər modulun beş hissəsi var — nəzəriyyə (alt başlıqlar və Cisco Packet Tracer
            tapşırıqları), hər alt başlığın bilik yoxlaması, praktiki lab (terminal, Wireshark üslubunda capture, Cisco CLI, subnet
            kalkulyatoru), SOC ssenarisi və tamamlanma. Lab bütün bilik yoxlamaları keçildikdən, SOC ssenarisi isə lab keçildikdən sonra açılır.
          </p>
        ) : data && (
          <div className="mt-1 max-w-3xl space-y-1 text-sm text-fg-muted" lang="az">
            <p>{data.title_az} — {data.summary}</p>
            <p className="text-xs text-fg-subtle">
              Hər modul: nəzəriyyə, hər alt başlığın bilik yoxlaması, praktiki lab (Beginner → Intermediate → Advanced), real alət
              tapşırıqları (öz kompüterinizdə, XP vermir), SOC ssenarisi və mentor həlli. Capstone-da 10 bölməli insident hesabatı yazılır.
            </p>
          </div>
        )}
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {!data || data.key !== track ? (!error && <div className="flex justify-center p-10"><Spinner /></div>) : (
        <>
          <div className="rounded-lg border border-line bg-surface px-5 py-4">
            <div className="flex justify-between text-xs text-fg-muted">
              <span>Modules completed ({active.length} of {mods.length} available now) · {xp} XP earned</span>
              <span className="tabular-nums">{done} / {active.length}</span>
            </div>
            <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-surface-3" role="progressbar" aria-label="Modules completed"
              aria-valuenow={active.length ? Math.round((done / active.length) * 100) : 0} aria-valuemin={0} aria-valuemax={100}>
              <div className="h-full rounded-full bg-accent" style={{ width: `${active.length ? (done / active.length) * 100 : 0}%` }} />
            </div>
            <div className="mt-2 flex items-center gap-1.5 text-xs">
              <Award className={cn('size-4', certReady ? 'text-amber-400' : 'text-fg-subtle')} aria-hidden />
              {certReady
                ? <Link to={`${base}/certificate`} className="font-medium text-accent hover:underline">View your certificate</Link>
                : <span className="text-fg-subtle" lang="az">Sertifikat bütün modullar tamamlananda açılır ({remaining} modul qalıb).</span>}
            </div>
          </div>
          {data.categories.map((c) => {
            const list = mods.filter((m) => m.category === c.key)
            if (!list.length) return null
            return (
              <section key={c.key} aria-labelledby={`cat-${c.key}`} className="space-y-2">
                <h3 id={`cat-${c.key}`} lang="az" className="text-sm font-semibold text-fg-muted">{c.title}</h3>
                <ol className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
                  {list.map((m) => <li key={m.key}><ModuleCard m={m} base={base} /></li>)}
                </ol>
              </section>
            )
          })}
        </>
      )}
    </div>
  )
}

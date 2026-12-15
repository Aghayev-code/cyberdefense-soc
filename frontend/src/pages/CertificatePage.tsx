import { Award, Printer } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { BackLink } from '../components/ui/BackLink'
import { Callout } from '../components/ui/Callout'
import { Spinner } from '../components/ui/Spinner'
import { useAuth } from '../auth/AuthContext'
import { api } from '../lib/api'
import type { TrackCertificate } from '../lib/types'

function formatDate(iso: string, timeZone: string): string {
  return new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone }).format(new Date(iso))
}

/** A track certificate. Issued (and stored) by the server only once the track's requirements are met. */
export function CertificatePage() {
  const { user } = useAuth()
  const { track = 'networking' } = useParams()
  const base = track === 'networking' ? '/learning/networking' : `/learning/tracks/${track}`
  const [c, setC] = useState<TrackCertificate | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    let cancelled = false
    api.trackCertificate(track).then((d) => { if (!cancelled) setC(d) }, (e: Error) => { if (!cancelled) setError(e.message) })
    return () => { cancelled = true }
  }, [track])
  if (!user) return null

  return (
    <div className="mx-auto max-w-[1000px] space-y-4 px-4 py-6 sm:px-6">
      <div className="print:hidden">
        <BackLink to={base} label={`Back to ${c?.track ?? 'track'} modules`} />
        <h2 className="text-xl font-semibold">{c?.track ?? ''} certificate</h2>
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {!c && !error && <div className="flex justify-center p-10"><Spinner /></div>}
      {c && !c.earned && (
        <Callout tone="info">
          <span lang="az">
            Sertifikat bütün {c.modules_total} modul tamamlandıqdan sonra verilir. Hazırda {c.modules_completed} / {c.modules_total} modul tamamlanıb.
          </span>{' '}
          {c.requirements && (
            <ul className="my-2 space-y-0.5" lang="az">
              {c.requirements.map((r) => <li key={r.key}>{r.done >= r.total ? '✓' : '○'} {r.label}: {r.done} / {r.total}</li>)}
            </ul>
          )}
          <Link to={base} className="text-accent hover:underline">Continue the track</Link>
        </Callout>
      )}
      {c?.earned && c.certificate_id && c.completed_at && (
        <>
          <div className="flex justify-end print:hidden">
            <button type="button" onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-sm font-medium text-white hover:opacity-90">
              <Printer className="size-4" aria-hidden /> Print or save as PDF
            </button>
          </div>
          <article className="print-area rounded-lg border-[6px] border-double border-slate-400 bg-white p-6 text-center text-slate-900 sm:p-12"
            aria-label="Certificate of completion">
            <Award className="mx-auto size-12 text-amber-500" aria-hidden />
            <p className="mt-3 text-xs font-semibold uppercase tracking-[0.3em] text-slate-500">CYBERDEFENSE SECURITY · SOC Academy</p>
            <h1 className="mt-4 font-serif text-3xl font-semibold sm:text-4xl">Certificate of Completion</h1>
            <p className="mt-6 text-sm text-slate-600">This certifies that</p>
            <p className="mt-2 font-serif text-2xl font-semibold sm:text-3xl">{c.full_name}</p>
            <p className="mx-auto mt-4 max-w-xl text-sm leading-relaxed text-slate-700">
              has completed all {c.modules_total} modules of the <strong>{c.track}</strong> training track — lessons, knowledge checks,
              hands-on labs and SOC scenarios — graded on the platform, earning {c.xp} XP.
            </p>
            <div className="mx-auto mt-10 grid max-w-xl gap-6 text-left text-xs sm:grid-cols-3">
              <div><div className="border-t border-slate-400 pt-1 font-semibold">{formatDate(c.completed_at, user.timezone)}</div><div className="text-slate-500">Date completed</div></div>
              <div><div className="border-t border-slate-400 pt-1 font-semibold">Michael Carter</div><div className="text-slate-500">Mentor, SOC Academy</div></div>
              <div><div className="border-t border-slate-400 pt-1 font-mono font-semibold">{c.certificate_id}</div><div className="text-slate-500">Certificate ID</div></div>
            </div>
            <p className="mt-8 text-[10px] text-slate-400">
              Training simulation certificate. Issued for work on synthetic, authorized lab data.
              Verify at {window.location.origin}/verify/{c.certificate_id}
            </p>
          </article>
        </>
      )}
    </div>
  )
}

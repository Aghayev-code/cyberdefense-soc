import { BadgeCheck, SearchX } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { AuthLayout } from '../components/layout/AuthLayout'
import { Callout } from '../components/ui/Callout'
import { Spinner } from '../components/ui/Spinner'
import { ApiError, api } from '../lib/api'
import type { CertificateCheck } from '../lib/types'

const date = (iso: string) => new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }).format(new Date(iso))

/** Public: anyone with a certificate id can check that it was issued by the platform. */
export function VerifyCertificatePage() {
  const { certId = '' } = useParams()
  const [state, setState] = useState<{ id: string; c?: CertificateCheck; error?: string; missing?: boolean } | null>(null)
  useEffect(() => {
    let live = true
    api.verifyCertificate(certId).then(
      (c) => { if (live) setState({ id: certId, c }) },
      (e: Error) => { if (live) setState({ id: certId, missing: e instanceof ApiError && e.status === 404, error: e.message }) },
    )
    return () => { live = false }
  }, [certId])
  const s = state?.id === certId ? state : null

  return (
    <AuthLayout>
      <section className="rounded-lg border border-line bg-surface p-6" aria-labelledby="verify-title">
        <h1 id="verify-title" className="text-lg font-semibold">Certificate verification</h1>
        <p className="mt-1 font-mono text-xs text-fg-subtle">{certId}</p>
        {!s ? <div className="flex justify-center p-6"><Spinner /></div> : s.c ? (
          <div className="mt-4 space-y-3">
            <p className="flex items-center gap-2 text-sm font-medium text-emerald-300"><BadgeCheck className="size-5" aria-hidden /> Valid certificate</p>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
              <dt className="text-fg-subtle">Name</dt><dd>{s.c.full_name}</dd>
              <dt className="text-fg-subtle">Track</dt><dd>{s.c.track}</dd>
              <dt className="text-fg-subtle">Completed</dt><dd>{date(s.c.completed_at)}</dd>
              <dt className="text-fg-subtle">Issued</dt><dd>{date(s.c.issued_at)}</dd>
            </dl>
            <p className="text-xs text-fg-subtle">Issued by the CYBERDEFENSE SECURITY SOC Academy training simulation for graded work on synthetic lab data.</p>
          </div>
        ) : s.missing ? (
          <p className="mt-4 flex items-center gap-2 text-sm text-rose-300"><SearchX className="size-5" aria-hidden /> No certificate with this id was issued.</p>
        ) : <Callout tone="error" className="mt-4">{s.error}</Callout>}
        <Link to="/login" className="mt-6 inline-block text-xs text-fg-muted hover:text-fg">Go to the platform</Link>
      </section>
    </AuthLayout>
  )
}

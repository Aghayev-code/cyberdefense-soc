import { Flame } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { IncidentStatusBadge } from '../components/cases/shared'
import { SeverityBadge } from '../components/soc/badges'
import { Callout } from '../components/ui/Callout'
import { EmptyState } from '../components/ui/EmptyState'
import { Input } from '../components/ui/Field'
import { Spinner } from '../components/ui/Spinner'
import { Segmented } from '../components/ui/Tabs'
import { INCIDENT_STATUS_LABEL } from '../config/cases'
import { api } from '../lib/api'
import { formatDateTime, timeAgo } from '../lib/format'
import type { IncidentStatus, IncidentSummary } from '../lib/types'

const FILTERS = ['open', 'resolved', 'closed', 'all'] as const

export function IncidentsPage() {
  const { user } = useAuth()
  const [sp, setSp] = useSearchParams()
  const status = FILTERS.find((f) => f === sp.get('status')) ?? 'open'
  const [q, setQ] = useState('')
  const [data, setData] = useState<{ items: IncidentSummary[]; counts: Record<IncidentStatus, number> } | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    const t = window.setTimeout(() => api.incidents(status, q.trim()).then(setData, (e: Error) => setError(e.message)), 200)
    return () => window.clearTimeout(t)
  }, [status, q])
  if (!user) return null
  return (
    <div className="mx-auto max-w-[1500px] space-y-4 px-6 py-6">
      <div>
        <h2 className="text-xl font-semibold">Incidents</h2>
        <p className="mt-1 text-sm text-fg-muted">Raised automatically when an investigation is escalated. Senior analysts drive containment and resolution; everyone can document.</p>
      </div>
      {data && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {(['active', 'contained', 'resolved', 'closed'] as IncidentStatus[]).map((s) => (
            <div key={s} className="rounded-lg border border-line bg-surface px-4 py-3">
              <div className="text-[11px] uppercase tracking-wider text-fg-subtle">{INCIDENT_STATUS_LABEL[s]}</div>
              <div className="mt-1 font-mono text-2xl">{data.counts[s]}</div>
            </div>
          ))}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-3">
        <Segmented label="Status" value={status} onChange={(v) => setSp(v === 'open' ? {} : { status: v })}
          options={[{ value: 'open', label: 'Open' }, { value: 'resolved', label: 'Resolved' }, { value: 'closed', label: 'Closed' }, { value: 'all', label: 'All' }]} />
        <div className="w-72"><Input aria-label="Search incidents" placeholder="Search title or ID" value={q} onChange={(e) => setQ(e.target.value)} /></div>
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {!data ? <div className="flex justify-center p-10"><Spinner /></div> : data.items.length === 0 ? (
        <EmptyState icon={Flame} title="No incidents in this view">Incidents appear when an investigation is submitted with “Escalate to Tier 2”.</EmptyState>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-line bg-surface">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
                <th className="px-4 py-2.5 font-medium">Incident</th><th className="px-3 py-2.5 font-medium">Severity</th>
                <th className="px-3 py-2.5 font-medium">Status</th><th className="px-3 py-2.5 font-medium">Affected</th>
                <th className="px-3 py-2.5 font-medium">Owner</th><th className="px-3 py-2.5 font-medium">Raised</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((i) => (
                <tr key={i.public_id} className="border-b border-line/60 hover:bg-surface-2">
                  <td className="px-4 py-2.5"><Link to={`/incidents/${i.public_id}`} className="font-mono text-xs text-accent hover:underline">{i.public_id}</Link>
                    <div className="truncate">{i.title}</div></td>
                  <td className="px-3 py-2.5"><SeverityBadge severity={i.severity} /></td>
                  <td className="px-3 py-2.5"><IncidentStatusBadge status={i.status} /></td>
                  <td className="px-3 py-2.5 font-mono text-xs text-fg-muted">{[...i.affected_users, ...i.affected_hosts].slice(0, 3).join(', ') || '–'}</td>
                  <td className="px-3 py-2.5 text-xs">{i.owner?.full_name ?? <span className="text-fg-subtle">Unassigned</span>}</td>
                  <td className="whitespace-nowrap px-3 py-2.5 text-xs text-fg-muted">{formatDateTime(i.created_at, user.timezone)}<span className="block text-fg-subtle">{timeAgo(i.created_at)}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

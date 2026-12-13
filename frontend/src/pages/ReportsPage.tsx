import { FileText } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { Callout } from '../components/ui/Callout'
import { EmptyState } from '../components/ui/EmptyState'
import { Spinner } from '../components/ui/Spinner'
import { Segmented } from '../components/ui/Tabs'
import { api } from '../lib/api'
import { formatDateTime } from '../lib/format'
import type { ReportSummary } from '../lib/types'

export function ReportsPage() {
  const { user } = useAuth()
  const [sp, setSp] = useSearchParams()
  const scope = sp.get('scope') === 'mine' ? 'mine' : 'all'
  const [items, setItems] = useState<ReportSummary[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => { api.reports(scope).then((r) => setItems(r.items), (e: Error) => setError(e.message)) }, [scope])
  if (!user) return null
  return (
    <div className="mx-auto max-w-[1500px] space-y-4 px-6 py-6">
      <div>
        <h2 className="text-xl font-semibold">SOC Reports</h2>
        <p className="mt-1 text-sm text-fg-muted">Incident and case reports with ten standard sections. Start one from a case or an incident; factual sections are filled from the records.</p>
      </div>
      <Segmented label="Scope" value={scope} onChange={(v) => setSp(v === 'all' ? {} : { scope: v })} options={[{ value: 'all', label: 'All reports' }, { value: 'mine', label: 'Mine' }]} />
      {error && <Callout tone="error">{error}</Callout>}
      {!items ? <div className="flex justify-center p-10"><Spinner /></div> : items.length === 0 ? (
        <EmptyState icon={FileText} title="No reports yet">Open a <Link to="/cases" className="text-accent hover:underline">case</Link> or an <Link to="/incidents" className="text-accent hover:underline">incident</Link> and choose “Write report”.</EmptyState>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-line bg-surface">
          <table className="w-full text-sm">
            <thead><tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
              <th className="px-4 py-2.5 font-medium">Report</th><th className="px-3 py-2.5 font-medium">Source</th><th className="px-3 py-2.5 font-medium">Status</th>
              <th className="px-3 py-2.5 font-medium">Quality</th><th className="px-3 py-2.5 font-medium">Author</th><th className="px-3 py-2.5 font-medium">Updated</th><th className="px-3 py-2.5" /></tr></thead>
            <tbody>
              {items.map((r) => (
                <tr key={r.public_id} className="border-b border-line/60 hover:bg-surface-2">
                  <td className="px-4 py-2.5"><Link to={`/reports/${r.public_id}`} className="font-mono text-xs text-accent hover:underline">{r.public_id}</Link><div className="truncate">{r.title}</div></td>
                  <td className="px-3 py-2.5 text-xs"><Link to={`/${r.source.kind === 'case' ? 'cases' : 'incidents'}/${r.source.public_id}`} className="font-mono hover:underline">{r.source.public_id}</Link></td>
                  <td className="px-3 py-2.5 text-xs"><span className={r.status === 'final' ? 'text-emerald-300' : 'text-amber-300'}>{r.status === 'final' ? 'Final' : 'Draft'}</span></td>
                  <td className="px-3 py-2.5 font-mono text-xs">{r.quality_score !== null ? `${r.quality_score}/100` : '–'}</td>
                  <td className="px-3 py-2.5 text-xs">{r.author?.full_name}</td>
                  <td className="whitespace-nowrap px-3 py-2.5 text-xs text-fg-muted">{formatDateTime(r.finalized_at ?? r.updated_at, user.timezone)}</td>
                  <td className="px-3 py-2.5 text-right"><a href={api.reportPdfUrl(r.public_id)} className="text-xs text-accent hover:underline">PDF</a></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

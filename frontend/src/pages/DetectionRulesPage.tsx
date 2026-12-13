import { FlaskConical } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { RulesTable } from '../components/rules/RulesTable'
import { RunsTable } from '../components/rules/RunsTable'
import { SigmaImport } from '../components/rules/SigmaImport'
import { Tabs } from '../components/ui/Tabs'

type Tab = 'rules' | 'sigma' | 'runs'
const TABS: { value: Tab; label: string }[] = [
  { value: 'rules', label: 'Rules' },
  { value: 'sigma', label: 'Sigma import' },
  { value: 'runs', label: 'Detection runs' },
]

export function DetectionRulesPage() {
  const { user } = useAuth()
  const [sp, setSp] = useSearchParams()
  const raw = sp.get('tab')
  const tab: Tab = raw === 'sigma' || raw === 'runs' ? raw : 'rules'
  if (!user) return null
  const canManage = user.permissions.includes('rules:manage')
  return (
    <div className="mx-auto max-w-[1400px] space-y-4 px-6 py-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">Detection Rules</h2>
          <p className="mt-1 text-sm text-fg-muted">
            Correlation rules evaluated against normalized events after every ingestion. Each alert records the rule version that produced it.
          </p>
        </div>
        <Link to="/detection-rules/lab" className="inline-flex h-9 items-center gap-2 rounded-md border border-line-strong bg-surface-3 px-3 text-sm hover:bg-[#1e2935]">
          <FlaskConical className="size-4" aria-hidden /> Testing Lab
        </Link>
      </div>
      <Tabs label="Detection rule sections" tabs={TABS} value={tab} onChange={(t) => setSp(t === 'rules' ? {} : { tab: t })} />
      {tab === 'rules' && <RulesTable />}
      {tab === 'sigma' && <SigmaImport canManage={canManage} timeZone={user.timezone} />}
      {tab === 'runs' && <RunsTable canManage={canManage} timeZone={user.timezone} />}
    </div>
  )
}

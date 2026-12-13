import { useSearchParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { AlertQueue } from '../components/alerts/AlertQueue'
import { SlaPolicyPanel } from '../components/alerts/SlaPolicyPanel'
import { Tabs } from '../components/ui/Tabs'

type Tab = 'queue' | 'policy'

export function AlertQueuePage() {
  const { user } = useAuth()
  const [sp, setSp] = useSearchParams()
  const tab: Tab = sp.get('tab') === 'policy' ? 'policy' : 'queue'
  if (!user) return null
  return (
    <div className="mx-auto max-w-[1500px] space-y-4 px-6 py-6">
      <div>
        <h2 className="text-xl font-semibold">Alert Queue</h2>
        <p className="mt-1 text-sm text-fg-muted">
          Alerts raised by detection rules, ordered by priority and SLA. Acknowledge what you pick up, then open an investigation.
        </p>
      </div>
      <Tabs label="Alert queue sections" value={tab} onChange={(t) => setSp(t === 'queue' ? {} : { tab: t })}
        tabs={[{ value: 'queue', label: 'Queue' }, { value: 'policy', label: 'SLA & priority policy' }]} />
      {tab === 'queue' ? (
        <AlertQueue user={user} />
      ) : (
        <SlaPolicyPanel canManage={user.permissions.includes('sla:manage')} timeZone={user.timezone} language={user.explanation_language} />
      )}
    </div>
  )
}

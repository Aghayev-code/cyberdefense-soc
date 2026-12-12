import { useCallback, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { BatchDrawer } from '../components/logs/BatchDrawer'
import { EventsTab } from '../components/logs/EventsTab'
import { IngestionTab } from '../components/logs/IngestionTab'
import { ReferenceTab } from '../components/logs/ReferenceTab'
import { Tabs } from '../components/ui/Tabs'

type Tab = 'events' | 'ingestion' | 'reference'
const TABS: { value: Tab; label: string }[] = [
  { value: 'events', label: 'Events' },
  { value: 'ingestion', label: 'Ingestion' },
  { value: 'reference', label: 'Windows Event IDs' },
]

export function LogExplorerPage() {
  const { user } = useAuth()
  const [sp, setSp] = useSearchParams()
  const [batchId, setBatchId] = useState<string | null>(null)
  const [refreshKey, setRefreshKey] = useState(0)
  const raw = sp.get('tab')
  const tab: Tab = raw === 'ingestion' || raw === 'reference' ? raw : 'events'
  const closeBatch = useCallback(() => setBatchId(null), [])
  if (!user) return null

  const selectTab = (t: Tab) =>
    setSp((prev) => {
      // keep event filters when returning to the Events tab; other tabs carry no query state
      const next = t === 'events' ? new URLSearchParams(prev) : new URLSearchParams()
      if (t === 'events') next.delete('tab')
      else next.set('tab', t)
      return next
    })

  return (
    <div className="mx-auto max-w-[1400px] space-y-4 px-6 py-6">
      <div>
        <h2 className="text-xl font-semibold">Log Explorer</h2>
        <p className="mt-1 text-sm text-fg-muted">
          Search normalized security events, inspect the original raw logs, and manage log ingestion.
        </p>
      </div>
      <Tabs label="Log Explorer sections" tabs={TABS} value={tab} onChange={selectTab} />
      {tab === 'events' && <EventsTab timeZone={user.timezone} onOpenBatch={setBatchId} />}
      {tab === 'ingestion' && (
        <IngestionTab timeZone={user.timezone} canIngest={user.permissions.includes('logs:ingest')} onOpenBatch={setBatchId} refreshKey={refreshKey} />
      )}
      {tab === 'reference' && <ReferenceTab language={user.explanation_language} />}
      <BatchDrawer
        batchId={batchId}
        timeZone={user.timezone}
        canPurge={user.permissions.includes('logs:purge')}
        onClose={closeBatch}
        onPurged={() => setRefreshKey((k) => k + 1)}
      />
    </div>
  )
}

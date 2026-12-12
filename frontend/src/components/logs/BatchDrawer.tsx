import { Trash2 } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { CATEGORY_LABEL } from '../../config/soc'
import { api } from '../../lib/api'
import { formatBytes, formatNumber, formatTimestamp } from '../../lib/format'
import type { BatchDetail } from '../../lib/types'
import { OriginBadge } from '../soc/badges'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { Drawer } from '../ui/Drawer'
import { Spinner } from '../ui/Spinner'
import { BatchStatusText } from './BatchStatus'

export function BatchDrawer({ batchId, timeZone, canPurge, onClose, onPurged }: {
  batchId: string | null
  timeZone: string
  canPurge: boolean
  onClose: () => void
  onPurged: () => void
}) {
  const [batch, setBatch] = useState<BatchDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [confirm, setConfirm] = useState(false)
  const [purging, setPurging] = useState(false)

  useEffect(() => {
    if (!batchId) return
    let active = true
    setBatch(null)
    setError(null)
    setConfirm(false)
    api.batch(batchId).then(
      (b) => active && setBatch(b),
      (err: Error) => active && setError(err.message),
    )
    return () => {
      active = false
    }
  }, [batchId])

  const purge = async () => {
    if (!batch) return
    setPurging(true)
    try {
      await api.purgeBatch(batch.public_id)
      onPurged()
      onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Purge failed.')
    } finally {
      setPurging(false)
      setConfirm(false)
    }
  }

  return (
    <Drawer open={batchId !== null} onClose={onClose} title={<span className="font-mono">{batchId}</span>}>
      {error && <div className="p-5"><Callout tone="error">{error}</Callout></div>}
      {!batch && !error && <div className="flex justify-center p-10"><Spinner /></div>}
      {batch && (
        <div className="space-y-5 p-5 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <OriginBadge origin={batch.origin} />
            <BatchStatusText status={batch.status} />
          </div>
          {batch.error_message && <Callout tone="error">{batch.error_message}</Callout>}
          <dl className="grid grid-cols-[150px_1fr] gap-x-3 gap-y-1.5 text-xs">
            <dt className="text-fg-subtle">File</dt><dd className="break-all font-mono">{batch.filename}</dd>
            <dt className="text-fg-subtle">Log source</dt><dd>{CATEGORY_LABEL[batch.category]} · {batch.file_format.toUpperCase()}</dd>
            <dt className="text-fg-subtle">Size</dt><dd>{formatBytes(batch.file_size_bytes)}</dd>
            <dt className="text-fg-subtle">SHA-256</dt><dd className="break-all font-mono text-fg-muted">{batch.sha256}</dd>
            <dt className="text-fg-subtle">Naive timestamps as</dt><dd>{batch.default_timezone}</dd>
            {batch.default_hostname && <><dt className="text-fg-subtle">Default host</dt><dd className="font-mono">{batch.default_hostname}</dd></>}
            <dt className="text-fg-subtle">Records</dt>
            <dd>
              {formatNumber(batch.total_records)} read · <span className="text-emerald-300">{formatNumber(batch.accepted_records)} accepted</span> ·{' '}
              <span className={batch.rejected_records ? 'text-rose-300' : ''}>{formatNumber(batch.rejected_records)} rejected</span> ·{' '}
              {formatNumber(batch.warning_records)} with warnings
            </dd>
            <dt className="text-fg-subtle">Event time span</dt>
            <dd>{batch.first_event_at ? `${formatTimestamp(batch.first_event_at, timeZone)} → ${formatTimestamp(batch.last_event_at, timeZone)}` : '—'}</dd>
            <dt className="text-fg-subtle">Ingested</dt>
            <dd>{formatTimestamp(batch.started_at, timeZone)} by {batch.uploaded_by_name ?? 'unknown'}</dd>
            {batch.notes && <><dt className="text-fg-subtle">Notes</dt><dd>{batch.notes}</dd></>}
          </dl>

          {batch.accepted_records > 0 && (
            <Link to={`/logs?batch=${batch.public_id}`} onClick={onClose} className="inline-block text-sm text-accent hover:underline">
              View the {formatNumber(batch.accepted_records)} events from this batch →
            </Link>
          )}

          <div>
            <h3 className="mb-2 text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
              Rejected records ({formatNumber(batch.rejected_records)})
            </h3>
            {batch.errors.length === 0 ? (
              <p className="text-xs text-fg-subtle">Every record was parsed.</p>
            ) : (
              <>
                {batch.rejected_records > batch.errors.length && (
                  <p className="mb-2 text-xs text-fg-subtle">Showing the first {formatNumber(batch.stored_error_limit)} rejections.</p>
                )}
                <div className="overflow-hidden rounded-md border border-line">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-line text-left text-fg-subtle">
                        <th className="px-3 py-1.5 font-medium">Record</th>
                        <th className="px-3 py-1.5 font-medium">Reason</th>
                        <th className="px-3 py-1.5 font-medium">Raw excerpt</th>
                      </tr>
                    </thead>
                    <tbody>
                      {batch.errors.map((e) => (
                        <tr key={e.record_number} className="border-b border-line/60 align-top last:border-0">
                          <td className="px-3 py-1.5 font-mono">#{e.record_number}</td>
                          <td className="px-3 py-1.5 text-rose-200">{e.reason}</td>
                          <td className="max-w-60 break-all px-3 py-1.5 font-mono text-fg-muted">{e.raw_excerpt}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>

          {canPurge && batch.accepted_records > 0 && (
            <div className="rounded-md border border-rose-900/60 p-4">
              <h3 className="text-sm font-medium">Purge batch</h3>
              <p className="mt-1 text-xs text-fg-muted">
                Permanently deletes the {formatNumber(batch.accepted_records)} events from this batch. Blocked if any event is
                evidence in an alert. The action is recorded in the audit log.
              </p>
              {confirm ? (
                <div className="mt-3 flex gap-2">
                  <Button variant="danger" size="sm" loading={purging} onClick={() => void purge()}>Confirm purge</Button>
                  <Button variant="ghost" size="sm" onClick={() => setConfirm(false)}>Cancel</Button>
                </div>
              ) : (
                <Button className="mt-3" variant="secondary" size="sm" onClick={() => setConfirm(true)}>
                  <Trash2 className="size-3.5" aria-hidden /> Purge events…
                </Button>
              )}
            </div>
          )}
        </div>
      )}
    </Drawer>
  )
}

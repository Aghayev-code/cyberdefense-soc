import { Copy, Filter } from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { CATEGORY_LABEL } from '../../config/soc'
import { api } from '../../lib/api'
import { formatBytes, formatTimestamp } from '../../lib/format'
import type { EventDetail } from '../../lib/types'
import { OriginBadge, SeverityBadge, StatusText } from '../soc/badges'
import { Callout } from '../ui/Callout'
import { Drawer } from '../ui/Drawer'
import { Spinner } from '../ui/Spinner'

export type Pivot = { key: string; value: string; label: string }

export function EventDetailDrawer({ eventId, timeZone, onClose, onPivot, onOpenBatch }: {
  eventId: string | null
  timeZone: string
  onClose: () => void
  onPivot: (pivot: Pivot) => void
  onOpenBatch: (batchId: string) => void
}) {
  const [event, setEvent] = useState<EventDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (!eventId) return
    let active = true
    setEvent(null)
    setError(null)
    api.event(eventId).then(
      (e) => active && setEvent(e),
      (err: Error) => active && setError(err.message),
    )
    return () => {
      active = false
    }
  }, [eventId])

  const copyRaw = async () => {
    if (!event) return
    try {
      await navigator.clipboard.writeText(event.raw_message)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    } catch {
      setCopied(false)
    }
  }

  const pivots: Pivot[] = event
    ? ([
        event.source_ip && { key: 'ip', value: event.source_ip, label: `IP ${event.source_ip}` },
        event.destination_ip && event.destination_ip !== event.source_ip && { key: 'ip', value: event.destination_ip, label: `IP ${event.destination_ip}` },
        event.username && { key: 'username', value: event.username, label: `User ${event.username}` },
        event.hostname && { key: 'hostname', value: event.hostname, label: `Host ${event.hostname}` },
        event.event_code && { key: 'event_code', value: event.event_code, label: `Event code ${event.event_code}` },
      ].filter(Boolean) as Pivot[])
    : []

  return (
    <Drawer open={eventId !== null} onClose={onClose} title={<span className="font-mono">{eventId}</span>}>
      {error && <div className="p-5"><Callout tone="error">{error}</Callout></div>}
      {!event && !error && <div className="flex justify-center p-10"><Spinner /></div>}
      {event && (
        <div className="space-y-5 p-5 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={event.severity} />
            <OriginBadge origin={event.origin} />
            <span className="text-xs text-fg-subtle">{CATEGORY_LABEL[event.category]} · {event.data_source}</span>
          </div>
          <p className="text-fg">{event.message}</p>

          {event.parse_warnings && event.parse_warnings.length > 0 && (
            <Callout tone="warning" title="Parser warnings">
              <ul className="list-disc pl-4 text-xs">{event.parse_warnings.map((w) => <li key={w}>{w}</li>)}</ul>
            </Callout>
          )}

          {pivots.length > 0 && (
            <div>
              <h3 className="mb-2 text-[11px] font-medium uppercase tracking-wider text-fg-subtle">Pivot in Log Explorer</h3>
              <div className="flex flex-wrap gap-1.5">
                {pivots.map((p) => (
                  <button key={p.label} type="button" onClick={() => onPivot(p)}
                    className="inline-flex items-center gap-1 rounded border border-line-strong px-2 py-1 font-mono text-xs text-fg-muted hover:border-accent hover:text-fg">
                    <Filter className="size-3" aria-hidden /> {p.label}
                  </button>
                ))}
              </div>
            </div>
          )}

          <Section title="Normalized fields">
            <Row k="Event time" v={<>{formatTimestamp(event.timestamp, timeZone)} <span className="text-fg-subtle">({timeZone})</span></>} />
            <Row k="Ingested" v={formatTimestamp(event.ingested_at, timeZone)} />
            <Row k="Event type" v={event.event_type} />
            <Row k="Event code" v={event.event_code} />
            <Row k="Action" v={event.action} />
            <Row k="Outcome" v={<StatusText status={event.status} />} />
            <Row k="Source" v={join(event.source_ip, event.source_port)} />
            <Row k="Destination" v={join(event.destination_ip, event.destination_port)} />
            <Row k="Protocol" v={event.protocol} />
            <Row k="User" v={event.username} />
            <Row k="Host" v={event.hostname} />
            <Row k="Process" v={event.process_name} />
            <Row k="Command line" v={event.command_line} />
            <Row k="HTTP" v={event.http_method ? `${event.http_method} ${event.url ?? ''} → ${event.http_status ?? '?'}` : null} />
            <Row k="User agent" v={event.user_agent} />
            <Row k="Bytes out / in" v={event.bytes_out !== null || event.bytes_in !== null ? `${formatBytes(event.bytes_out)} / ${formatBytes(event.bytes_in)}` : null} />
          </Section>

          {event.extra && Object.keys(event.extra).length > 0 && (
            <Section title="Additional source fields">
              {Object.entries(event.extra).map(([k, v]) => (
                <Row key={k} k={k} v={typeof v === 'object' ? JSON.stringify(v) : String(v)} />
              ))}
            </Section>
          )}

          <div>
            <div className="mb-2 flex items-center justify-between">
              <h3 className="text-[11px] font-medium uppercase tracking-wider text-fg-subtle">Raw log (as received)</h3>
              <button type="button" onClick={() => void copyRaw()} className="inline-flex items-center gap-1 text-xs text-fg-muted hover:text-fg">
                <Copy className="size-3" aria-hidden /> {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-md border border-line bg-canvas p-3 font-mono text-xs text-fg-muted">
              {event.raw_message}
            </pre>
          </div>

          <Section title="Provenance">
            <Row k="Batch" v={
              <button type="button" className="font-mono text-accent hover:underline" onClick={() => onOpenBatch(event.batch.public_id)}>
                {event.batch.public_id}
              </button>
            } />
            <Row k="File" v={`${event.batch.filename} (${event.batch.file_format.toUpperCase()}, record #${event.record_number})`} />
            <Row k="Related alerts" v={event.related_alert_ids.length ? event.related_alert_ids.join(', ') : 'None'} />
          </Section>
        </div>
      )}
    </Drawer>
  )
}

function join(ip: string | null, port: number | null): string | null {
  if (!ip && port === null) return null
  return port !== null ? `${ip ?? '?'}:${port}` : ip
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div>
      <h3 className="mb-2 text-[11px] font-medium uppercase tracking-wider text-fg-subtle">{title}</h3>
      <dl className="divide-y divide-line rounded-md border border-line">{children}</dl>
    </div>
  )
}

function Row({ k, v }: { k: string; v: ReactNode }) {
  if (v === null || v === undefined || v === '') return null
  return (
    <div className="grid grid-cols-[140px_1fr] gap-3 px-3 py-1.5 text-xs">
      <dt className="text-fg-subtle">{k}</dt>
      <dd className="break-all font-mono text-fg">{v}</dd>
    </div>
  )
}

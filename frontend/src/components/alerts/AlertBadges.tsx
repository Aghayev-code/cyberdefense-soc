import { AlarmClock, CheckCircle2, CircleAlert, Clock, XCircle } from 'lucide-react'
import { cn } from '../../lib/cn'
import { formatDuration } from '../../lib/format'
import { ALERT_STATUS_LABEL, PRIORITY_HELP } from '../../config/alerts'
import type { AlertStatus, Priority, SlaInfo } from '../../lib/types'


const PRIORITY_STYLE: Record<Priority, string> = {
  P1: 'border-[color:var(--color-sev-critical)] text-[color:var(--color-sev-critical)]',
  P2: 'border-[color:var(--color-sev-high)] text-[color:var(--color-sev-high)]',
  P3: 'border-[color:var(--color-sev-medium)] text-[color:var(--color-sev-medium)]',
  P4: 'border-line-strong text-fg-muted',
}

export function PriorityBadge({ priority, score }: { priority: Priority; score?: number }) {
  return (
    <span title={PRIORITY_HELP[priority] + (score !== undefined ? ` (score ${score}/100)` : '')}
      className={cn('inline-flex min-w-8 justify-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold leading-none', PRIORITY_STYLE[priority])}>
      {priority}
    </span>
  )
}

const STATUS_STYLE: Record<AlertStatus, string> = {
  new: 'bg-sky-950 text-sky-300 border-sky-900',
  acknowledged: 'bg-surface-3 text-fg border-line-strong',
  investigating: 'bg-violet-950 text-violet-300 border-violet-900',
  escalated: 'bg-rose-950 text-rose-300 border-rose-900',
  resolved: 'bg-emerald-950 text-emerald-300 border-emerald-900',
  closed: 'bg-surface-2 text-fg-subtle border-line',
}

export function AlertStatusBadge({ status }: { status: AlertStatus }) {
  return (
    <span className={cn('inline-flex whitespace-nowrap rounded border px-1.5 py-0.5 text-[11px] font-medium leading-none', STATUS_STYLE[status])}>
      {ALERT_STATUS_LABEL[status]}
    </span>
  )
}

/** Response SLA state. `now` lets the queue tick the countdown without refetching. */
export function SlaIndicator({ sla, fetchedAt, now, compact }: { sla: SlaInfo; fetchedAt?: number; now?: number; compact?: boolean }) {
  let remaining = sla.remaining_seconds
  if (remaining !== null && fetchedAt && now) remaining -= Math.max(0, Math.floor((now - fetchedAt) / 1000))
  let status = sla.status
  if (remaining !== null && remaining < 0 && (status === 'on_track' || status === 'at_risk')) status = 'breached'
  const map = {
    on_track: { icon: Clock, cls: 'text-fg-muted', label: remaining !== null ? `${formatDuration(remaining)} left` : 'On track' },
    at_risk: { icon: AlarmClock, cls: 'text-amber-300', label: remaining !== null ? `${formatDuration(remaining)} left` : 'At risk' },
    breached: { icon: CircleAlert, cls: 'text-rose-300', label: remaining !== null ? `Overdue ${formatDuration(-remaining)}` : 'Breached' },
    met: { icon: CheckCircle2, cls: 'text-emerald-300', label: 'SLA met' },
    missed: { icon: XCircle, cls: 'text-rose-300', label: 'SLA missed' },
    'n/a': { icon: Clock, cls: 'text-fg-subtle', label: 'No SLA' },
  }[status]
  const Icon = map.icon
  const word = status === 'at_risk' ? 'At risk · ' : ''
  return (
    <span className={cn('inline-flex items-center gap-1 whitespace-nowrap text-xs', map.cls)} title={`Response SLA: ${status.replace('_', ' ')}`}>
      <Icon className="size-3.5 shrink-0" aria-hidden />
      {compact ? map.label : word + map.label}
    </span>
  )
}


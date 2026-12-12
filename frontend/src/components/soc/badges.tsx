import { ORIGIN_HELP, ORIGIN_LABEL, SEVERITY_COLOR, SEVERITY_LABEL, STATUS_LABEL } from '../../config/soc'
import { cn } from '../../lib/cn'
import type { DataOrigin, EventStatus, Severity } from '../../lib/types'

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-fg', className)}>
      <span className="size-2 shrink-0 rounded-sm" style={{ background: SEVERITY_COLOR[severity] }} aria-hidden />
      {SEVERITY_LABEL[severity]}
    </span>
  )
}

const ORIGIN_STYLE: Record<DataOrigin, string> = {
  imported: 'border-line-strong text-fg-muted',
  synthetic: 'border-violet-900 text-violet-300',
  generated: 'border-teal-900 text-teal-300',
}

export function OriginBadge({ origin }: { origin: DataOrigin }) {
  return (
    <span
      title={ORIGIN_HELP[origin]}
      className={cn('inline-flex whitespace-nowrap rounded border px-1.5 py-0.5 text-[10.5px] font-medium leading-none', ORIGIN_STYLE[origin])}
    >
      {ORIGIN_LABEL[origin]}
    </span>
  )
}

export function StatusText({ status }: { status: EventStatus }) {
  return (
    <span className={cn('text-xs', status === 'failure' ? 'text-rose-300' : status === 'success' ? 'text-fg-muted' : 'text-fg-subtle')}>
      {STATUS_LABEL[status]}
    </span>
  )
}

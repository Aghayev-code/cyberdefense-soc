import type { ReactNode } from 'react'
import { CASE_STATUS_LABEL, CASE_STATUS_STYLE, INCIDENT_STATUS_LABEL, INCIDENT_STATUS_STYLE } from '../../config/cases'
import { cn } from '../../lib/cn'
import type { CaseStatus, IncidentStatus } from '../../lib/types'

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  return <span className={cn('inline-flex rounded border px-1.5 py-0.5 text-[11px] font-medium', INCIDENT_STATUS_STYLE[status])}>{INCIDENT_STATUS_LABEL[status]}</span>
}

export function CaseStatusBadge({ status }: { status: CaseStatus }) {
  return <span className={cn('inline-flex rounded border px-1.5 py-0.5 text-[11px] font-medium', CASE_STATUS_STYLE[status])}>{CASE_STATUS_LABEL[status]}</span>
}

export function Section({ title, actions, children, className }: { title: string; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={cn('rounded-lg border border-line bg-surface', className)}>
      <header className="flex items-center justify-between gap-2 border-b border-line px-4 py-2.5">
        <h3 className="text-sm font-semibold">{title}</h3>
        {actions}
      </header>
      <div className="px-4 py-3">{children}</div>
    </section>
  )
}

export const textareaClass = 'w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-sm outline-none focus:border-accent disabled:opacity-60'

import type { CaseStatus, IncidentStatus } from '../lib/types'

export const INCIDENT_STATUS_LABEL: Record<IncidentStatus, string> = {
  active: 'Active',
  contained: 'Contained',
  resolved: 'Resolved',
  closed: 'Closed',
}

export const INCIDENT_STATUS_STYLE: Record<IncidentStatus, string> = {
  active: 'border-red-700/60 bg-red-950/40 text-red-200',
  contained: 'border-amber-700/60 bg-amber-950/30 text-amber-200',
  resolved: 'border-emerald-700/60 bg-emerald-950/30 text-emerald-200',
  closed: 'border-line-strong bg-surface-3 text-fg-muted',
}

export const INCIDENT_ACTION: Record<IncidentStatus, { label: string; help: string }> = {
  active: { label: 'Reopen', help: 'The threat is still present or returned; containment must be repeated.' },
  contained: { label: 'Mark contained', help: 'The threat can no longer spread or act (host isolated, account disabled), but recovery is not finished.' },
  resolved: { label: 'Resolve', help: 'Eradication and recovery are complete. The escalated alerts behind the incident are resolved too.' },
  closed: { label: 'Close', help: 'Post-incident review is done; the record becomes read-only.' },
}

export const CASE_STATUS_LABEL: Record<CaseStatus, string> = {
  open: 'Open',
  in_progress: 'In progress',
  pending_review: 'Pending review',
  closed: 'Closed',
}

export const CASE_STATUS_STYLE: Record<CaseStatus, string> = {
  open: 'border-sky-700/60 bg-sky-950/30 text-sky-200',
  in_progress: 'border-indigo-700/60 bg-indigo-950/30 text-indigo-200',
  pending_review: 'border-amber-700/60 bg-amber-950/30 text-amber-200',
  closed: 'border-line-strong bg-surface-3 text-fg-muted',
}

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'] as const

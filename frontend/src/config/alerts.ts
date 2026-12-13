import type { AlertStatus, Priority, SlaInfo } from '../lib/types'

export const ALERT_STATUS_LABEL: Record<AlertStatus, string> = {
  new: 'New',
  acknowledged: 'Acknowledged',
  investigating: 'Investigating',
  escalated: 'Escalated',
  resolved: 'Resolved',
  closed: 'Closed',
}

export const PRIORITY_HELP: Record<Priority, string> = {
  P1: 'P1 · Critical priority: respond immediately',
  P2: 'P2 · High priority',
  P3: 'P3 · Medium priority',
  P4: 'P4 · Low priority',
}

export const ACK_LABEL: Record<SlaInfo['ack_status'], string> = {
  pending: 'Awaiting acknowledgement',
  breached: 'Acknowledgement overdue',
  met: 'Acknowledged within SLA',
  missed: 'Acknowledged late',
  'n/a': 'No acknowledgement target',
}

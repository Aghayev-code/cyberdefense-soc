import type { DataOrigin, EventStatus, LogCategory, Severity } from '../lib/types'

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'informational']

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  informational: 'Info',
}

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: 'var(--color-sev-critical)',
  high: 'var(--color-sev-high)',
  medium: 'var(--color-sev-medium)',
  low: 'var(--color-sev-low)',
  informational: 'var(--color-sev-info)',
}

export const CATEGORY_LABEL: Record<LogCategory, string> = {
  windows: 'Windows Event Logs',
  linux_auth: 'Linux Authentication',
  application: 'Application',
  firewall: 'Firewall',
  network: 'Network',
  web: 'Web Server',
}

export const CATEGORIES = Object.keys(CATEGORY_LABEL) as LogCategory[]

export const ORIGIN_LABEL: Record<DataOrigin, string> = {
  imported: 'Imported',
  synthetic: 'Synthetic sample',
  generated: 'Lab generated',
}

export const ORIGIN_HELP: Record<DataOrigin, string> = {
  imported: 'Uploaded by an analyst from a file.',
  synthetic: 'Curated synthetic sample dataset shipped with the platform.',
  generated: 'Produced by the platform lab traffic generator.',
}

export const STATUS_LABEL: Record<EventStatus, string> = { success: 'Success', failure: 'Failure', unknown: 'Unknown' }

export const AUDIT_ACTION_LABEL: Record<string, string> = {
  'log.ingest': 'ingested a log file',
  'log.sample_load': 'loaded a synthetic sample dataset',
  'log.generate': 'generated lab traffic',
  'log.purge': 'purged an ingestion batch',
  'rule.update': 'tuned a detection rule',
  'evidence.collect': 'collected evidence',
  'evidence.retract': 'retracted evidence',
  'evidence.verify': 'verified evidence integrity',
  'investigation.submit': 'submitted an investigation',
  'investigation.review': 'reviewed an investigation',
  'investigation.update': 'updated investigation notes',
  'intel.add': 'added a threat indicator',
  'incident.create': 'raised an incident',
  'incident.status': 'changed an incident status',
  'incident.note': 'added an incident note',
  'incident.containment': 'recorded a containment action',
  'incident.update': 'updated an incident',
  'case.create': 'opened a case',
  'case.update': 'updated a case',
  'case.link': 'linked records to a case',
  'case.unlink': 'removed a record from a case',
  'case.note': 'added a case note',
  'case.close': 'closed a case',
  'case.reopen': 'reopened a case',
  'report.create': 'started a report',
  'report.finalize': 'finalized a report',
  'report.export': 'exported a report PDF',
  'shift.start': 'started a shift',
  'scenario.start': 'started a training scenario',
  'scenario.complete': 'completed a training scenario',
  'learning.check': 'submitted a knowledge check',
  'detection.lab_test': 'tested a detection rule in the lab',
  'shift.end': 'ended a shift with handover',
  'shift.handover_ack': 'acknowledged a handover',
  'intel.update': 'changed a threat indicator',
  'rule.import': 'imported a Sigma rule',
  'rule.delete': 'deleted an imported rule',
  'detection.run': 'ran detection rules',
  'alert.acknowledge': 'acknowledged an alert',
  'alert.assign': 'changed an alert assignment',
  'alert.investigate': 'started an investigation',
  'alert.note': 'added an alert note',
  'alert.close': 'closed an alert after review',
  'alert.reopen': 'reopened an alert',
  'sla.update': 'changed the SLA policy',
}

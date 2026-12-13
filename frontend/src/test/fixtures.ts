import type { BatchSummary, DashboardData, EventSummary, Page } from '../lib/types'

export function emptyDashboard(): DashboardData {
  return {
    range: 'all',
    generated_at: '2026-12-12T10:00:00Z',
    window_start: null,
    window_end: '2026-12-12T10:00:00Z',
    bucket: 'hour',
    metrics: {
      total_events: 0, total_alerts: 0, critical_alerts: 0, high_alerts: 0, open_investigations: 0,
      active_incidents: 0, resolved_incidents: 0, mttd_seconds: null, mttd_sample_size: 0,
      mttr_seconds: null, mttr_sample_size: 0, avg_eps: null, peak_eps: null, eps_window_seconds: 0,
    },
    event_trend: [], alert_trend: [], alert_severity: [], event_severity: [], events_by_category: [],
    events_by_origin: {}, recent_events: [], recent_alerts: [], analyst_activity: [],
    data_coverage: { first_event_at: null, last_event_at: null, last_ingestion_at: null, events_in_database: 0 },
  }
}

export function populatedDashboard(): DashboardData {
  const d = emptyDashboard()
  d.metrics = { ...d.metrics, total_events: 1234, avg_eps: 0.0143, peak_eps: 6, eps_window_seconds: 86400 }
  d.event_trend = [
    { bucket: '2026-12-12T08:00:00Z', count: 1000 },
    { bucket: '2026-12-12T09:00:00Z', count: 234 },
  ]
  d.event_severity = [
    { severity: 'high', count: 4 },
    { severity: 'informational', count: 1230 },
  ]
  d.events_by_category = [{ category: 'windows', count: 1234 }]
  d.events_by_origin = { synthetic: 1234 }
  d.recent_events = [{
    public_id: 'EVT-0000000001', timestamp: '2026-12-12T09:30:00Z', severity: 'high', category: 'windows',
    event_type: 'authentication', action: 'logon_failed', hostname: 'WS-014', username: 'j.smith',
    source_ip: '203.0.113.7', message: 'An account failed to log on (4625)', origin: 'synthetic',
  }]
  d.analyst_activity = [{
    public_id: 'AUD-1', occurred_at: '2026-12-12T09:40:00Z', actor: 'Aysel Mammadova', action: 'log.sample_load',
    outcome: 'success', target_id: 'ING-0000000001', details: { filename: 'windows_security_sample.json', accepted: 401, rejected: 2 },
  }]
  d.data_coverage = { first_event_at: '2026-12-12T08:00:00Z', last_event_at: '2026-12-12T09:59:00Z', last_ingestion_at: '2026-12-12T09:40:00Z', events_in_database: 1234 }
  return d
}

export function batch(overrides: Partial<BatchSummary> = {}): BatchSummary {
  return {
    public_id: 'ING-0000000009', origin: 'imported', category: 'web', file_format: 'text', filename: 'access.log',
    file_size_bytes: 2048, sha256: 'a'.repeat(64), default_timezone: 'UTC', default_hostname: 'WEB-01',
    status: 'completed_with_errors', error_message: null, total_records: 3, accepted_records: 2, rejected_records: 1,
    warning_records: 0, first_event_at: '2026-12-12T08:00:00Z', last_event_at: '2026-12-12T08:05:00Z', notes: null,
    uploaded_by_name: 'Aysel Mammadova', started_at: '2026-12-12T09:00:00Z', completed_at: '2026-12-12T09:00:01Z', alerts_created: 0,
    ...overrides,
  }
}

export function eventPage(items: Partial<EventSummary>[] = []): Page<EventSummary> {
  return {
    total: items.length, page: 1, page_size: 50,
    items: items.map((o, i) => ({
      public_id: `EVT-00000000${i + 10}`, timestamp: '2026-12-12T09:00:00Z', ingested_at: '2026-12-12T09:10:00Z',
      origin: 'imported', category: 'windows', data_source: 'Microsoft-Windows-Security-Auditing', event_type: 'authentication',
      event_code: '4625', action: 'logon_failed', status: 'failure', severity: 'medium', source_ip: '203.0.113.7',
      source_port: null, destination_ip: null, destination_port: null, username: 'j.smith', hostname: 'WS-014',
      message: 'An account failed to log on', has_warnings: false, ...o,
    })),
  }
}

export const EMPTY_FACETS = { severity: [], category: [], origin: [], status: [], event_type: [] }

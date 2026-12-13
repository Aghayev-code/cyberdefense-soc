import type { EvidenceRecord, InvestigationWorkspace } from '../lib/types'

export const CONCLUSION_PARTS: InvestigationWorkspace['conclusion_parts'] = [
  { key: 'alert_summary', label: 'Alert summary', min: 20 }, { key: 'objective', label: 'Investigation objective', min: 20 },
  { key: 'evidence_summary', label: 'Evidence collected', min: 30 }, { key: 'timeline_findings', label: 'Timeline findings', min: 30 },
  { key: 'related_events', label: 'Related events', min: 10 }, { key: 'reasoning', label: 'Analyst reasoning', min: 80 },
  { key: 'next_steps', label: 'Recommended next steps', min: 20 },
]

export const FULL_CONCLUSION: InvestigationWorkspace['conclusion'] = Object.fromEntries(CONCLUSION_PARTS.map((p) => [p.key, `${p.label}: ${'detail '.repeat(15)}`]))

export function evidenceItem(o: Partial<EvidenceRecord> = {}): EvidenceRecord {
  return {
    public_id: 'EVD-1', evidence_type: 'log_event', source: 'windows · Security', source_ref: 'EVT-1', content: '{}', description: 'Encoded PowerShell launch',
    related_finding: '', collected_at: '2026-12-12T09:10:00Z', collected_by: null, sha256: 'a'.repeat(64), retracted_at: null, retraction_reason: null,
    relevance: null, important: false, analyst_notes: '', finding_ids: [], observed_at: '2026-12-12T09:00:00Z', username: 'j.smith', hostname: 'WS-014',
    custody: [{ action: 'collected', at: '2026-12-12T09:10:00Z', actor: null, sha256: 'a', details: {} }], ...o,
  }
}

export const WS = {
  public_id: 'INV-1', status: 'open', opened_at: '2026-12-12T09:05:00Z', submitted_at: null, analyst: null,
  alert: { public_id: 'ALT-1', title: 'PowerShell', severity: 'high', priority: 'P2', status: 'investigating', rule_id: 'CDS-DR-003' },
  verdict: null, score_total: null, outcome: null, evidence_count: 1, duration_seconds: null, can_edit: true,
  alert_detail: { public_id: 'ALT-1', title: 'PowerShell', severity: 'high', priority: 'P2', priority_score: 50, status: 'investigating', rule_id: 'CDS-DR-003',
    rule_title: 'PowerShell', category: 'windows', confidence: 'medium', mitre: [], entity_user: 'j.smith', entity_host: 'WS-014', entity_src_ip: null,
    entity_dst_ip: null, event_count: 1, created_at: '2026-12-12T09:03:00Z', first_event_at: '2026-12-12T09:00:00Z', last_event_at: '2026-12-12T09:00:00Z',
    assigned_to: null, sla: { status: 'on_track', ack_status: 'met', ack_due_at: null, due_at: null, remaining_seconds: 3600 }, attention: [],
    investigation_id: 'INV-1', resolution: null, description: '', rule: null, aggregate_value: 1, group_key: null, priority_factors: [], acknowledged_at: null,
    escalated_at: null, resolved_at: null, closed_at: null, assigned_at: null, events: [], events_total: 1, assets: [], identity: null, techniques: [],
    related_alerts: [], activity: [] },
  playbook: null, checklist: {}, notes: '', notes_updated_at: null, mitre_selected: [], correlation_judgements: {}, mitre_catalog: [],
  decisions: [], conclusion: {}, conclusion_parts: CONCLUSION_PARTS,
  findings: [{ id: 'F1', text: 'Word spawned encoded PowerShell', created_at: '' }],
  evidence: [evidenceItem()], timeline: [], source_info: null, destination_info: null, host_info: null,
  submission: null, evaluation: null, review: null, incident: null, scenario: null,
} as unknown as InvestigationWorkspace

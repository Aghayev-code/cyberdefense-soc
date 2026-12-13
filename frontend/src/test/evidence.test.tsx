import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { describeCustody, matchesFilter } from '../components/investigation/EvidenceParts'
import type { EvidenceRecord, InvestigationWorkspace } from '../lib/types'
import { makeUser, mockFetch, renderApp } from './utils'

const USER = makeUser({ permissions: ['events:read', 'alerts:read', 'alerts:triage', 'investigations:work', 'rules:read', 'profile:manage_own'] })

function item(o: Partial<EvidenceRecord> = {}): EvidenceRecord {
  return {
    public_id: 'EVD-1', evidence_type: 'log_event', source: 'windows · Security', source_ref: 'EVT-1', content: '{}', description: 'Encoded PowerShell launch',
    related_finding: '', collected_at: '2026-12-12T09:10:00Z', collected_by: null, sha256: 'a'.repeat(64), retracted_at: null, retraction_reason: null,
    relevance: null, important: false, analyst_notes: '', finding_ids: [], observed_at: '2026-12-12T09:00:00Z', username: 'j.smith', hostname: 'WS-014',
    custody: [{ action: 'collected', at: '2026-12-12T09:10:00Z', actor: null, sha256: 'a', details: {} }], ...o,
  }
}

const WS = {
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
  findings: [{ id: 'F1', text: 'Word spawned encoded PowerShell', created_at: '' }],
  evidence: [item()], timeline: [], source_info: null, destination_info: null, host_info: null,
  submission: null, evaluation: null, review: null, incident: null, scenario: null,
} as unknown as InvestigationWorkspace

describe('evidence helpers', () => {
  it('filters by relevance and describes the history in words', () => {
    expect(matchesFilter(item({ relevance: 'confirmed' }), 'confirmed')).toBe(true)
    expect(matchesFilter(item(), 'unclassified')).toBe(true)
    expect(matchesFilter(item({ important: true, retracted_at: 'x' }), 'important')).toBe(false)
    expect(matchesFilter(item({ retracted_at: 'x' }), 'retracted')).toBe(true)
    const text = describeCustody({ action: 'annotated', at: '', actor: null, sha256: '', details: {
      relevance: { from: null, to: 'supporting' }, important: { from: false, to: true }, findings: { from: [], to: ['F1'] } } }, (id) => id)
    expect(text).toBe('Relevance unclassified → Supporting; marked important; linked to F1.')
    expect(describeCustody({ action: 'verified', at: '', actor: null, sha256: '', details: { result: 'mismatch' } }, (id) => id)).toMatch(/FAILED/)
  })
})

describe('evidence panel', () => {
  it('classifies, flags, links a finding and shows unsupported findings', async () => {
    const sent: unknown[] = []
    let current = WS
    mockFetch((url, init) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: USER }
      if (url.endsWith('/evidence/EVD-1') && init?.method === 'PATCH') {
        const body = JSON.parse(String(init.body))
        sent.push(body)
        const e = current.evidence[0]!
        current = { ...current, evidence: [{ ...e, relevance: body.relevance ?? e.relevance, important: body.important ?? e.important, finding_ids: body.finding_ids ?? e.finding_ids }] }
        return { status: 200, body: current }
      }
      if (url.endsWith('/investigations/INV-1')) return { status: 200, body: current }
      return { status: 404, body: {} }
    })
    renderApp('/investigations/INV-1')
    const user = userEvent.setup()
    const panel = (await screen.findByRole('heading', { name: /Evidence Collection/ })).closest('section')!
    const findings = within(panel).getByRole('region', { name: 'Findings' })
    expect(within(findings).getByText('No evidence linked yet')).toBeInTheDocument()
    expect(within(panel).getByText('unclassified')).toBeInTheDocument()
    await user.click(within(panel).getByRole('button', { name: /EVD-1/ }))
    await user.click(within(panel).getByRole('radio', { name: /Supporting/ }))
    await waitFor(() => expect(sent).toContainEqual({ relevance: 'supporting' }))
    await user.click(within(panel).getByRole('button', { name: /Mark as important/ }))
    await waitFor(() => expect(sent).toContainEqual({ important: true }))
    await user.click(within(panel).getByRole('checkbox', { name: /Word spawned/ }))
    await waitFor(() => expect(sent).toContainEqual({ finding_ids: ['F1'] }))
    expect(await within(findings).findByText('Supported by EVD-1')).toBeInTheDocument()
    const groups = within(panel).getByRole('group', { name: 'Filter evidence' })
    await user.click(within(groups).getByRole('button', { name: /^Important/ }))
    expect(within(panel).getAllByText('EVD-1').length).toBeGreaterThan(0)
    await user.click(within(groups).getByRole('button', { name: /^Irrelevant/ }))
    expect(within(panel).getByText('No evidence in this group.')).toBeInTheDocument()
  })
})

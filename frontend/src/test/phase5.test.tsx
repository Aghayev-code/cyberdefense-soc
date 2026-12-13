import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import type { AlertDetail, Evaluation, InvestigationWorkspace } from '../lib/types'
import { CONCLUSION_PARTS, FULL_CONCLUSION } from './wsFixture'
import { makeUser, mockFetch, renderApp } from './utils'

const JUNIOR = makeUser({ permissions: ['events:read', 'alerts:read', 'alerts:triage', 'investigations:work', 'rules:read', 'profile:manage_own'] })
const LEAD = makeUser({ public_id: 'USR-LEAD', role: 'senior_analyst', permissions: [...JUNIOR.permissions, 'investigations:review', 'intel:manage'] })

const EVENT = {
  public_id: 'EVT-000000000001', timestamp: '2026-12-12T09:00:00Z', event_code: '4625', action: 'logon_failed', status: 'failure', category: 'authentication',
  username: 'j.smith', hostname: 'SRV-DC01', source_ip: '203.0.113.7', destination_ip: null, destination_port: null, message: 'An account failed to log on', origin: 'generated',
} as unknown as AlertDetail['events'][number]

const ALERT = {
  public_id: 'ALT-0000000001', title: 'Brute Force · j.smith', severity: 'high', priority: 'P2', priority_score: 62, status: 'investigating', rule_id: 'CDS-DR-001',
  rule_title: 'Brute Force', category: 'windows', confidence: 'medium', mitre: ['T1110'], entity_user: 'j.smith', entity_host: 'SRV-DC01', entity_src_ip: '203.0.113.7',
  entity_dst_ip: null, event_count: 1, created_at: '2026-12-12T09:01:00Z', first_event_at: '2026-12-12T09:00:00Z', last_event_at: '2026-12-12T09:00:00Z', assigned_to: null,
  sla: { status: 'on_track', ack_status: 'met', ack_due_at: null, due_at: null, remaining_seconds: 3600 }, attention: [], investigation_id: 'INV-0000000001', resolution: null,
  description: 'Repeated failed logons.', rule: { rule_id: 'CDS-DR-001', title: 'Brute Force', version_at_alert: 1, current_version: 1, logic: 'count >= 10', description: '', falsepositives: [], source: 'native' },
  aggregate_value: 12, group_key: null, priority_factors: [], acknowledged_at: null, escalated_at: null, resolved_at: null, closed_at: null, assigned_at: null,
  events: [EVENT], events_total: 1, assets: [], identity: null, techniques: [], related_alerts: [], activity: [],
} as unknown as AlertDetail

function ws(o: Partial<InvestigationWorkspace> = {}): InvestigationWorkspace {
  return {
    public_id: 'INV-0000000001', status: 'open', opened_at: '2026-12-12T09:05:00Z', submitted_at: null, analyst: { public_id: JUNIOR.public_id, full_name: 'Aysel Mammadova', username: 'demo.analyst' },
    alert: { public_id: ALERT.public_id, title: ALERT.title, severity: 'high', priority: 'P2', status: 'investigating', rule_id: 'CDS-DR-001' },
    verdict: null, score_total: null, outcome: null, evidence_count: 0, duration_seconds: null, can_edit: true, alert_detail: ALERT,
    playbook: { key: 'PB-01', name: 'Failed Logins', triggers: ['CDS-DR-001'], trigger_text: 'failed logons', objective: 'Decide whether the logons are an attack.',
      checks: [{ id: 'pb1-source', text: 'Identify the source', hint: 'internal or external?' }], logs: [], evidence: [], escalation_criteria: [], outcomes: {}, documentation: [], mitre: [], az_summary: 'Mənbəni yoxla.' },
    checklist: {}, notes: '', notes_updated_at: null, mitre_selected: [], correlation_judgements: {}, findings: [], decisions: [], conclusion: {}, conclusion_parts: CONCLUSION_PARTS, mitre_catalog: [{ id: 'T1110', name: 'Brute Force', tactics: ['Credential Access'] }],
    evidence: [], timeline: [], source_info: { ip: '203.0.113.7', hostname: null, internal: false, asset: null, intel: { matches: [], summary: 'No reputation data.', sightings: { events: 0, first_seen: null, last_seen: null, hosts: [] } } },
    destination_info: null, host_info: null, submission: null, evaluation: null, review: null, ...o,
  }
}

const EVAL: Evaluation = {
  graded: true, verdict: 'true_positive', escalated: true, total: 88, outcome: 'correct_strong', escalation_quality: 'correct', expected_verdict: 'true_positive',
  escalation_required: true, key_points: ['The source succeeded after 12 failures'], explanation: { en: 'English debrief', az: 'Azərbaycanca izah' },
  strengths: [{ en: 'Good pivots', az: 'Yaxşı pivot' }], improvements: [],
  components: { classification: { points: 40, max: 40 }, evidence: { points: 25, max: 30, parts: {} }, justification: { points: 23, max: 30, parts: {}, entities_expected: ['j.smith'], entities_mentioned: ['j.smith'] } },
  evidence_stats: { collected: 3, log_events: 2, relevant: 2, beyond_alert: 1, context_items: 1 }, checklist: { done: 1, total: 1 }, duration_seconds: 600,
}

function routes(user = JUNIOR, extra: (url: string, init?: RequestInit) => { status: number; body: unknown } | null = () => null) {
  return mockFetch((url, init) => {
    const hit = extra(url, init)
    if (hit) return hit
    if (url.endsWith('/auth/me')) return { status: 200, body: user }
    if (url.endsWith('/investigations/INV-0000000001')) return { status: 200, body: ws() }
    return { status: 404, body: {} }
  })
}

describe('investigation workspace', () => {
  it('blocks submission until every conclusion section is long enough', async () => {
    routes()
    renderApp('/investigations/INV-0000000001')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('radio', { name: /True Positive/ }))
    expect(screen.getByText(/Alert summary: at least 20 characters \(0\)/)).toBeInTheDocument()
    expect(screen.getByText(/\+6 more/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Submit investigation' })).toBeDisabled()
  })

  it('renders all eleven panels and no answer key before submission', async () => {
    routes()
    renderApp('/investigations/INV-0000000001')
    expect(await screen.findByRole('heading', { name: /Alert Overview/ })).toBeInTheDocument()
    for (const name of ['Related Events', 'Timeline', 'Source Information', 'Destination Information', 'User / Host Context', 'Event Correlation',
      'MITRE ATT&CK Mapping', 'Evidence Collection', 'Investigation Notes', 'Conclusion & Verdict', 'Decision Points']) {
      expect(screen.getByRole('heading', { name: new RegExp(name.replace(/[/&]/g, '.')) })).toBeInTheDocument()
    }
    expect(screen.queryByText(/Expected verdict/)).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Submit investigation' })).toBeDisabled()
  })

  it('collects a log event with a mandatory custody description', async () => {
    const fetchMock = routes(JUNIOR, (url, init) => url.endsWith('/evidence/event') && init?.method === 'POST' ? { status: 200, body: ws() } : null)
    renderApp('/investigations/INV-0000000001')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Collect EVT-000000000001 as evidence' }))
    const dialog = screen.getByRole('dialog')
    const save = within(dialog).getByRole('button', { name: /Collect|Save/ })
    expect(save).toBeDisabled()
    await user.type(within(dialog).getByLabelText(/What does this evidence show/), 'First failed logon from the external source')
    await user.click(save)
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/evidence/event'))).toBe(true))
    const call = fetchMock.mock.calls.find(([u]) => String(u).endsWith('/evidence/event'))!
    expect(JSON.parse(String(call[1]!.body))).toMatchObject({ event_id: 'EVT-000000000001', description: 'First failed logon from the external source' })
  })

  it('requires the conclusion and escalation reason, then submits after confirmation', async () => {
    const fetchMock = routes(JUNIOR, (url, init) => url.endsWith('/submit') && init?.method === 'POST'
      ? { status: 200, body: ws({ status: 'submitted', evaluation: EVAL, submission: { verdict: 'true_positive', justification: 'x'.repeat(60), escalate: true, escalation_reason: 'y'.repeat(25), submitted_at: '', duration_seconds: 600 } }) }
      : url.endsWith('/investigations/INV-0000000001') ? { status: 200, body: ws({ conclusion: FULL_CONCLUSION }) } : null)
    renderApp('/investigations/INV-0000000001')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('radio', { name: /True Positive/ }))
    expect(screen.getByLabelText('6. Analyst reasoning')).toHaveValue(FULL_CONCLUSION.reasoning)
    await user.click(screen.getByLabelText(/Escalate to Tier 2/))
    expect(screen.getByRole('button', { name: 'Submit investigation' })).toBeDisabled()
    await user.type(screen.getByLabelText('Escalation reason'), 'Account compromise likely; reset and scope the host.')
    await user.click(screen.getByRole('button', { name: 'Submit investigation' }))
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Submit' }))
    expect(await screen.findByText('Correct conclusion, strong evidence')).toBeInTheDocument()
    expect(screen.getByText('88')).toBeInTheDocument()
    const body = JSON.parse(String(fetchMock.mock.calls.find(([u]) => String(u).endsWith('/submit'))![1]!.body))
    expect(body).toMatchObject({ verdict: 'true_positive', escalate: true, conclusion: { reasoning: FULL_CONCLUSION.reasoning!.trim() } })
    expect(body.justification).toBeUndefined()
  })
})

describe('threat intelligence', () => {
  it('lists indicators and lets an intel manager add one', async () => {
    const IND = { public_id: 'TI-0001', indicator_type: 'ip', value: '203.0.113.66', verdict: 'malicious', confidence: 'high', source: 'Lab feed', description: 'C2 server',
      tags: ['c2'], techniques: ['T1071'], first_seen: null, last_seen: null, created_at: '', active: true, sightings: 4 }
    const fetchMock = routes(LEAD, (url, init) => {
      if (url.includes('/threat-intel/indicators') && init?.method === 'POST') return { status: 201, body: IND }
      if (url.includes('/threat-intel/indicators')) return { status: 200, body: [IND] }
      return null
    })
    renderApp('/threat-intel')
    expect(await screen.findByText('203.0.113.66')).toBeInTheDocument()
    const user = userEvent.setup()
    await user.click(screen.getByRole('button', { name: /Add indicator/ }))
    await user.type(screen.getByLabelText(/^Value/), 'evil.example')
    await user.type(screen.getByLabelText('Description'), 'Phishing landing page')
    await user.click(screen.getByRole('button', { name: 'Add' }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([u, i]) => String(u).includes('/threat-intel/indicators') && i?.method === 'POST')).toBe(true))
  })
})

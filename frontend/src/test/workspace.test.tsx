import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { applyFilters, EMPTY_FILTERS, findGaps, formatGap } from '../lib/timeline'
import type { InvestigationWorkspace, RelatedResult, TimelineEntry } from '../lib/types'
import { CONCLUSION_PARTS } from './wsFixture'
import { makeUser, mockFetch, renderApp } from './utils'

const USER = makeUser({ permissions: ['events:read', 'alerts:read', 'alerts:triage', 'investigations:work', 'rules:read', 'profile:manage_own'] })

function ev(id: string, at: string, o: Record<string, unknown> = {}): TimelineEntry {
  return {
    kind: 'event', at, in_alert: true, evidence_id: null, correlated: false, group: 'authentication',
    event: { public_id: id, timestamp: at, event_code: '4625', action: 'logon_failed', status: 'failure', category: 'windows', severity: 'low',
      data_source: 'Security', event_type: 'authentication', username: 'j.smith', hostname: 'WS-014', source_ip: '10.0.0.5', destination_ip: null,
      destination_port: null, message: 'An account failed to log on', origin: 'generated' },
    ...o,
  } as unknown as TimelineEntry
}

const TL: TimelineEntry[] = [
  ev('EVT-1', '2026-12-12T09:00:00Z'),
  ev('EVT-2', '2026-12-12T09:02:00Z'),
  { kind: 'alert_raised', at: '2026-12-12T09:03:00Z' },
  ev('EVT-3', '2026-12-12T09:50:00Z', { in_alert: false, correlated: true, group: 'process',
    event: { public_id: 'EVT-3', timestamp: '2026-12-12T09:50:00Z', event_code: '4688', action: 'process_created', status: 'success', category: 'windows',
      severity: 'medium', data_source: 'Security', event_type: 'process_execution', username: 'j.smith', hostname: 'WS-014', source_ip: null, destination_ip: null,
      destination_port: null, message: 'powershell.exe started', origin: 'generated' } }),
]

describe('timeline helpers', () => {
  it('filters by field and finds gaps between events only', () => {
    expect(applyFilters(TL, { ...EMPTY_FILTERS, severity: 'medium' }).map((t) => t.kind === 'event' && t.event.public_id)).toEqual([false, 'EVT-3'])
    expect(applyFilters(TL, { ...EMPTY_FILTERS, group: 'process', showMarks: false })).toHaveLength(1)
    expect(applyFilters(TL, { ...EMPTY_FILTERS, user: 'J.SMITH', showMarks: false })).toHaveLength(3)
    expect(findGaps(TL)).toEqual([{ afterIndex: 1, minutes: 48 }])
    expect(findGaps(TL, 60)).toEqual([])
    expect(formatGap(48)).toBe('48 min')
    expect(formatGap(125)).toBe('2 h 5 min')
  })
})

const WS = {
  public_id: 'INV-1', status: 'open', opened_at: '2026-12-12T09:05:00Z', submitted_at: null, analyst: null,
  alert: { public_id: 'ALT-1', title: 'Brute force', severity: 'high', priority: 'P2', status: 'investigating', rule_id: 'CDS-DR-001' },
  verdict: null, score_total: null, outcome: null, evidence_count: 0, duration_seconds: null, can_edit: true,
  alert_detail: { public_id: 'ALT-1', title: 'Brute force', severity: 'high', priority: 'P2', priority_score: 50, status: 'investigating', rule_id: 'CDS-DR-001',
    rule_title: 'Brute force', category: 'windows', confidence: 'medium', mitre: [], entity_user: 'j.smith', entity_host: 'WS-014', entity_src_ip: '10.0.0.5',
    entity_dst_ip: null, event_count: 2, created_at: '2026-12-12T09:03:00Z', first_event_at: '2026-12-12T09:00:00Z', last_event_at: '2026-12-12T09:02:00Z',
    assigned_to: null, sla: { status: 'on_track', ack_status: 'met', ack_due_at: null, due_at: null, remaining_seconds: 3600 }, attention: [],
    investigation_id: 'INV-1', resolution: null, description: '', rule: null, aggregate_value: 2, group_key: null, priority_factors: [], acknowledged_at: null,
    escalated_at: null, resolved_at: null, closed_at: null, assigned_at: null, events: [], events_total: 2, assets: [], identity: null, techniques: [],
    related_alerts: [], activity: [] },
  playbook: null, checklist: {}, notes: '', notes_updated_at: null, mitre_selected: [], correlation_judgements: {}, findings: [], decisions: [], conclusion: {}, conclusion_parts: CONCLUSION_PARTS, mitre_catalog: [], evidence: [],
  timeline: TL, source_info: null, destination_info: null, host_info: null, submission: null, evaluation: null, review: null,
} as unknown as InvestigationWorkspace

const RELATED: RelatedResult = {
  window_start: '2026-12-12T07:00:00Z', window_end: '2026-12-12T11:00:00Z', anchor_count: 2, total: 1,
  weights: { same_user: 30, same_host: 25 }, time_points: [{ within_minutes: 5, points: 20 }], thresholds: { high: 60, medium: 35 },
  items: [{
    event: (TL[3] as Extract<TimelineEntry, { kind: 'event' }>).event, group: 'process', score: 71, confidence: 'high', evidence_id: null, judgement: null,
    criteria: [
      { key: 'same_user', label: 'Same user', matched: true, detail: 'Both involve the account j.smith.', points: 30 },
      { key: 'related_ip', label: 'Related IP address', matched: false, detail: 'This event has no IP address.', points: 0 },
    ],
  }],
}

describe('workspace timeline and correlation', () => {
  it('switches timeline views, shows gaps and filters', async () => {
    mockFetch((url) => url.endsWith('/auth/me') ? { status: 200, body: USER } : url.endsWith('/investigations/INV-1') ? { status: 200, body: WS } : { status: 404, body: {} })
    renderApp('/investigations/INV-1')
    const user = userEvent.setup()
    const panel = (await screen.findByRole('heading', { name: /Timeline/ })).closest('section')!
    expect(within(panel).getByText(/No events for 48 min/)).toBeInTheDocument()
    expect(within(panel).getByText('3 of 3 event(s)')).toBeInTheDocument()
    await user.selectOptions(within(panel).getByLabelText('Filter by activity'), 'process')
    expect(within(panel).getByText('1 of 3 event(s)')).toBeInTheDocument()
    await user.click(within(panel).getByRole('button', { name: 'Correlated' }))
    expect(within(panel).getByText(/Correlated events you marked meaningful/)).toBeInTheDocument()
    await user.click(within(panel).getByRole('button', { name: 'Raw events' }))
    expect(within(panel).getByText(/powershell.exe started/)).toBeInTheDocument()
  })

  it('finds related events, explains them and records a judgement', async () => {
    let judged: unknown = null
    const fetchMock = mockFetch((url, init) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: USER }
      if (url.includes('/correlation/related')) return { status: 200, body: RELATED }
      if (url.includes('/correlation/judgements/EVT-3') && init?.method === 'PUT') {
        judged = JSON.parse(String(init.body))
        return { status: 200, body: { correlation_judgements: { 'EVT-3': { meaningful: true, note: '', at: '' } } } }
      }
      if (url.endsWith('/investigations/INV-1')) return { status: 200, body: WS }
      return { status: 404, body: {} }
    })
    renderApp('/investigations/INV-1')
    const user = userEvent.setup()
    const panel = (await screen.findByRole('heading', { name: /Event Correlation/ })).closest('section')!
    expect(within(panel).getByText(/not whether it is malicious/)).toBeInTheDocument()
    await user.click(within(panel).getByRole('button', { name: /Find related events/ }))
    expect(await within(panel).findByText('71/100 · high confidence')).toBeInTheDocument()
    await user.click(within(panel).getByRole('button', { name: /Why\?/ }))
    expect(within(panel).getByText('This event has no IP address.')).toBeInTheDocument()
    await user.click(within(panel).getByRole('button', { name: /^Meaningful/ }))
    await waitFor(() => expect(judged).toEqual({ meaningful: true, note: '' }))
    await waitFor(() => expect(within(panel).getByRole('button', { name: /^Meaningful/ })).toHaveAttribute('aria-pressed', 'true'))
    expect(fetchMock.mock.calls.filter(([u]) => String(u).endsWith('/investigations/INV-1')).length).toBeGreaterThan(1)
  })
})

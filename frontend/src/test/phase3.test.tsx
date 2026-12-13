import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import type { RuleDetail, RuleSummary } from '../lib/types'
import { makeUser, mockFetch, renderApp } from './utils'

const JUNIOR = makeUser({ permissions: ['events:read', 'rules:read', 'profile:manage_own'] })
const LEAD = makeUser({ role: 'senior_analyst', permissions: ['events:read', 'rules:read', 'rules:manage', 'profile:manage_own'] })

function summary(o: Partial<RuleSummary> = {}): RuleSummary {
  return {
    rule_id: 'CDS-DR-001', title: 'Multiple Failed Login Attempts', source: 'native', status: 'stable', level: 'medium',
    confidence: 'medium', enabled: true, category: 'windows', logic: 'count() by TargetUserName >= 5 within 10m',
    threshold: 5, timeframe: '10m', mitre: [{ id: 'T1110', name: 'Brute Force' }], alert_count: 2, open_alert_count: 1,
    last_match_at: '2026-12-12T09:00:00Z', last_run_at: '2026-12-12T09:00:00Z', version: 1, ...o,
  }
}

function detail(o: Partial<RuleDetail> = {}): RuleDetail {
  return {
    ...summary(), sigma_id: '00000000-0000-4000-8000-000000000001', description: 'Detects repeated failures.', author: 'CDS',
    logsource: { product: 'windows', service: 'security' }, detection: { selection: { EventID: 4625 } }, condition: 'selection',
    aggregation: { func: 'count', field: null, group_by: ['TargetUserName'], op: '>=' }, timeframe_seconds: 600, tags: [],
    falsepositives: ['Users mistyping passwords'], references: [], yaml: 'title: Multiple Failed Login Attempts', source_yaml: null,
    updated_at: '2026-12-12T08:00:00Z', updated_by: null, techniques: [], recent_alerts: [
      { public_id: 'ALT-0000000001', title: 'Multiple Failed Login Attempts · j.smith', severity: 'medium', status: 'new', created_at: '2026-12-12T09:00:00Z', event_count: 6 },
    ], ...o,
  }
}

describe('detection rules', () => {
  it('lists rules and filters by text', async () => {
    mockFetch((url) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: JUNIOR }
      if (url.endsWith('/rules')) return { status: 200, body: [summary(), summary({ rule_id: 'SIG-1234abcd', title: 'Imported rule', source: 'sigma', enabled: false, mitre: [] })] }
      return { status: 404, body: {} }
    })
    renderApp('/detection-rules')
    expect(await screen.findByText('Multiple Failed Login Attempts')).toBeInTheDocument()
    expect(screen.getByText('Imported rule')).toBeInTheDocument()
    await userEvent.setup().type(screen.getByLabelText('Filter rules'), 'T1110')
    await waitFor(() => expect(screen.queryByText('Imported rule')).not.toBeInTheDocument())
  })

  it('hides tuning from junior analysts', async () => {
    mockFetch((url) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: JUNIOR }
      if (url.endsWith('/rules/CDS-DR-001')) return { status: 200, body: detail() }
      return { status: 404, body: {} }
    })
    renderApp('/detection-rules/CDS-DR-001')
    expect(await screen.findByRole('heading', { name: 'Multiple Failed Login Attempts' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /save changes/i })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /run rule now/i })).not.toBeInTheDocument()
    expect(screen.getByText(/require the Senior SOC Analyst role/i)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'ALT-0000000001' })).toHaveAttribute('href', '/alerts/ALT-0000000001')
  })

  it('sends only changed fields with a reason when a lead tunes a rule', async () => {
    const fetchMock = mockFetch((url, init) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: LEAD }
      if (url.endsWith('/rules/CDS-DR-001') && init?.method === 'PATCH') return { status: 200, body: detail({ threshold: 8, version: 2 }) }
      if (url.endsWith('/rules/CDS-DR-001')) return { status: 200, body: detail() }
      return { status: 404, body: {} }
    })
    renderApp('/detection-rules/CDS-DR-001')
    const user = userEvent.setup()
    const th = await screen.findByLabelText(/threshold/i)
    await user.click(screen.getByRole('button', { name: /save changes/i }))
    expect(await screen.findByText('Nothing has changed.')).toBeInTheDocument()
    await user.clear(th)
    await user.type(th, '8')
    await user.click(screen.getByRole('button', { name: /save changes/i }))
    expect(await screen.findByText(/at least 5 characters/i)).toBeInTheDocument()
    await user.type(screen.getByLabelText(/reason for change/i), 'Too noisy on shared kiosks')
    await user.click(screen.getByRole('button', { name: /save changes/i }))
    expect(await screen.findByText(/now version 2/i)).toBeInTheDocument()
    const patch = fetchMock.mock.calls.find(([, i]) => i?.method === 'PATCH')!
    expect(JSON.parse(String(patch[1]!.body))).toEqual({ reason: 'Too noisy on shared kiosks', threshold: 8 })
  })

  it('validates a Sigma rule and only offers import to leads', async () => {
    mockFetch((url) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: JUNIOR }
      if (url.endsWith('/rules/validate')) return {
        status: 200, body: {
          title: 'Failed Logons To A Disabled Account', sigma_id: 'x', level: 'medium', status: 'experimental', category: 'windows',
          logic: 'count() by TargetUserName >= 3 within 15m', mitre: [{ id: 'T1078', name: 'Valid Accounts' }], events_in_scope: 120,
          events_matched: 4, alerts_would_be_created: 1, sample_matches: [], normalized_yaml: 'title: x',
        },
      }
      return { status: 404, body: {} }
    })
    renderApp('/detection-rules?tab=sigma')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: /insert example/i }))
    await user.click(screen.getByRole('button', { name: /validate and preview/i }))
    expect(await screen.findByText('Alerts it would raise')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /import rule/i })).not.toBeInTheDocument()
    expect(screen.getByText(/requires the Senior SOC Analyst role/i)).toBeInTheDocument()
  })
})

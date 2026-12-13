import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import type { AlertDetail, AlertQueueSummary, AlertSummary } from '../lib/types'
import { makeUser, mockFetch, renderApp } from './utils'

const JUNIOR = makeUser({ permissions: ['events:read', 'alerts:read', 'alerts:triage', 'investigations:work', 'rules:read', 'profile:manage_own'] })
const LEAD = makeUser({ public_id: 'USR-LEAD', role: 'senior_analyst', permissions: [...JUNIOR.permissions, 'alerts:assign', 'sla:manage', 'investigations:review'] })

function summary(o: Partial<AlertSummary> = {}): AlertSummary {
  return {
    public_id: 'ALT-0000000001', title: 'Potential Password Spraying Pattern · 203.0.113.7', severity: 'high', priority: 'P2', priority_score: 62,
    status: 'new', rule_id: 'CDS-DR-002', rule_title: 'Potential Password Spraying Pattern', category: 'windows', confidence: 'medium',
    mitre: ['T1110.003'], entity_user: 'j.smith', entity_host: 'SRV-DC01', entity_src_ip: '203.0.113.7', entity_dst_ip: null, event_count: 14,
    created_at: new Date().toISOString(), first_event_at: null, last_event_at: null, assigned_to: null,
    sla: { status: 'on_track', ack_status: 'pending', ack_due_at: null, due_at: null, remaining_seconds: 7200 },
    attention: ['Unassigned P2'], investigation_id: null, resolution: null, ...o,
  }
}

const SUMMARY: AlertQueueSummary = {
  by_status: { new: 2, acknowledged: 0, investigating: 0, escalated: 0, resolved: 0, closed: 0 }, by_priority: { P1: 0, P2: 1, P3: 1, P4: 0 },
  open: 2, unassigned: 2, mine: 0, breached: 1, at_risk: 0, attention: 2, ack_breached: 0, generated_at: '',
}

function detail(o: Partial<AlertDetail> = {}): AlertDetail {
  return {
    ...summary(), description: '14 failed logons for distinct accounts from one source.', rule: {
      rule_id: 'CDS-DR-002', title: 'Potential Password Spraying Pattern', version_at_alert: 1, current_version: 2, logic: 'distinct username >= 5',
      description: '', falsepositives: ['Misconfigured SSO proxy'], source: 'native',
    }, aggregate_value: 14, group_key: null,
    priority_factors: [{ factor: 'asset', label: 'Asset importance', points: 25, max_points: 25, explanation: 'SRV-DC01 is critical.' }],
    acknowledged_at: null, escalated_at: null, resolved_at: null, closed_at: null, assigned_at: null, events: [], events_total: 0,
    assets: [{ role: 'host', hostname: 'SRV-DC01', ip_address: '10.20.0.10', asset_type: 'domain_controller', os: 'Windows Server 2022', criticality: 'critical',
      business_function: 'Active Directory', owner: 'IT', location: 'DC', network_zone: 'server', notes: '' }],
    identity: null, techniques: [], related_alerts: [], activity: [{ action: 'created', from_status: null, to_status: 'new', note: 'Raised by CDS-DR-002 v1', details: {}, created_at: '2026-12-12T09:00:00Z', actor: null }],
    ...o,
  }
}

function routes(user = JUNIOR, extra: (url: string, init?: RequestInit) => { status: number; body: unknown } | null = () => null) {
  return mockFetch((url, init) => {
    const hit = extra(url, init)
    if (hit) return hit
    if (url.endsWith('/auth/me')) return { status: 200, body: user }
    if (url.includes('/alerts/summary')) return { status: 200, body: SUMMARY }
    if (url.includes('/api/alerts?')) return { status: 200, body: { total: 2, page: 1, page_size: 50, generated_at: '', items: [summary(), summary({ public_id: 'ALT-0000000002', priority: 'P3', title: 'Multiple Account Lockouts', sla: { status: 'breached', ack_status: 'breached', ack_due_at: null, due_at: null, remaining_seconds: -600 } })] } }
    if (url.endsWith('/analysts')) return { status: 200, body: [{ public_id: JUNIOR.public_id, full_name: 'Aysel Mammadova', username: 'demo.analyst', role: 'junior_analyst', job_title: '', open_alerts: 0 }] }
    if (url.endsWith('/alerts/ALT-0000000001')) return { status: 200, body: detail() }
    return { status: 404, body: {} }
  })
}

describe('alert queue', () => {
  it('shows summary tiles, priority and SLA state with text, and filters via the URL', async () => {
    const fetchMock = routes()
    renderApp('/alerts')
    expect(await screen.findByText('Multiple Account Lockouts')).toBeInTheDocument()
    expect(screen.getByText(/Overdue 10m/)).toBeInTheDocument()
    expect(screen.getByText(/2h 0m left/)).toBeInTheDocument()
    await userEvent.setup().click(screen.getByRole('button', { name: /SLA breached/ }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).includes('sla=breached'))).toBe(true))
  })

  it('bulk acknowledges the selected alerts', async () => {
    const fetchMock = routes(JUNIOR, (url) => url.endsWith('/alerts/bulk')
      ? { status: 200, body: { results: [{ alert_id: 'ALT-0000000001', ok: true, message: 'done' }], succeeded: 1, failed: 0 } } : null)
    renderApp('/alerts')
    const user = userEvent.setup()
    await user.click(await screen.findByLabelText('Select ALT-0000000001'))
    await user.click(screen.getByRole('button', { name: 'Acknowledge' }))
    expect(await screen.findByText('1 alert(s) updated.')).toBeInTheDocument()
    const call = fetchMock.mock.calls.find(([u]) => String(u).endsWith('/alerts/bulk'))!
    expect(JSON.parse(String(call[1]!.body))).toEqual({ action: 'acknowledge', alert_ids: ['ALT-0000000001'] })
    expect(screen.queryByLabelText('Assign selected to')).not.toBeInTheDocument()
  })

  it('explains the priority and shows triage actions on the detail page', async () => {
    routes(JUNIOR, (url, init) => url.endsWith('/acknowledge') && init?.method === 'POST'
      ? { status: 200, body: detail({ status: 'acknowledged', assigned_to: { public_id: JUNIOR.public_id, full_name: 'Aysel Mammadova', username: 'demo.analyst' } }) } : null)
    renderApp('/alerts/ALT-0000000001')
    expect(await screen.findByText('Why P2?')).toBeInTheDocument()
    expect(screen.getByText('SRV-DC01 is critical.')).toBeInTheDocument()
    expect(screen.getByText(/now v2/)).toBeInTheDocument()
    expect(screen.queryByLabelText('Assign to')).not.toBeInTheDocument()
    await userEvent.setup().click(screen.getByRole('button', { name: 'Acknowledge' }))
    expect(await screen.findByText('you')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Start investigation' })).toBeInTheDocument()
  })

  it('lets a shift lead reassign from the detail page', async () => {
    const fetchMock = routes(LEAD, (url) => url.endsWith('/assign')
      ? { status: 200, body: detail({ assigned_to: { public_id: JUNIOR.public_id, full_name: 'Aysel Mammadova', username: 'demo.analyst' } }) } : null)
    renderApp('/alerts/ALT-0000000001')
    await userEvent.setup().selectOptions(await screen.findByLabelText('Assign to'), JUNIOR.public_id)
    expect(await screen.findByText((_, el) => el?.tagName === 'P' && /Assigned to Aysel Mammadova/.test(el.textContent ?? ''))).toBeInTheDocument()
    const call = fetchMock.mock.calls.find(([u]) => String(u).endsWith('/assign'))!
    expect(JSON.parse(String(call[1]!.body)).assignee).toBe(JUNIOR.public_id)
  })
})

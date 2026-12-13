import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import type { CaseDetail, IncidentDetail, ReportDetail } from '../lib/types'
import { makeUser, mockFetch, renderApp } from './utils'

const JUNIOR = makeUser({ permissions: ['events:read', 'alerts:read', 'alerts:triage', 'investigations:work', 'cases:manage', 'reports:create', 'shifts:handover', 'profile:manage_own'] })
const LEAD = makeUser({ public_id: 'USR-LEAD', role: 'senior_analyst', permissions: [...JUNIOR.permissions, 'alerts:assign', 'incidents:manage', 'investigations:review'] })
const REF = { public_id: 'USR-1', full_name: 'Aysel Mammadova', username: 'demo.analyst' }

function incident(o: Partial<IncidentDetail> = {}): IncidentDetail {
  return {
    public_id: 'INC-0000000001', title: 'Suspicious PowerShell · WS-016', severity: 'high', status: 'active', detected_at: '2026-12-12T09:00:00Z',
    created_at: '2026-12-12T10:00:00Z', contained_at: null, resolved_at: null, closed_at: null, owner: null, alert_count: 1, affected_hosts: ['WS-016'],
    affected_users: ['j.smith'], description: 'Host likely compromised.', impact: '', resolution_summary: null, created_by: REF, techniques: [],
    investigation: { public_id: 'INV-1', analyst: REF, verdict: 'true_positive', escalated: true, submitted_at: '2026-12-12T10:00:00Z', status: 'submitted' },
    alerts: [], updates: [{ kind: 'created', from_status: null, to_status: null, note: 'Raised from INV-1', details: {}, created_at: '2026-12-12T10:00:00Z', actor: REF }],
    cases: [], reports: [], transitions: ['contained', 'resolved'], ...o,
  }
}

function report(o: Partial<ReportDetail> = {}): ReportDetail {
  return {
    public_id: 'RPT-0000000001', title: 'Case report: macro', status: 'draft', quality_score: null, created_at: '', updated_at: '', finalized_at: null, author: REF,
    source: { kind: 'case', public_id: 'CASE-1', title: 'Macro' }, sections: { executive_summary: '', incident_overview: '', analysis: '', impact_assessment: '', final_verdict: '', recommended_actions: '' },
    section_meta: [
      { key: 'executive_summary', title: 'Executive Summary', kind: 'narrative', guidance: 'For management', min_length: 80 },
      { key: 'evidence', title: 'Evidence', kind: 'facts', guidance: null, min_length: null },
    ],
    facts: { source: { kind: 'case', public_id: 'CASE-1', title: 'Macro', severity: 'high', status: 'open', description: '', created_at: null, closed_at: null, owner: null, final_verdict: null, final_assessment: null },
      alerts: [], incidents: [], investigations: [], timeline: [], techniques: [], assets: [], identities: [], suggested_actions: [],
      evidence: [{ public_id: 'EVD-AAAAAAAAAA', type: 'log_event', source: 'windows', source_ref: null, description: 'PowerShell from WINWORD', collected_at: '', collected_by: 'Aysel', sha256: 'a'.repeat(64), custody: 1 }] },
    quality: { score: 0, max: 100, checks: [{ id: 'len-executive_summary', label: 'Executive Summary is written', ok: false, points: 0, max: 10 }] },
    pdf_sha256: null, can_edit: true, ...o,
  }
}

function routes(user = JUNIOR, extra: (url: string, init?: RequestInit) => { status: number; body: unknown } | null = () => null) {
  return mockFetch((url, init) => {
    const hit = extra(url, init)
    if (hit) return hit
    if (url.endsWith('/auth/me')) return { status: 200, body: user }
    if (url.endsWith('/analysts')) return { status: 200, body: [] }
    return { status: 404, body: {} }
  })
}

describe('incidents', () => {
  it('lets a senior analyst contain an incident with a timeline note, and hides lifecycle buttons from juniors', async () => {
    const fetchMock = routes(LEAD, (url, init) => {
      if (url.endsWith('/incidents/INC-0000000001/status') && init?.method === 'POST') return { status: 200, body: incident({ status: 'contained', transitions: ['active', 'resolved'] }) }
      if (url.endsWith('/incidents/INC-0000000001')) return { status: 200, body: incident() }
      return null
    })
    renderApp('/incidents/INC-0000000001')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Mark contained' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText(/Note/), 'Host isolated by EDR')
    await user.click(within(dialog).getByRole('button', { name: 'Mark contained' }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/status'))).toBe(true))
    expect(await screen.findByText('Contained', { selector: 'span' })).toBeInTheDocument()
  })

  it('shows no lifecycle actions to a junior analyst', async () => {
    routes(JUNIOR, (url) => url.endsWith('/incidents/INC-0000000001') ? { status: 200, body: incident() } : null)
    renderApp('/incidents/INC-0000000001')
    expect(await screen.findByText('Host likely compromised.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Mark contained' })).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Update type')).not.toBeInTheDocument()
  })
})

describe('cases', () => {
  it('requires a verdict and a 50-character assessment to close', async () => {
    const CASE: CaseDetail = {
      public_id: 'CASE-1', title: 'Macro document execution', severity: 'high', status: 'in_progress', owner: REF, created_at: '', updated_at: '', closed_at: null,
      alert_count: 1, incident_count: 0, evidence_count: 0, final_verdict: null, description: 'Encoded PowerShell from Word.', final_assessment: null, created_by: REF,
      closed_by: null, alerts: [], incidents: [], investigations: [], evidence: [], available_evidence: [], entries: [], reports: [], can_edit: true, can_reopen: false,
    }
    const fetchMock = routes(JUNIOR, (url, init) => {
      if (url.endsWith('/cases/CASE-1/close') && init?.method === 'POST') return { status: 200, body: { ...CASE, status: 'closed', can_edit: false } }
      if (url.endsWith('/cases/CASE-1')) return { status: 200, body: CASE }
      return null
    })
    renderApp('/cases/CASE-1')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Close case' }))
    const dialog = screen.getByRole('dialog')
    const submit = within(dialog).getByRole('button', { name: 'Close case' })
    await user.selectOptions(within(dialog).getByLabelText('Final verdict'), 'true_positive')
    await user.type(within(dialog).getByLabelText('Final assessment'), 'Too short.')
    expect(submit).toBeDisabled()
    await user.type(within(dialog).getByLabelText('Final assessment'), ' Macro ran encoded PowerShell, beaconed to C2; host rebuilt.')
    await user.click(submit)
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/close'))).toBe(true))
  })
})

describe('reports', () => {
  it('shows factual sections from records and autosaves narrative sections', async () => {
    const fetchMock = routes(JUNIOR, (url, init) => {
      if (url.endsWith('/reports/RPT-0000000001') && init?.method === 'PATCH') return { status: 200, body: report({ quality: { score: 10, max: 100, checks: [{ id: 'x', label: 'Executive Summary is written', ok: true, points: 10, max: 10 }] } }) }
      if (url.endsWith('/reports/RPT-0000000001')) return { status: 200, body: report() }
      return null
    })
    renderApp('/reports/RPT-0000000001')
    expect(await screen.findByText('PowerShell from WINWORD')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Preview PDF/ })).toHaveAttribute('href', '/api/reports/RPT-0000000001/pdf')
    const user = userEvent.setup()
    await user.type(screen.getByLabelText('Executive Summary'), 'A malicious macro ran.')
    await waitFor(() => expect(fetchMock.mock.calls.some(([u, i]) => String(u).endsWith('/reports/RPT-0000000001') && i?.method === 'PATCH')).toBe(true), { timeout: 3000 })
    expect(await screen.findByText('10')).toBeInTheDocument()
  })
})

describe('shifts', () => {
  it('starts a shift and requires handover notes to end it', async () => {
    let started = false
    const live = { window_start: '', window_end: '', alerts_acknowledged: 2, investigations_started: 1, investigations_submitted: 1, escalations: 1, verdicts: { true_positive: 1 },
      incidents_raised: 1, reports_finalized: 0, my_open_alerts: [], pending_investigations: [], queue: { open: 5, unassigned: 2, sla_breached: 1, p1_open: 1, escalated: 1 } }
    const shift = { public_id: 'SHF-1', analyst: REF, status: 'active', started_at: new Date().toISOString(), planned_end_at: new Date(Date.now() + 8 * 3600e3).toISOString(),
      ended_at: null, handover_notes: null, summary: null, handover_to: null, acknowledged_at: null, acknowledged_by: null }
    const fetchMock = routes(JUNIOR, (url, init) => {
      if (url.endsWith('/shifts/start') && init?.method === 'POST') { started = true; return { status: 201, body: {} } }
      if (url.endsWith('/shifts/current')) return { status: 200, body: started ? { shift, live, handover: null, now: '' } : { shift: null, live: null, handover: null, now: '' } }
      if (url.includes('/shifts?')) return { status: 200, body: { items: [] } }
      if (url.endsWith('/shifts/current/end')) return { status: 200, body: { ...shift, status: 'ended' } }
      return null
    })
    renderApp('/shifts')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: /Start shift/ }))
    expect(await screen.findByText('On shift · SHF-1')).toBeInTheDocument()
    expect(screen.getByText('Investigations submitted')).toBeInTheDocument()
    const end = screen.getByRole('button', { name: /End shift/ })
    expect(end).toBeDisabled()
    await user.type(screen.getByLabelText('Handover notes'), 'ALT-1 still open, waiting on the service desk for the change ticket.')
    await user.click(end)
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/shifts/current/end'))).toBe(true))
  })
})

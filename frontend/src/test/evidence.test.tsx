import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { describeCustody, matchesFilter } from '../components/investigation/EvidenceParts'
import { evidenceItem, WS } from './wsFixture'
import { makeUser, mockFetch, renderApp } from './utils'

const USER = makeUser({ permissions: ['events:read', 'alerts:read', 'alerts:triage', 'investigations:work', 'rules:read', 'profile:manage_own'] })

const item = evidenceItem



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

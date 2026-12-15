import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { Panel } from '../components/investigation/shared'
import { MODULES } from '../config/navigation'
import { PANEL_GUIDES, guideFor } from '../content/guide'
import { GuideProvider } from '../guide/GuideContext'
import { makeUser, mockFetch, renderApp } from './utils'

const USER = makeUser({ permissions: ['events:read', 'alerts:read', 'alerts:triage', 'investigations:work', 'rules:read', 'training:access', 'profile:manage_own'] })

beforeEach(() => {
  window.localStorage.clear()
  mockFetch((url) => (url.endsWith('/auth/me') ? { status: 200, body: USER } : { status: 404, body: {} }))
})

describe('beginner guide (Bələdçi)', () => {
  it('explains the current page in Azerbaijani and can be switched off, remembering the choice', async () => {
    const user = userEvent.setup()
    const { unmount } = renderApp('/alerts')
    const guide = await screen.findByRole('complementary', { name: 'Bələdçi' })
    expect(guide).toHaveTextContent('Alert növbəsi')
    expect(guide).toHaveTextContent('Nə etməli?')
    const toggle = screen.getByRole('button', { name: 'Bələdçi' })
    expect(toggle).toHaveAttribute('aria-pressed', 'true')

    await user.click(toggle)
    await waitFor(() => expect(screen.queryByRole('complementary', { name: 'Bələdçi' })).not.toBeInTheDocument())
    expect(window.localStorage.getItem('cds.guide')).toBe('off')

    unmount()
    renderApp('/alerts')
    expect(await screen.findByRole('button', { name: 'Bələdçi' })).toHaveAttribute('aria-pressed', 'false')
    expect(screen.queryByRole('complementary', { name: 'Bələdçi' })).not.toBeInTheDocument()
  })

  it('starts folded on a phone so the page itself stays on the first screen', async () => {
    vi.stubGlobal('matchMedia', (q: string) => ({ matches: q.includes('max-width'), media: q, addEventListener() {}, removeEventListener() {} }))
    try {
      const user = userEvent.setup()
      renderApp('/alerts')
      const guide = await screen.findByRole('complementary', { name: 'Bələdçi' })
      expect(guide).not.toHaveTextContent('Nə etməli?')
      await user.click(within(guide).getByRole('button', { expanded: false }))
      expect(guide).toHaveTextContent('Nə etməli?')
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('has an explanation for every console module and for nested pages', () => {
    for (const m of MODULES) expect(guideFor(m.path), m.path).not.toBeNull()
    expect(guideFor('/alerts/ALT-1')?.title).toBe('Alert detalları')
    expect(guideFor('/investigations/INV-1')?.title).toBe('Araşdırma iş sahəsi')
    expect(guideFor('/detection-rules/lab')?.title).toBe('Detection Testing Lab')
    expect(guideFor('/learning/scenarios/SCN-01')?.title).toBe('Təlim ssenarisi')
  })

  it('adds a hint under every numbered investigation panel only while the guide is on', () => {
    const ids = ['overview', 'related-events', 'timeline', 'source', 'destination', 'user-host', 'correlation', 'mitre', 'evidence', 'notes', 'verdict']
    for (const id of ids) expect(PANEL_GUIDES[id], id).toBeTruthy()

    render(<GuideProvider><Panel id="timeline" n={3} title="Timeline">x</Panel></GuideProvider>)
    expect(screen.getByText(PANEL_GUIDES.timeline!)).toBeInTheDocument()
  })

  it('shows no panel hints outside the console (guide off by default there)', () => {
    render(<Panel id="timeline" n={3} title="Timeline">x</Panel>)
    expect(screen.queryByText(PANEL_GUIDES.timeline!)).not.toBeInTheDocument()
  })

  it('never names a scenario or an expected verdict for one', () => {
    const texts = [...MODULES.flatMap((m) => { const g = guideFor(m.path); return g ? [g.what, ...g.steps] : [] }), ...Object.values(PANEL_GUIDES)]
    for (const t of texts.filter((x) => /SCN-\d/.test(x))) expect(t).not.toMatch(/True Positive|False Positive|Benign Positive|Inconclusive|eskalasiya/i)
  })
})

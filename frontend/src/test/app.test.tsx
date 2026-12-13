import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { CURRENT_PHASE, MODULES } from '../config/navigation'
import { populatedDashboard } from './fixtures'
import { makeUser, mockFetch, ORG, renderApp } from './utils'

describe('authentication routing', () => {
  it('redirects anonymous users to the sign-in page', async () => {
    mockFetch(() => ({ status: 401, body: { detail: { code: 'not_authenticated', message: 'Authentication required.' } } }))
    renderApp('/alerts')
    expect(await screen.findByRole('heading', { name: /sign in to the soc console/i })).toBeInTheDocument()
  })

  it('shows the generic backend error on failed sign-in and clears the password', async () => {
    const fetchMock = mockFetch((url) =>
      url.endsWith('/auth/login')
        ? { status: 401, body: { detail: { code: 'invalid_credentials', message: 'Sign-in failed. Check your username and password.' } } }
        : { status: 401, body: { detail: { code: 'not_authenticated', message: 'x' } } },
    )
    renderApp('/login')
    const user = userEvent.setup()
    await user.type(await screen.findByLabelText('Username'), 'demo.analyst')
    await user.type(screen.getByLabelText('Password'), 'wrong')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(/sign-in failed/i)
    expect(screen.getByLabelText('Password')).toHaveValue('')
    const loginCall = fetchMock.mock.calls.find(([u]) => String(u).endsWith('/auth/login'))!
    expect((loginCall[1]!.headers as Record<string, string>)['X-SOC-Client']).toBe('web')
  })

  it('forces a temporary-password user to the change-password page', async () => {
    mockFetch(() => ({ status: 200, body: makeUser({ must_change_password: true, onboarding_completed: false }) }))
    renderApp('/')
    expect(await screen.findByRole('heading', { name: /set your own password/i })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /set password and continue/i })).toBeDisabled()
  })

  it('sends a user with pending onboarding to the onboarding flow', async () => {
    mockFetch((url) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: makeUser({ onboarding_completed: false }) }
      if (url.endsWith('/onboarding'))
        return {
          status: 200,
          body: {
            steps: [{ key: 'welcome', title: 'Welcome to CYBERDEFENSE SECURITY', completed: false, completed_at: null }],
            completed: false,
            completed_at: null,
            next_step: 'welcome',
          },
        }
      if (url.endsWith('/organization')) return { status: 200, body: ORG }
      return { status: 404, body: {} }
    })
    renderApp('/profile')
    expect(await screen.findByRole('heading', { name: /welcome to cyberdefense security/i, level: 1 })).toBeInTheDocument()
  })
})

describe('SOC console shell', () => {
  function mockOnboarded() {
    mockFetch((url) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: makeUser() }
      if (url.endsWith('/organization')) return { status: 200, body: ORG }
      if (url.includes('/dashboard')) return { status: 200, body: populatedDashboard() }
      return { status: 404, body: {} }
    })
  }

  it('renders all 14 navigation sections', async () => {
    mockOnboarded()
    renderApp('/')
    const nav = await screen.findByRole('navigation', { name: 'SOC modules' })
    const links = within(nav).getAllByRole('link')
    expect(links).toHaveLength(14)
    expect(links.map((l) => l.textContent)).toEqual(expect.arrayContaining(MODULES.map((m) => expect.stringContaining(m.label))))
  })

  it.skipIf(!MODULES.some((m) => m.phase > CURRENT_PHASE))('labels unimplemented modules as scheduled instead of showing fake data', async () => {
    const pending = MODULES.find((m) => m.phase > CURRENT_PHASE)!
    mockOnboarded()
    renderApp(pending.path)
    expect(await screen.findByText(new RegExp(`not yet available · scheduled for phase ${pending.phase}`, 'i'))).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: pending.label, level: 2 })).toBeInTheDocument()
  })

  it('switches mentor explanations between Azerbaijani and English', async () => {
    mockOnboarded()
    renderApp('/')
    const note = await screen.findByRole('complementary', { name: 'Mentor note' })
    expect(within(note).getByText(/əvvəlcə həcmə və mənbələrə bax/i)).toBeInTheDocument()
    await userEvent.setup().click(within(note).getByRole('button', { name: 'EN' }))
    expect(within(note).getByText(/start with volume and sources/i)).toBeInTheDocument()
  })

  it('signs out through the user menu and returns to sign-in', async () => {
    mockFetch((url) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: makeUser() }
      if (url.endsWith('/auth/logout')) return { status: 200, body: { message: 'Signed out.' } }
      if (url.endsWith('/organization')) return { status: 200, body: ORG }
      return { status: 404, body: {} }
    })
    renderApp('/')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: /aysel mammadova/i }))
    await user.click(screen.getByRole('menuitem', { name: /sign out/i }))
    await waitFor(() => expect(screen.getByRole('heading', { name: /sign in to the soc console/i })).toBeInTheDocument())
    expect(screen.getByText('You have signed out.')).toBeInTheDocument()
  })
})

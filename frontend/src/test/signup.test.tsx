import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { makeUser, mockFetch, ORG, renderApp } from './utils'

const anon = { status: 401, body: { detail: { code: 'not_authenticated', message: 'Authentication required.' } } }

describe('invite-code sign-up', () => {
  it('hides the sign-up link when sign-up is closed', async () => {
    mockFetch((url) => (url.endsWith('/auth/signup') ? { status: 200, body: { enabled: false } } : anon))
    renderApp('/login')
    expect(await screen.findByRole('heading', { name: /sign in to the soc console/i })).toBeInTheDocument()
    await new Promise((r) => setTimeout(r, 20))
    expect(screen.queryByRole('link', { name: /create an account/i })).toBeNull()
  })

  it('creates an account with the invite code and starts onboarding', async () => {
    let signedUp = false
    const fetchMock = mockFetch((url, init) => {
      if (url.endsWith('/auth/signup') && init?.method === 'POST') {
        signedUp = true
        return { status: 201, body: makeUser({ username: 's.mammadli', onboarding_completed: false }) }
      }
      if (url.endsWith('/auth/signup')) return { status: 200, body: { enabled: true } }
      if (url.endsWith('/auth/me'))
        return signedUp ? { status: 200, body: makeUser({ username: 's.mammadli', onboarding_completed: false }) } : anon
      if (url.endsWith('/onboarding'))
        return { status: 200, body: { steps: [{ key: 'welcome', title: 'Welcome to CYBERDEFENSE SECURITY', completed: false, completed_at: null }], completed: false, completed_at: null, next_step: 'welcome' } }
      if (url.endsWith('/organization')) return { status: 200, body: ORG }
      return { status: 404, body: {} }
    })
    renderApp('/login')
    const u = userEvent.setup()
    await u.click(await screen.findByRole('link', { name: /create an account/i }))
    await screen.findByRole('heading', { name: /create your analyst account/i })
    const submit = screen.getByRole('button', { name: 'Create account' })
    await u.type(screen.getByLabelText('Invite code'), 'Lab-Invite-2026')
    await u.type(screen.getByLabelText('Full name'), 'Samir Mammadli')
    await u.type(screen.getByLabelText('Username'), 'S.Mammadli')
    await u.type(screen.getByLabelText('Email'), 's.mammadli@lab.test')
    await u.type(screen.getByLabelText('Password'), 'weak')
    expect(submit).toBeDisabled()
    await u.clear(screen.getByLabelText('Password'))
    await u.type(screen.getByLabelText('Password'), 'Blue-Shield#2026')
    await u.type(screen.getByLabelText('Confirm password'), 'Blue-Shield#2026')
    expect(submit).toBeEnabled()
    await u.click(submit)
    expect(await screen.findByRole('heading', { name: /welcome to cyberdefense security/i, level: 1 })).toBeInTheDocument()
    const post = fetchMock.mock.calls.find(([url, init]) => String(url).endsWith('/auth/signup') && init?.method === 'POST')!
    expect(JSON.parse(String(post[1]!.body))).toEqual({ invite_code: 'Lab-Invite-2026', username: 's.mammadli',
      email: 's.mammadli@lab.test', full_name: 'Samir Mammadli', password: 'Blue-Shield#2026' })
  })

  it('shows the server message for a wrong invite code', async () => {
    mockFetch((url, init) => {
      if (url.endsWith('/auth/signup') && init?.method === 'POST')
        return { status: 403, body: { detail: { code: 'invalid_invite_code', message: 'The invite code is not valid.' } } }
      if (url.endsWith('/auth/signup')) return { status: 200, body: { enabled: true } }
      return anon
    })
    renderApp('/signup')
    const u = userEvent.setup()
    await u.type(await screen.findByLabelText('Invite code'), 'nope-nope')
    await u.type(screen.getByLabelText('Full name'), 'Samir Mammadli')
    await u.type(screen.getByLabelText('Username'), 's.mammadli')
    await u.type(screen.getByLabelText('Email'), 's@lab.test')
    await u.type(screen.getByLabelText('Password'), 'Blue-Shield#2026')
    await u.type(screen.getByLabelText('Confirm password'), 'Blue-Shield#2026')
    await u.click(screen.getByRole('button', { name: 'Create account' }))
    await waitFor(() => expect(screen.getByText('The invite code is not valid.')).toBeInTheDocument())
  })
})

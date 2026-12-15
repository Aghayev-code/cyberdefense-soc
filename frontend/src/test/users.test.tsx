import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import type { AdminUser } from '../lib/types'
import { makeUser, mockFetch, ORG, renderApp } from './utils'

const ADMIN = makeUser({ username: 'admin', full_name: 'Platform Administrator', role: 'admin', role_label: 'Platform Administrator',
  permissions: ['users:manage', 'events:read', 'training:access'] })

function row(over: Partial<AdminUser> = {}): AdminUser {
  return {
    public_id: 'USR-AAA', username: 'admin', email: 'admin@cyberdefense.lab', full_name: 'Platform Administrator',
    job_title: 'Platform Administrator', role: 'admin', role_label: 'Platform Administrator', is_active: true,
    must_change_password: false, onboarding_completed: true, locked: false, locked_until: null, failed_login_attempts: 0,
    last_login_at: '2026-12-15T09:00:00Z', password_changed_at: null, created_at: '2026-12-01T09:00:00Z',
    active_sessions: 1, is_you: true, is_owner: false, workspace: 'team', ...over,
  }
}

describe('Users administration page', () => {
  it('is hidden from analysts and refuses to load for them', async () => {
    const fetchMock = mockFetch((url) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: makeUser() }
      if (url.endsWith('/organization')) return { status: 200, body: ORG }
      return { status: 404, body: {} }
    })
    renderApp('/admin/users')
    expect(await screen.findByText(/administrators only/i)).toBeInTheDocument()
    const nav = screen.getByRole('navigation', { name: 'SOC modules' })
    expect(within(nav).queryByRole('link', { name: 'Users' })).toBeNull()
    expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/api/users'))).toBe(false)
  })

  it('lets an admin create a user and shows the temporary password once', async () => {
    const created = row({ public_id: 'USR-NEW', username: 'n.huseynova', email: 'n.huseynova@lab.test', full_name: 'Nigar Huseynova',
      role: 'junior_analyst', role_label: 'Junior SOC Analyst (Tier 1)', job_title: 'Junior SOC Analyst', is_you: false,
      must_change_password: true, onboarding_completed: false, last_login_at: null, active_sessions: 0 })
    const fetchMock = mockFetch((url, init) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: ADMIN }
      if (url.endsWith('/organization')) return { status: 200, body: ORG }
      if (url.endsWith('/api/users') && init?.method === 'POST')
        return { status: 201, body: { user: created, temporary_password: 'Tmp-abcdefGHIJ12-9a' } }
      if (url.endsWith('/api/users')) return { status: 200, body: [row()] }
      return { status: 404, body: {} }
    })
    renderApp('/admin/users')
    const nav = await screen.findByRole('navigation', { name: 'SOC modules' })
    expect(within(nav).getByRole('link', { name: 'Users' })).toHaveAttribute('href', '/admin/users')
    expect(await screen.findByText('admin · admin@cyberdefense.lab')).toBeInTheDocument()
    // Own account cannot be reset or deactivated from this page.
    expect(screen.queryByRole('button', { name: /reset password/i })).toBeNull()

    const u = userEvent.setup()
    await u.click(screen.getByRole('button', { name: /new user/i }))
    const dialog = await screen.findByRole('dialog', { name: 'New user' })
    await u.type(within(dialog).getByLabelText('Username'), 'Bad Name')
    expect(within(dialog).getByText(/lower-case letters/)).toBeInTheDocument()
    await u.clear(within(dialog).getByLabelText('Username'))
    await u.type(within(dialog).getByLabelText('Full name'), 'Nigar Huseynova')
    await u.type(within(dialog).getByLabelText('Username'), 'N.Huseynova')
    await u.type(within(dialog).getByLabelText('Email'), 'n.huseynova@lab.test')
    await u.click(within(dialog).getByRole('button', { name: 'Create user' }))

    const done = await screen.findByRole('dialog', { name: 'User created' })
    expect(within(done).getByTestId('temp-password')).toHaveTextContent('Tmp-abcdefGHIJ12-9a')
    const post = fetchMock.mock.calls.find(([url, init]) => String(url).endsWith('/api/users') && init?.method === 'POST')!
    expect(JSON.parse(String(post[1]!.body))).toEqual({ username: 'n.huseynova', email: 'n.huseynova@lab.test',
      full_name: 'Nigar Huseynova', role: 'junior_analyst' })
    await u.click(within(done).getByRole('button', { name: 'Done' }))
    await waitFor(() => expect(screen.queryByTestId('temp-password')).toBeNull())
    expect(screen.getByText('n.huseynova · n.huseynova@lab.test')).toBeInTheDocument()
    expect(screen.getByText('Must change password')).toBeInTheDocument()
  })

  it('confirms before resetting a password and unlocks locked accounts', async () => {
    const other = row({ public_id: 'USR-T', username: 't.user', email: 't@lab.test', full_name: 'Test User', is_you: false,
      locked: true, failed_login_attempts: 0, role: 'junior_analyst', role_label: 'Junior SOC Analyst (Tier 1)' })
    const fetchMock = mockFetch((url) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: ADMIN }
      if (url.endsWith('/organization')) return { status: 200, body: ORG }
      if (url.endsWith('/users/USR-T/role')) return { status: 200, body: { ...other, locked: false, role: 'senior_analyst', role_label: 'Senior SOC Analyst (Tier 2)' } }
      if (url.endsWith('/users/USR-T/unlock')) return { status: 200, body: { ...other, locked: false } }
      if (url.endsWith('/users/USR-T/reset-password'))
        return { status: 200, body: { user: { ...other, locked: false, must_change_password: true }, temporary_password: 'Tmp-zzzzzzzzzzzz-9a' } }
      if (url.endsWith('/api/users')) return { status: 200, body: [row(), other] }
      return { status: 404, body: {} }
    })
    renderApp('/admin/users')
    const u = userEvent.setup()
    await u.click(await screen.findByRole('button', { name: /unlock/i }))
    await waitFor(() => expect(screen.queryByText('Locked')).toBeNull())

    await u.selectOptions(screen.getByLabelText('Role of t.user'), 'senior_analyst')
    await waitFor(() => expect(fetchMock.mock.calls.some(([url, init]) => String(url).endsWith('/users/USR-T/role')
      && JSON.parse(String(init?.body)).role === 'senior_analyst')).toBe(true))

    await u.click(screen.getByRole('button', { name: /reset password/i }))
    const confirm = await screen.findByRole('dialog', { name: 'Reset password' })
    expect(fetchMock.mock.calls.some(([url]) => String(url).includes('reset-password'))).toBe(false)
    await u.click(within(confirm).getByRole('button', { name: 'Reset password' }))
    const done = await screen.findByRole('dialog', { name: 'Password reset' })
    expect(within(done).getByTestId('temp-password')).toHaveTextContent('Tmp-zzzzzzzzzzzz-9a')
  })
})

describe('owner protection', () => {
  it('shows the owner badge and no actions for the owner account', async () => {
    mockFetch((url) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: ADMIN }
      if (url.endsWith('/organization')) return { status: 200, body: ORG }
      if (url.endsWith('/api/users'))
        return { status: 200, body: [row({ username: 'second.admin', email: 's@lab.test', full_name: 'Second Admin' }),
          row({ public_id: 'USR-OWN', username: 'admin', email: 'admin@cyberdefense.lab', full_name: 'Owner Person', is_you: false, is_owner: true })] }
      return { status: 404, body: {} }
    })
    renderApp('/admin/users')
    expect(await screen.findByText('Owner')).toBeInTheDocument()
    expect(screen.getByText('Protected account')).toBeInTheDocument()
    expect(screen.queryByLabelText('Role of admin')).toBeNull()
    expect(screen.queryByRole('button', { name: /reset password/i })).toBeNull()
    expect(screen.queryByRole('button', { name: /deactivate/i })).toBeNull()
  })
})

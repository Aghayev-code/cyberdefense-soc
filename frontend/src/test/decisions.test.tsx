import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import type { DecisionPoint, InvestigationWorkspace } from '../lib/types'
import { makeUser, mockFetch, renderApp } from './utils'
import { WS } from './wsFixture'

const USER = makeUser({ permissions: ['events:read', 'alerts:read', 'alerts:triage', 'investigations:work', 'rules:read', 'profile:manage_own'] })

const D: DecisionPoint = {
  id: 'auth-1', stage: 'first_step', stage_label: 'First step', prompt: 'Many failed logons were detected. What do you check first?',
  options: [{ id: 'a', text: 'Whether any logon succeeded.' }, { id: 'b', text: 'Reset the password.' }], hint: null, hint_used: false, answer: null,
}

describe('decision points', () => {
  it('asks for a hint, then confirms a choice and shows process feedback', async () => {
    const posted: string[] = []
    mockFetch((url, init) => {
      if (url.endsWith('/auth/me')) return { status: 200, body: USER }
      if (url.endsWith('/decisions/auth-1/hint')) { posted.push('hint'); return { status: 200, body: { decisions: [{ ...D, hint_used: true, hint: 'Uğursuz cəhdlər normaldır.' }] } } }
      if (url.endsWith('/decisions/auth-1') && init?.method === 'POST') {
        posted.push(String(init.body))
        return { status: 200, body: { decisions: [{ ...D, hint_used: true, hint: 'Uğursuz cəhdlər normaldır.', answer: { choice: 'a', points: 1, max: 2, at: '',
          feedback: { assessment: 'appropriate', why: 'Ən vacib sual budur.', consequence: 'Risk erkən yoxlanır.', evidence: '4624', missing: 'Mənbə?', next_step: 'Asset yoxla.' } } }] } }
      }
      if (url.endsWith('/investigations/INV-1')) return { status: 200, body: { ...WS, decisions: [D] } as InvestigationWorkspace }
      return { status: 404, body: {} }
    })
    renderApp('/investigations/INV-1')
    const user = userEvent.setup()
    const panel = (await screen.findByRole('heading', { name: /Decision Points/ })).closest('section')!
    const confirm = within(panel).getByRole('button', { name: 'Confirm decision' })
    expect(confirm).toBeDisabled()
    expect(within(panel).queryByText(/Appropriate/)).toBeNull()
    await user.click(within(panel).getByRole('button', { name: /Hint/ }))
    expect(await within(panel).findByText('Uğursuz cəhdlər normaldır.')).toBeInTheDocument()
    expect(within(panel).queryByRole('button', { name: /Hint/ })).toBeNull()
    await user.click(within(panel).getByRole('radio', { name: /logon succeeded/ }))
    await user.click(confirm)
    expect(await within(panel).findByText(/Appropriate step · 1\/2 points/)).toBeInTheDocument()
    expect(within(panel).getByText('Ən vacib sual budur.')).toBeInTheDocument()
    expect(within(panel).getByRole('radio', { name: /Reset the password/ })).toBeDisabled()
    await waitFor(() => expect(posted).toEqual(['hint', '{"option":"a"}']))
  })
})

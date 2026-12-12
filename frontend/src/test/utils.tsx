import { render } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import App from '../App'
import { AuthProvider } from '../auth/AuthContext'
import type { CurrentUser } from '../lib/types'

export function makeUser(overrides: Partial<CurrentUser> = {}): CurrentUser {
  return {
    public_id: 'USR-TEST000001',
    username: 'demo.analyst',
    email: 'demo.analyst@cyberdefense.lab',
    full_name: 'Aysel Mammadova',
    job_title: 'Junior SOC Analyst',
    department: 'Security Operations Center',
    role: 'junior_analyst',
    role_label: 'Junior SOC Analyst (Tier 1)',
    permissions: ['events:read', 'logs:ingest', 'profile:manage_own'],
    timezone: 'UTC',
    explanation_language: 'az',
    experience_level: 'security_student',
    must_change_password: false,
    onboarding_completed: true,
    onboarding_completed_at: '2026-12-12T10:00:00Z',
    lab_policy_acknowledged_at: '2026-12-12T09:59:00Z',
    last_login_at: '2026-12-12T09:00:00Z',
    password_changed_at: '2026-12-12T09:01:00Z',
    created_at: '2026-12-01T09:00:00Z',
    mentor: { public_id: 'USR-MENTOR0001', full_name: 'Michael Carter', job_title: 'Senior SOC Analyst' },
    ...overrides,
  }
}

type Handler = (url: string, init?: RequestInit) => { status: number; body: unknown }

/** Route-based fetch mock. Unknown routes return 404. */
export function mockFetch(handler: Handler) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const { status, body } = handler(String(input), init)
    return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
  })
}

export function renderApp(path = '/') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthProvider>
        <App />
      </AuthProvider>
    </MemoryRouter>,
  )
}

export const ORG = {
  company: { name: 'CYBERDEFENSE SECURITY', unit: 'Security Operations Center', soc_model: '24/7', environment: 'lab' },
  mentor: null,
}

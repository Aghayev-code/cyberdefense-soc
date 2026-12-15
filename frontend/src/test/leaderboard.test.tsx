import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { LeaderboardCard } from '../components/performance/LeaderboardCard'
import type { Leaderboard, TrackCertificate } from '../lib/types'
import { makeUser, mockFetch, renderApp } from './utils'

const JUNIOR = makeUser({ permissions: ['events:read', 'training:access', 'profile:manage_own'] })

function routes(extra: (url: string) => { status: number; body: unknown } | null) {
  return mockFetch((url) => {
    const hit = extra(url)
    if (hit) return hit
    if (url.endsWith('/auth/me')) return { status: 200, body: JUNIOR }
    return { status: 404, body: {} }
  })
}

describe('Leaderboard card', () => {
  it('lists ranked analysts and marks the current user', async () => {
    const board: Leaderboard = {
      entries: [
        { rank: 1, name: 'Leyla H.', xp: 420, level: 'SOC Analyst I', is_you: false },
        { rank: 2, name: 'Test A.', xp: 275, level: 'SOC Analyst I', is_you: true },
      ],
      total_ranked: 2, me: { rank: 2, xp: 275, level: 'SOC Analyst I' },
    }
    routes((url) => (url.endsWith('/performance/leaderboard') ? { status: 200, body: board } : null))
    render(<LeaderboardCard />)
    const list = await screen.findByRole('list', { name: 'Leaderboard' })
    const items = within(list).getAllByRole('listitem')
    expect(items).toHaveLength(2)
    expect(items[0]).toHaveTextContent('Leyla H.')
    expect(items[1]).toHaveTextContent('(you)')
    expect(screen.getByText('You are #2 of 2 · 275 XP')).toBeInTheDocument()
  })
})

describe('Networking certificate page', () => {
  it('explains how to earn it while modules remain', async () => {
    const c: TrackCertificate = { track: 'Networking', modules_total: 23, modules_completed: 5, earned: false }
    routes((url) => (url.endsWith('/networking/certificate') ? { status: 200, body: c } : null))
    renderApp('/learning/networking/certificate')
    expect(await screen.findByText(/Hazırda 5 \/ 23 modul tamamlanıb/)).toBeInTheDocument()
    expect(screen.queryByRole('article', { name: 'Certificate of completion' })).toBeNull()
    expect(screen.queryByRole('button', { name: /print/i })).toBeNull()
  })

  it('shows the certificate with its id once earned', async () => {
    const c: TrackCertificate = { track: 'Networking', modules_total: 23, modules_completed: 23, earned: true,
      certificate_id: 'CERT-NET-ABCDEF1234', full_name: 'Test Analyst', completed_at: '2026-12-14T10:00:00Z', xp: 2300 }
    routes((url) => (url.endsWith('/networking/certificate') ? { status: 200, body: c } : null))
    renderApp('/learning/networking/certificate')
    const cert = await screen.findByRole('article', { name: 'Certificate of completion' })
    expect(within(cert).getByText('Test Analyst')).toBeInTheDocument()
    expect(within(cert).getByText('CERT-NET-ABCDEF1234')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /print or save as pdf/i })).toBeInTheDocument()
  })
})

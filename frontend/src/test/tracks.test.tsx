import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import type { NetModuleDetail, ReportResult, TrackDetail } from '../lib/types'
import { makeUser, mockFetch, renderApp } from './utils'

const JUNIOR = makeUser({ permissions: ['events:read', 'alerts:read', 'training:access', 'profile:manage_own'] })

function routes(extra: (url: string, init?: RequestInit) => { status: number; body: unknown } | null) {
  return mockFetch((url, init) => {
    const hit = extra(url, init)
    if (hit) return hit
    if (url.endsWith('/auth/me')) return { status: 200, body: JUNIOR }
    return { status: 404, body: {} }
  })
}

const STATUS = {
  lessons_passed: true, lesson_status: { events: true }, lab_open: true, lab_passed: true, lab_best: { correct: 2, total: 2 },
  soc_open: true, soc_passed: true, soc_best: { correct: 1, total: 1 }, completed: false, pt_done: [], xp_earned: 105, xp_possible: 185,
  ext_done: [], report_open: true, report_passed: false, report_best: null,
}

const MOD: NetModuleDetail = {
  ...STATUS, key: 'demo-capstone', num: 1, category: 'capstone', title: 'Demo Capstone', title_az: 'Demo', icon: '🏁', summary: 'Demo',
  status: 'ready', lessons: [{ key: 'events', title: 'Eventlər' }], questions: 1, pt_tasks: 0, lab_tasks: 2, soc_tasks: 1, ext_tasks: 1,
  capstone: true, nav: { previous: null, next: null }, faq: [],
  theory: [{ key: 'events', title: 'Eventlər', short: '', sections: [], pass_mark: 1, pt: [],
    questions: [{ id: 'q2', text: 'Bu logda nə görünür?', options: ['Brute force', 'Normal iş'], context: '10:00:01 4625 admin' }] }],
  lab: { pass_mark: 2, real_tools: [], capture: [], cli: '', platform: [], tasks: [
    { id: 'l1', tool: 'evidence', kind: 'text', prompt: 'Neçə uğursuz giriş?', hint: '4625-ləri sayın.', evidence: '', options: [], level: 'beginner' },
    { id: 'l2', tool: 'evidence', kind: 'text', prompt: 'Hansı IP?', hint: 'Mənbə IP sahəsi.', evidence: '', options: [], level: 'intermediate' },
    { id: 'l3', tool: 'evidence', kind: 'text', prompt: 'Hansı hesab?', hint: '', evidence: '', options: [], level: 'advanced' },
  ] },
  soc: { title: 'Demo SOC', brief: 'Brief', evidence: [], tasks: [], pass_mark: 1, conclusion: 'Yazın', level: 'intermediate' },
  history: [],
  track: { key: 'demo', title: 'Demo Track', title_az: 'Demo', icon: '🧪', summary: 'Test', path: '/learning/tracks/demo' },
  ext: [{ id: 'x1', tool: 'Event Viewer', title: '4625-i tapın', setup: [], steps: [{ kind: 'cmd', text: 'eventvwr.msc' }],
    expected: '4625 görünür', checklist: ['Filtr quruldu', 'Event açıldı'], note: '', required: true }],
  report: {
    form: { pass_mark: 70, min_actions: 3, sections: [
      { key: 'summary', title: 'Incident Summary', hint: 'Nə baş verdi' },
      { key: 'conclusion', title: 'Final Conclusion', hint: 'Hökm' },
    ] },
    open: true, draft: { summary: '', conclusion: '' }, status: 'draft', score: null, best_score: null, submissions: 0, last: null, submitted_at: null,
  },
}

describe('SOC expansion tracks', () => {
  it('lists a planned track roadmap without opening modules', async () => {
    const t: TrackDetail = {
      key: 'windows', title: 'Windows Event Logs', title_az: 'Windows Event Log-ları', icon: '🪟', summary: '10 modul', path: '/learning/tracks/windows',
      cert_rule: 'full', categories: [{ key: 'basics', title: 'I. Əsaslar' }],
      modules: [{ ...STATUS, completed: false, key: 'win-architecture', num: 1, category: 'basics', title: 'Windows Logging Architecture',
        title_az: 'Windows log arxitekturası', icon: '🪟', summary: 'Event Viewer', status: 'planned', lessons: [], questions: 0, pt_tasks: 0,
        lab_tasks: 0, soc_tasks: 0 }],
    }
    routes((url) => (url.endsWith('/learning/tracks/windows') ? { status: 200, body: t } : null))
    renderApp('/learning/tracks/windows')
    expect(await screen.findByRole('heading', { name: /Windows Event Logs/ })).toBeInTheDocument()
    expect(screen.getByText('Windows Logging Architecture')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /Windows Logging Architecture/ })).toBeNull()   // planned: not a link
    expect(screen.getByRole('link', { name: 'Back to Learning Center' })).toHaveAttribute('href', '/learning')
  })

  it('shows difficulty levels, hint rules and question context', async () => {
    routes((url) => (url.endsWith('/learning/tracks/demo/demo-capstone') ? { status: 200, body: MOD } : null))
    const u = userEvent.setup()
    renderApp('/learning/tracks/demo/demo-capstone?part=lab')
    expect(await screen.findByText('Beginner')).toBeInTheDocument()
    expect(screen.getByText('Intermediate')).toBeInTheDocument()
    expect(screen.getByText('Advanced')).toBeInTheDocument()
    expect(screen.getByText('İpucu: 4625-ləri sayın.')).toBeInTheDocument()
    expect(screen.queryByText('İpucu: Mənbə IP sahəsi.')).toBeNull()
    await u.click(screen.getByRole('button', { name: 'Show hint' }))
    expect(screen.getByText('İpucu: Mənbə IP sahəsi.')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Back to Demo Track modules' })).toHaveAttribute('href', '/learning/tracks/demo')

    await u.click(screen.getByRole('tab', { name: /Knowledge check/ }))
    expect(await screen.findByText('10:00:01 4625 admin')).toBeInTheDocument()
  })

  it('real tool tasks need the checklist and are self-reported', async () => {
    const fetchMock = routes((url, init) => {
      if (url.endsWith('/ext/x1') && init?.method === 'PUT') return { status: 200, body: { id: 'x1', done: true } }
      if (url.endsWith('/learning/tracks/demo/demo-capstone')) return { status: 200, body: MOD }
      return null
    })
    const u = userEvent.setup()
    renderApp('/learning/tracks/demo/demo-capstone?part=tools')
    const card = await screen.findByRole('region', { name: /Real tool task/ })
    const btn = within(card).getByRole('button', { name: 'I completed this task' })
    expect(btn).toBeDisabled()
    await u.click(within(card).getByLabelText('Filtr quruldu'))
    await u.click(within(card).getByLabelText('Event açıldı'))
    expect(btn).toBeEnabled()
    await u.click(btn)
    expect(fetchMock.mock.calls.some(([url, init]) => String(url).endsWith('/learning/tracks/demo/demo-capstone/ext/x1') && (init as RequestInit)?.method === 'PUT')).toBe(true)
  })

  it('submits the incident report and shows the rubric and the model report', async () => {
    const result: ReportResult = {
      score: 84, passed: true, pass_mark: 70, submissions: 1,
      sections: [{ key: 'summary', title: 'Incident Summary', points: 8, max: 8, notes: [] },
        { key: 'conclusion', title: 'Final Conclusion', points: 4, max: 8, notes: ['Nəticədə ziddiyyət var'] }],
      model_report: [{ key: 'summary', title: 'Incident Summary', text: 'Model xülasə.' }],
      not_iocs: [{ value: '10.0.0.10', why: 'domain controller' }],
    }
    const fetchMock = routes((url, init) => {
      if (url.endsWith('/report/submit') && init?.method === 'POST') return { status: 200, body: result }
      if (url.endsWith('/learning/tracks/demo/demo-capstone')) return { status: 200, body: MOD }
      return null
    })
    const u = userEvent.setup()
    renderApp('/learning/tracks/demo/demo-capstone?part=report')
    const form = await screen.findByRole('form', { name: 'Incident report form' })
    const submit = within(form).getByRole('button', { name: 'Submit report' })
    expect(submit).toBeDisabled()
    await u.type(within(form).getByLabelText(/Incident Summary/), 'x'.repeat(150))
    await u.type(within(form).getByLabelText(/Final Conclusion/), 'True positive: hesab ələ keçirilib və persistence qurulub.')
    expect(submit).toBeEnabled()
    await u.click(submit)
    expect(await screen.findByText('Score 84 / 100 (pass mark 70)')).toBeInTheDocument()
    expect(screen.getByText('Nəticədə ziddiyyət var')).toBeInTheDocument()
    expect(screen.getByText('Model xülasə.')).toBeInTheDocument()
    const sent = fetchMock.mock.calls.find(([url]) => String(url).endsWith('/report/submit'))!
    expect(JSON.parse(String((sent[1] as RequestInit).body)).sections.summary).toHaveLength(150)
  })

  it('verifies a certificate publicly', async () => {
    mockFetch((url) => {
      if (url.endsWith('/certificates/CERT-WIN-ABC')) return { status: 200, body: {
        valid: true, certificate_id: 'CERT-WIN-ABC', full_name: 'Aynur Karimova', track: 'Windows Event Logs',
        completed_at: '2026-12-14T10:00:00Z', issued_at: '2026-12-14T10:05:00Z' } }
      if (url.endsWith('/auth/me')) return { status: 401, body: { detail: { code: 'not_authenticated', message: 'Sign in' } } }
      return { status: 404, body: { detail: { code: 'not_found', message: 'No certificate with this id.' } } }
    })
    renderApp('/verify/CERT-WIN-ABC')
    expect(await screen.findByText('Valid certificate')).toBeInTheDocument()
    expect(screen.getByText('Aynur Karimova')).toBeInTheDocument()
    expect(screen.getByText('Windows Event Logs')).toBeInTheDocument()
  })

  it('says when a certificate id was never issued', async () => {
    mockFetch((url) => {
      if (url.endsWith('/auth/me')) return { status: 401, body: { detail: { code: 'not_authenticated', message: 'Sign in' } } }
      return { status: 404, body: { detail: { code: 'not_found', message: 'No certificate with this id.' } } }
    })
    renderApp('/verify/CERT-NOPE')
    expect(await screen.findByText('No certificate with this id was issued.')).toBeInTheDocument()
  })
})

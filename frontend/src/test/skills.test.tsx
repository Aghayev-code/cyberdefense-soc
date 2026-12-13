import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import { SKILL_ORDER, SkillsView } from '../components/investigation/SkillsView'
import type { SkillEvaluation } from '../lib/types'

const cat = (score: number | null, en: string) => ({ score, max: 100, label: { en, az: en + ' (az)' }, explanation: { en: `${en} explained`, az: `${en} izah` } })
const SKILLS: SkillEvaluation = {
  categories: {
    evidence_collection: cat(80, 'Evidence collection'), log_analysis: cat(67, 'Log analysis'), correlation: cat(50, 'Event correlation'),
    timeline: cat(40, 'Timeline reconstruction'), decision_making: cat(33, 'Decision making'), classification: cat(null, 'Incident classification'),
    reasoning: cat(90, 'Written reasoning'),
  },
  overall: 60,
  decisions: [
    { id: 'ps-1', prompt: 'What first?', choice: 'Full command line', quality: 'best', points: 2, hint_used: false, best_option: 'Full command line' },
    { id: 'ps-2', prompt: 'How to tell?', choice: 'Decide from encoding', quality: 'poor', points: 0, hint_used: true, best_option: 'Check role and ticket' },
    { id: 'ps-3', prompt: 'Before deciding?', choice: null, quality: null, points: 0, hint_used: false, best_option: 'Write findings' },
  ],
  missed_evidence: [{ event_id: 'EVT-ABC123', timestamp: '2026-12-12T09:00:00Z', summary: 'powershell.exe started', in_alert: false }],
  unnecessary_steps: [{ en: 'EVD-1 is unrelated but was marked important.', az: 'EVD-1 əlaqəli deyil.' }],
  recommended_topics: [{ key: 'alert-triage', title: 'Alert Triage', because: 'decision_making' }],
  note: { en: 'Rule-based; not interpreted by AI.', az: 'Qaydalara əsaslanır.' },
}

describe('skill breakdown', () => {
  it('shows all seven categories, decisions, missed evidence and learning links', () => {
    render(<MemoryRouter><SkillsView skills={SKILLS} quality={70} language="az" timeZone="UTC" /></MemoryRouter>)
    expect(screen.getAllByRole('meter')).toHaveLength(SKILL_ORDER.length)
    expect(screen.getByRole('meter', { name: 'Log analysis' })).toHaveAttribute('aria-valuenow', '67')
    expect(screen.getByText('not graded')).toBeInTheDocument()
    expect(screen.getByText('Log analysis izah')).toBeInTheDocument()
    expect(screen.getByText(/quality score for XP/)).toHaveTextContent('70')
    expect(screen.getByText('Best step: Check role and ticket')).toBeInTheDocument()
    expect(screen.getByText('Not answered.')).toBeInTheDocument()
    expect(screen.getByText('EVT-ABC123')).toBeInTheDocument()
    expect(screen.getByText('EVD-1 əlaqəli deyil.')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Alert Triage/ })).toHaveAttribute('href', '/learning/topics/alert-triage')
  })
})

import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import type { LabResult, Performance, ScenarioDetail, TopicDetail } from '../lib/types'
import { makeUser, mockFetch, renderApp } from './utils'

const JUNIOR = makeUser({ permissions: ['events:read', 'alerts:read', 'alerts:triage', 'investigations:work', 'rules:read', 'training:access', 'profile:manage_own'] })

function routes(extra: (url: string, init?: RequestInit) => { status: number; body: unknown } | null) {
  return mockFetch((url, init) => {
    const hit = extra(url, init)
    if (hit) return hit
    if (url.endsWith('/auth/me')) return { status: 200, body: JUNIOR }
    return { status: 404, body: {} }
  })
}

const TOPIC: TopicDetail = {
  key: 'windows-logs', title: 'Windows Event Logs', title_az: 'Windows Event Log-ları', summary: 'Event ID-lər',
  sections: [{ heading: 'Autentifikasiya eventləri', body: '4624 – uğurlu giriş', simple: 'Binanın qapısı hər girişi yazır.', example: 'Elektron kart qapısı.' }], terms: [{ term: 'Event ID', definition: 'rəqəm' }],
  examples: [{ label: 'CDS-DR-001', description: 'qayda', path: '/detection-rules/CDS-DR-001' }],
  questions: [
    { id: 'q1', text: 'Uğursuz giriş hansı Event ID-dir?', options: ['4624', '4625'] },
    { id: 'q2', text: 'LogonType 10?', options: ['RDP', 'Xidmət'] },
  ],
  written: [{ id: 'w1', text: 'LogonType 10 nədir?', saved: null }], pass_mark: 2,
  practice: [{ key: 'SCN-11', title: 'Suspicious Account Creation', difficulty: 'beginner' }],
  attempts: 0, passed: false, best: null, nav: { previous: 'linux-logs', next: null }, history: [],
}

describe('Learning Center', () => {
  it('shows plain explanations and reveals a written model answer only after the analyst writes one', async () => {
    let sent: unknown = null
    let covered: unknown = null
    routes((url, init) => {
      if (url.endsWith('/written/w1/covered') && init?.method === 'PUT') {
        covered = JSON.parse(String(init.body))
        return { status: 200, body: covered }
      }
      if (url.endsWith('/learning/topics/windows-logs/written/w1') && init?.method === 'POST') {
        sent = JSON.parse(String(init.body))
        return { status: 200, body: { id: 'w1', model_answer: 'Uzaqdan iş masası (RDP) ilə giriş.', key_points: ['RDP', 'Uzaqdan giriş'] } }
      }
      if (url.endsWith('/learning/topics/windows-logs')) return { status: 200, body: TOPIC }
      return null
    })
    renderApp('/learning/topics/windows-logs')
    const user = userEvent.setup()
    expect(await screen.findByText('Binanın qapısı hər girişi yazır.')).toBeInTheDocument()
    expect(screen.getByText('Elektron kart qapısı.')).toBeInTheDocument()
    expect(screen.getByText(/Pass with 2 of 2 correct/)).toBeInTheDocument()
    expect(screen.queryByText(/Uzaqdan iş masası/)).not.toBeInTheDocument()
    const compare = screen.getByRole('button', { name: 'Nümunə cavabla müqayisə et' })
    expect(compare).toBeDisabled()
    await user.type(screen.getByLabelText(/LogonType 10 nədir/), 'Uzaqdan masaüstü ilə giriş edilir')
    await user.click(compare)
    expect(await screen.findByText('Uzaqdan iş masası (RDP) ilə giriş.')).toBeInTheDocument()
    expect(sent).toEqual({ answer: 'Uzaqdan masaüstü ilə giriş edilir' })
    await user.click(screen.getByRole('checkbox', { name: 'RDP' }))
    expect(screen.getByText(/1 \/ 2 əsas fikir/)).toBeInTheDocument()
    await waitFor(() => expect(covered).toEqual({ covered: [0] }))
    expect(screen.getByRole('link', { name: /Suspicious Account Creation/ })).toHaveAttribute('href', '/learning/scenarios/SCN-11')
  })

  it('restores a saved written answer with its ticked key points', async () => {
    const saved = { answer: 'RDP ilə uzaqdan giriş', covered: [1], updated_at: '2026-12-12T09:00:00Z', model_answer: 'Uzaqdan iş masası (RDP) ilə giriş.', key_points: ['RDP', 'Uzaqdan giriş'] }
    routes((url) => (url.endsWith('/learning/topics/windows-logs') ? { status: 200, body: { ...TOPIC, written: [{ ...TOPIC.written[0], saved }] } } : null))
    renderApp('/learning/topics/windows-logs')
    expect(await screen.findByDisplayValue('RDP ilə uzaqdan giriş')).toBeInTheDocument()
    expect(screen.getByText('Uzaqdan iş masası (RDP) ilə giriş.')).toBeInTheDocument()
    expect(screen.getByRole('checkbox', { name: 'Uzaqdan giriş' })).toBeChecked()
    expect(screen.getByText(/Cavabınız yadda saxlanılıb/)).toBeInTheDocument()
  })

  it('lists and searches the glossary', async () => {
    routes((url) => {
      if (url.endsWith('/learning/glossary')) return { status: 200, body: { items: [
        { term: 'SIEM', definitions: ['Logları toplayan sistem'], topics: [{ key: 'siem', title: 'SIEM' }] },
        { term: 'Hash', definitions: ['Faylın barmaq izi'], topics: [{ key: 'evidence-handling', title: 'Evidence Handling' }] }] } }
      if (url.endsWith('/learning/topics')) return { status: 200, body: { pass_ratio: 0.8, xp_per_topic: 20, items: [] } }
      if (url.endsWith('/scenarios')) return { status: 200, body: { items: [] } }
      return null
    })
    renderApp('/learning?tab=glossary')
    expect(await screen.findByText('Faylın barmaq izi')).toBeInTheDocument()
    await userEvent.setup().type(screen.getByPlaceholderText(/Search terms/), 'barmaq')
    expect(screen.queryByText('Logları toplayan sistem')).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Evidence Handling' })).toHaveAttribute('href', '/learning/topics/evidence-handling')
  })

  it('grades a knowledge check on the server and shows explanations only after submitting', async () => {
    let posted: unknown = null
    routes((url, init) => {
      if (url.endsWith('/learning/topics/windows-logs/check')) {
        posted = JSON.parse(String(init?.body))
        return { status: 200, body: { correct: 2, total: 2, passed: true, xp_awarded: 20, results: [
          { id: 'q1', chosen: 1, correct_option: 1, is_correct: true, explanation: '4625 – An account failed to log on.' },
          { id: 'q2', chosen: 0, correct_option: 0, is_correct: true, explanation: 'RDP girişi.' }] } }
      }
      if (url.endsWith('/learning/topics/windows-logs')) return { status: 200, body: TOPIC }
      return null
    })
    renderApp('/learning/topics/windows-logs')
    const user = userEvent.setup()
    expect(await screen.findByRole('heading', { name: 'Windows Event Logs' })).toBeInTheDocument()
    expect(screen.queryByText(/An account failed to log on/)).not.toBeInTheDocument()
    const submit = screen.getByRole('button', { name: 'Submit answers' })
    expect(submit).toBeDisabled()
    await user.click(screen.getByRole('radio', { name: '4625' }))
    await user.click(screen.getByRole('radio', { name: 'RDP' }))
    await user.click(submit)
    expect(await screen.findByText(/\+20 XP/)).toBeInTheDocument()
    expect(posted).toEqual({ answers: { q1: 1, q2: 0 } })
    expect(screen.getByText(/An account failed to log on/)).toBeInTheDocument()
  })

  it('lists topics and scenarios with progress', async () => {
    routes((url) => {
      if (url.endsWith('/learning/topics')) return { status: 200, body: { pass_ratio: 0.66, xp_per_topic: 20, items: [
        { key: 'siem', title: 'SIEM', title_az: 'SIEM sistemləri', summary: 'Toplama', questions: 3, attempts: 1, passed: true, best: { correct: 3, total: 3 } }] } }
      if (url.endsWith('/scenarios')) return { status: 200, body: { items: [
        { key: 'SCN-01', title: 'Brute Force Leading to Account Compromise', difficulty: 'beginner', xp_multiplier: 1, background: '', background_az: '', logs: ['windows'],
          tasks: [], initial_alert_rule: 'CDS-DR-001', attempts: 1, completed: 1, best_score: 84, active_run: null }] } }
      return null
    })
    renderApp('/learning?tab=scenarios')
    const user = userEvent.setup()
    expect(await screen.findByRole('link', { name: /Brute Force Leading to Account Compromise/ })).toHaveAttribute('href', '/learning/scenarios/SCN-01')
    expect(screen.getByText('84')).toBeInTheDocument()
    expect(screen.getByRole('progressbar', { name: 'Scenarios completed' })).toHaveAttribute('aria-valuenow', '100')
    await user.click(screen.getByRole('tab', { name: /Topics/ }))
    expect(screen.getByRole('link', { name: /SIEM/ })).toHaveAttribute('href', '/learning/topics/siem')
  })
})

const SCENARIO: ScenarioDetail = {
  key: 'SCN-04', title: 'Suspicious File Hash', difficulty: 'intermediate', xp_multiplier: 1.25, background: 'A user started a program.',
  background_az: 'İstifadəçi proqramı işə salıb.', logs: ['windows', 'application'], tasks: ['Find the SHA256'], initial_alert_rule: 'CDS-DR-011',
  runs: [], review: null,
}

describe('scenarios', () => {
  it('starts a run and opens its investigation; the answer key stays hidden', async () => {
    const fetchMock = routes((url, init) => {
      if (url.endsWith('/scenarios/SCN-04/start') && init?.method === 'POST') return { status: 200, body: { created: true, run: {
        id: 'RUN-1', scenario_key: 'SCN-04', status: 'in_progress', started_at: '', completed_at: null, events_generated: 300, alert_id: 'ALT-1',
        investigation_id: 'INV-ABC', score: null, outcome: null, verdict: null, duration_seconds: null } } }
      if (url.endsWith('/scenarios/SCN-04')) return { status: 200, body: SCENARIO }
      return null
    })
    renderApp('/learning/scenarios/SCN-04')
    const user = userEvent.setup()
    expect(await screen.findByText(/revealed here after you submit/)).toBeInTheDocument()
    expect(screen.queryByText(/Answer key and debrief/)).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /Start scenario/ }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/investigations/INV-ABC'))).toBe(true))
  })

  it('shows the debrief after completion', async () => {
    routes((url) => {
      if (url.endsWith('/scenarios/SCN-04')) return { status: 200, body: { ...SCENARIO,
        runs: [{ id: 'RUN-1', scenario_key: 'SCN-04', status: 'completed', started_at: '2026-12-12T09:00:00Z', completed_at: '2026-12-12T09:30:00Z', events_generated: 300,
          alert_id: 'ALT-1', investigation_id: 'INV-ABC', score: 72, outcome: 'correct_weak', verdict: 'benign_positive', duration_seconds: 1800 }],
        review: { run_id: 'RUN-1', expected_verdict: 'true_positive', escalation_required: true, your_verdict: 'benign_positive', you_escalated: false, score: 72,
          outcome: 'incorrect_conclusion', key_points: ['hash matches threat intel'], explanation: { en: 'It was malicious.', az: 'Zərərli idi.' },
          expected_timeline: ['User runs update_helper.exe'], expected_evidence: ['TI match'], mentor_feedback_az: 'Hash yoxlaması vacibdir.',
          common_mistakes_az: ['Fayl adına etibar etmək'], techniques: [] } } }
      return null
    })
    renderApp('/learning/scenarios/SCN-04')
    const review = await screen.findByRole('region', { name: 'Answer key and debrief' })
    expect(within(review).getByText('True Positive')).toBeInTheDocument()
    expect(within(review).getByText('You chose Benign Positive')).toBeInTheDocument()
    expect(within(review).getByText('Hash yoxlaması vacibdir.')).toBeInTheDocument()
  })
})

const LAB: LabResult = {
  rule: { rule_id: 'CDS-DR-001', title: 'Multiple Failed Login Attempts', category: 'windows', logic: 'count() >= 5', stored_threshold: 5, stored_timeframe_seconds: 600 },
  dataset: 'LAB-DS-01', events_examined: 1720, events_matching_selection: 40, threshold: 8, timeframe_seconds: 600, tuned: true,
  confusion: { tp: 14, fp: 13, fn: 0, tn: 1693 }, out_of_scope_malicious: 24, precision: 0.5185, recall: 1, f1: 0.68,
  alerts: [{ group: ['svc_sql'], events: 13, value: 13, first_seen: '2026-11-02T10:00:00Z', last_seen: '2026-11-02T10:20:00Z', classification: 'false_positive', background_events: 0, patterns: ['service_account_lockout'] }],
  samples: { tp: [], fp: [{ public_id: 'LAB-000001', timestamp: '2026-11-02T10:00:00Z', event_code: '4625', action: 'logon', status: 'failure', username: 'svc_sql', hostname: 'SRV-DC01',
    source_ip: '10.0.0.5', destination_ip: null, destination_port: null, process_name: null, command_line: null, url: null, http_status: null, bytes_out: null, message: null, label: 'benign' }], fn: [], tn: [] },
}

describe('Detection Rule Testing Lab', () => {
  it('runs a tuned test and shows the confusion matrix and false positives', async () => {
    let body: unknown = null
    routes((url, init) => {
      if (url.endsWith('/detection/lab/datasets')) return { status: 200, body: {
        datasets: [{ key: 'LAB-DS-01', name: 'Baseline business day', description: '12 hours', hours: 12, intensity: 'normal' }],
        rules: [{ rule_id: 'CDS-DR-001', title: 'Multiple Failed Login Attempts', category: 'windows', enabled: true, threshold: 5, timeframe_seconds: 600,
          logic: 'count() by TargetUserName >= 5 within 10m', aggregation: { func: 'count', field: null, group_by: ['username'], op: '>=' } }] } }
      if (url.endsWith('/detection/lab/run')) { body = JSON.parse(String(init?.body)); return { status: 200, body: LAB } }
      return null
    })
    renderApp('/detection-rules/lab')
    const user = userEvent.setup()
    await user.type(await screen.findByLabelText('Threshold override'), '8')
    await user.click(screen.getByRole('button', { name: /Run test/ }))
    expect(await screen.findByText('51.8%')).toBeInTheDocument()
    expect(body).toEqual({ rule_id: 'CDS-DR-001', dataset: 'LAB-DS-01', threshold: 8, timeframe_seconds: null })
    const matrix = screen.getByRole('table', { name: 'Confusion matrix' })
    expect(within(matrix).getByText('1,693')).toBeInTheDocument()
    expect(screen.getByText('Benign only (FP)')).toBeInTheDocument()
    expect(screen.getByText(/user=svc_sql/)).toBeInTheDocument()
  })
})

const PERF: Performance = {
  xp: 275, level: { level: 2, name: 'SOC Analyst I', floor: 150, next_at: 400, next_name: 'SOC Analyst II', progress: 0.5 },
  levels: [{ floor: 0, name: 'Trainee' }, { floor: 150, name: 'SOC Analyst I' }], streak: { current: 3, longest: 4, active_today: true },
  investigations: { completed: 4, graded: 3, correct: 2, accuracy: 0.6667, average_score: 71.3, average_duration_seconds: 1500, escalation_quality: 1,
    escalation_breakdown: { correct: 3, missed: 0, unnecessary: 0 }, components: { classification: 26.7, evidence: 22, justification: 18 },
    outcomes: { correct_strong: 2, incorrect_conclusion: 1, ungraded: 1 },
    recent: [{ id: 'INV-1', submitted_at: '2026-12-12T09:00:00Z', score: 88, outcome: 'correct_strong', verdict: 'true_positive', duration_seconds: 1200 }] },
  reports: { finalized: 1, average_quality: 90 }, learning: { topics_total: 12, topics_passed: 3, attempts: 4, progress: 0.25 },
  scenarios: { total: 10, completed: 2, attempts: 3 },
  ledger: [{ source_type: 'investigation', source_ref: 'INV-1', points: 110, reason: 'Investigation INV-1 SCN-04 (intermediate) scored 88/100', occurred_at: '2026-12-12T09:00:00Z' }],
  rules: ['No XP for speed, clicks, retries or ungraded work.'],
  workspace: {
    assessed: 2, average_skills: 64, average_quality: 72,
    categories: {
      evidence_collection: { label: { en: 'Evidence collection', az: 'Sübut toplama' }, average: 80 },
      log_analysis: { label: { en: 'Log analysis', az: 'Log təhlili' }, average: 70 },
      correlation: { label: { en: 'Correlation', az: 'Korrelyasiya' }, average: 40 },
      timeline: { label: { en: 'Timeline building', az: 'Zaman xətti' }, average: 60 },
      decision_making: { label: { en: 'Decision-making', az: 'Qərar vermə' }, average: 75 },
      classification: { label: { en: 'Final classification', az: 'Yekun təsnifat' }, average: 90 },
      reasoning: { label: { en: 'Reasoning quality', az: 'Əsaslandırma' }, average: 35 },
    },
    accuracy: { classification: 0.5, evidence: 70, correlation: 40, decisions: 75 },
    by_difficulty: {
      beginner: { scenarios_total: 4, scenarios_completed: 1, average_quality: 80 },
      intermediate: { scenarios_total: 5, scenarios_completed: 1, average_quality: 64 },
      advanced: { scenarios_total: 3, scenarios_completed: 0, average_quality: null },
    },
    weakest: [{ key: 'reasoning', label: { en: 'Reasoning quality', az: 'Əsaslandırma' }, average: 35 }],
    frequent_mistakes: [{ text: { en: 'Too little evidence collected.', az: 'Çox az sübut toplanıb.' }, count: 2 }],
    trend: [{ id: 'INV-1', submitted_at: '2026-12-12T09:00:00Z', skills: 64, quality: 76 }],
    improvement: 12,
  },
}

describe('My Performance', () => {
  it('shows level, streak and quality metrics from the server', async () => {
    routes((url) => (url.endsWith('/performance/me') ? { status: 200, body: PERF } : null))
    renderApp('/performance')
    expect(await screen.findByText('SOC Analyst I')).toBeInTheDocument()
    expect(screen.getByText('275 XP')).toBeInTheDocument()
    expect(screen.getByText('125 XP to SOC Analyst II')).toBeInTheDocument()
    expect(screen.getByText('67%')).toBeInTheDocument()
    expect(screen.getByText('3 days')).toBeInTheDocument()
    expect(screen.getByText('+110')).toBeInTheDocument()
    expect(screen.getByRole('meter', { name: 'Evidence' })).toHaveAttribute('aria-valuenow', '22')
    const skills = screen.getByRole('region', { name: 'Investigation skills' })
    expect(within(skills).getByRole('meter', { name: 'Reasoning quality' })).toHaveAttribute('aria-valuenow', '35')
    expect(within(skills).getByRole('link', { name: 'Study the topic' })).toHaveAttribute('href', '/learning/topics/reporting')
    expect(within(skills).getByText('+12')).toBeInTheDocument()
    expect(within(skills).getByText('1 / 4')).toBeInTheDocument()
  })
})

describe('MITRE ATT&CK', () => {
  it('shows technique details with related rules, alerts and scenarios', async () => {
    routes((url) => (url.endsWith('/mitre/techniques') ? { status: 200, body: {
      tactics: [{ id: 'TA0002', name: 'Execution' }],
      techniques: [{ id: 'T1204.002', name: 'User Execution: Malicious File', tactics: [{ id: 'TA0002', name: 'Execution' }], description: 'A user opens a malicious file.',
        log_evidence: ['Process creation from Downloads'], investigation: ['Check the file hash against threat intelligence'], az: 'Zərərli fayl.', parent: null,
        url: 'https://attack.mitre.org/techniques/T1204/002/', rules: [{ rule_id: 'CDS-DR-011', title: 'Executable Started From User Downloads Folder', enabled: true }],
        alert_count: 1, recent_alerts: [{ public_id: 'ALT-9', title: 'Executable Started From User Downloads Folder', severity: 'medium', status: 'new', created_at: '2026-12-12T09:00:00Z' }],
        scenarios: [{ key: 'SCN-04', title: 'Suspicious File Hash', difficulty: 'intermediate' }] }] } } : null))
    renderApp('/mitre')
    const article = await screen.findByRole('article', { name: 'User Execution: Malicious File' })
    expect(within(article).getByText('Check the file hash against threat intelligence')).toBeInTheDocument()
    expect(within(article).getByRole('link', { name: 'CDS-DR-011' })).toHaveAttribute('href', '/detection-rules/CDS-DR-011')
    expect(within(article).getByRole('link', { name: 'ALT-9' })).toBeInTheDocument()
    expect(within(article).getByRole('link', { name: 'SCN-04' })).toHaveAttribute('href', '/learning/scenarios/SCN-04')
  })
})

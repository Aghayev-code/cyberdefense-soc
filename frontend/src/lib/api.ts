import type {
  AdminUser,
  NewUserInput,
  SignupInput,
  UserRole,
  TemporaryPasswordResult,
  AuditEntry,
  BatchDetail,
  BatchSummary,
  CurrentUser,
  DashboardData,
  DashboardRange,
  Severity,
  EventDetail,
  EventSummary,
  DecisionPoint,
  EvidenceAnnotation,
  Facets,
  IngestionOptions,
  LogCategory,
  Page,
  SampleDataset,
  WindowsEventRef,
  DetectionRunOut,
  MitreTechnique,
  RuleDetail,
  AlertDetail,
  AlertQueueSummary,
  AlertSummary,
  AnalystRef,
  Priority,
  SlaPolicyOut,
  CorrelationJudgement,
  CorrelationResult,
  PairExplanation,
  RelatedResult,
  IntelIndicator,
  AlertRef,
  CaseDetail,
  CaseSummary,
  IncidentDetail,
  IncidentStatus,
  IncidentSummary,
  ReportDetail,
  ReportSummary,
  ShiftRecord,
  ShiftStats,
  IntelLookup,
  InvestigationSummary,
  InvestigationWorkspace,
  Playbook,
  Verdict,
  RulePreview,
  RuleSummary,
  RuleUpdate,
  OnboardingState,
  OrganizationInfo,
  ProfileSetup,
  SessionInfo,
  CheckResult,
  LabDataset,
  LabResult,
  LabRule,
  MitreTechniqueRow,
  Performance,
  Leaderboard,
  TrackCertificate,
  TrackDetail,
  CertificateCheck,
  ReportResult,
  ScenarioDetail,
  ScenarioRunOut,
  ScenarioSummary,
  TopicDetail,
  TopicSummary,
  WrittenReveal,
  GlossaryEntry,
  TrackSummary,
  NetModuleDetail,
  NetLessonResult,
  NetSocResult,
  NetTaskResult,
} from './types'

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  /** Extra structured fields from the error body (e.g. batch_id for a failed ingestion). */
  readonly extra: Record<string, unknown>

  constructor(status: number, code: string, message: string, extra: Record<string, unknown> = {}) {
    super(message)
    this.status = status
    this.code = code
    this.extra = extra
  }
}

/** Fired when the backend reports the session is gone, so the UI can return to sign-in. */
export const SESSION_EXPIRED_EVENT = 'soc:session-expired'

function extractError(status: number, body: unknown): ApiError {
  const detail = (body as { detail?: unknown } | null)?.detail
  if (detail && typeof detail === 'object' && !Array.isArray(detail) && 'message' in detail) {
    const { code, message, ...extra } = detail as { code?: string; message: string } & Record<string, unknown>
    return new ApiError(status, code ?? 'error', message, extra)
  }
  if (Array.isArray(detail)) {
    // FastAPI/Pydantic validation errors
    const msg = detail
      .map((e: { loc?: (string | number)[]; msg?: string }) => {
        const field = e.loc?.filter((p) => p !== 'body').join('.')
        const text = (e.msg ?? 'Invalid value').replace(/^Value error, /, '')
        return field ? `${field}: ${text}` : text
      })
      .join(' ')
    return new ApiError(status, 'validation_error', msg)
  }
  if (status === 413) return new ApiError(status, 'too_large', 'The request is too large.')
  return new ApiError(status, 'error', status >= 500 ? 'The server encountered an error.' : 'Request failed.')
}

export async function request<T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  const method = init.method ?? 'GET'
  const isForm = init.body instanceof FormData
  let response: Response
  try {
    response = await fetch(`/api${path}`, {
      method,
      credentials: 'same-origin',
      headers: {
        Accept: 'application/json',
        ...(init.body !== undefined && !isForm ? { 'Content-Type': 'application/json' } : {}),
        ...(method !== 'GET' ? { 'X-SOC-Client': 'web' } : {}),
      },
      body: init.body === undefined ? undefined : isForm ? (init.body as FormData) : JSON.stringify(init.body),
    })
  } catch {
    throw new ApiError(0, 'network_error', 'Cannot reach the SOC platform API. Check that the backend is running.')
  }
  const body = response.status === 204 ? null : await response.json().catch(() => null)
  if (!response.ok) {
    const err = extractError(response.status, body)
    if (response.status === 401 && path !== '/auth/login' && path !== '/auth/me') {
      window.dispatchEvent(new CustomEvent(SESSION_EXPIRED_EVENT))
    }
    throw err
  }
  return body as T
}

export const api = {
  login: (username: string, password: string) =>
    request<CurrentUser>('/auth/login', { method: 'POST', body: { username, password } }),
  logout: () => request<{ message: string }>('/auth/logout', { method: 'POST' }),
  signupConfig: () => request<{ enabled: boolean }>('/auth/signup'),
  signup: (body: SignupInput) => request<CurrentUser>('/auth/signup', { method: 'POST', body }),
  me: () => request<CurrentUser>('/auth/me'),
  changePassword: (current_password: string, new_password: string) =>
    request<CurrentUser>('/auth/change-password', { method: 'POST', body: { current_password, new_password } }),
  sessions: () => request<SessionInfo[]>('/auth/sessions'),
  revokeOtherSessions: () => request<{ message: string }>('/auth/sessions/revoke-others', { method: 'POST' }),

  updateProfile: (changes: Partial<ProfileSetup>) =>
    request<CurrentUser>('/profile', { method: 'PATCH', body: changes }),
  activity: (limit = 25) => request<AuditEntry[]>(`/profile/activity?limit=${limit}`),

  onboarding: () => request<OnboardingState>('/onboarding'),
  completeStep: (key: string, body: { acknowledge_policy?: boolean; profile?: ProfileSetup } = {}) =>
    request<OnboardingState>(`/onboarding/steps/${encodeURIComponent(key)}/complete`, { method: 'POST', body }),
  finishOnboarding: () => request<OnboardingState>('/onboarding/complete', { method: 'POST' }),

  organization: () => request<OrganizationInfo>('/organization'),

  users: () => request<AdminUser[]>('/users'),
  createUser: (body: NewUserInput) => request<TemporaryPasswordResult>('/users', { method: 'POST', body }),
  resetUserPassword: (id: string) =>
    request<TemporaryPasswordResult>(`/users/${encodeURIComponent(id)}/reset-password`, { method: 'POST' }),
  unlockUser: (id: string) => request<AdminUser>(`/users/${encodeURIComponent(id)}/unlock`, { method: 'POST' }),
  setUserRole: (id: string, role: UserRole) =>
    request<AdminUser>(`/users/${encodeURIComponent(id)}/role`, { method: 'POST', body: { role } }),
  setUserActive: (id: string, active: boolean) =>
    request<AdminUser>(`/users/${encodeURIComponent(id)}/${active ? 'activate' : 'deactivate'}`, { method: 'POST' }),

  dashboard: (range: DashboardRange) => request<DashboardData>(`/dashboard?range=${range}`),

  events: (params: URLSearchParams) => request<Page<EventSummary>>(`/events?${params}`),
  eventFacets: (params: URLSearchParams) => request<Facets>(`/events/facets?${params}`),
  event: (id: string) => request<EventDetail>(`/events/${encodeURIComponent(id)}`),

  ingestionOptions: () => request<IngestionOptions>('/ingestion/options'),
  upload: (form: FormData) => request<BatchSummary>('/ingestion/upload', { method: 'POST', body: form }),
  batches: (page = 1, pageSize = 25) => request<Page<BatchSummary>>(`/ingestion/batches?page=${page}&page_size=${pageSize}`),
  batch: (id: string) => request<BatchDetail>(`/ingestion/batches/${encodeURIComponent(id)}`),
  purgeBatch: (id: string) => request<{ message: string }>(`/ingestion/batches/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  samples: () => request<SampleDataset[]>('/ingestion/samples'),
  loadSample: (key: string) => request<BatchSummary>(`/ingestion/samples/${encodeURIComponent(key)}/load`, { method: 'POST' }),
  sampleDownloadUrl: (key: string) => `/api/ingestion/samples/${encodeURIComponent(key)}/download`,
  generate: (body: { hours: number; intensity: 'low' | 'normal' | 'high'; categories: LogCategory[]; seed?: number; simulated_activity?: number }) =>
    request<{ batches: BatchSummary[]; total_accepted: number; simulated_activity: number; alerts_created: number }>('/ingestion/generate', { method: 'POST', body }),

  alerts: (params: URLSearchParams) => request<Page<AlertSummary> & { generated_at: string }>(`/alerts?${params.toString()}`),
  alertSummary: () => request<AlertQueueSummary>('/alerts/summary'),
  alert: (id: string) => request<AlertDetail>(`/alerts/${encodeURIComponent(id)}`),
  acknowledgeAlert: (id: string, note = '') => request<AlertDetail>(`/alerts/${encodeURIComponent(id)}/acknowledge`, { method: 'POST', body: { note } }),
  assignAlert: (id: string, assignee: string | null, note = '') =>
    request<AlertDetail>(`/alerts/${encodeURIComponent(id)}/assign`, { method: 'POST', body: { assignee, note } }),
  investigateAlert: (id: string) =>
    request<{ investigation_id: string; alert: AlertDetail }>(`/alerts/${encodeURIComponent(id)}/investigate`, { method: 'POST' }),
  alertNote: (id: string, note: string) => request<AlertDetail>(`/alerts/${encodeURIComponent(id)}/notes`, { method: 'POST', body: { note } }),
  closeAlert: (id: string, note: string) => request<AlertDetail>(`/alerts/${encodeURIComponent(id)}/close`, { method: 'POST', body: { note } }),
  reopenAlert: (id: string, note: string) => request<AlertDetail>(`/alerts/${encodeURIComponent(id)}/reopen`, { method: 'POST', body: { note } }),
  bulkAlerts: (body: { action: 'acknowledge' | 'assign'; alert_ids: string[]; assignee?: string | null; note?: string }) =>
    request<{ results: { alert_id: string; ok: boolean; message: string }[]; succeeded: number; failed: number }>('/alerts/bulk', { method: 'POST', body }),
  analysts: () => request<AnalystRef[]>('/analysts'),
  slaPolicy: () => request<SlaPolicyOut>('/sla-policy'),
  updateSlaPolicy: (body: { policies: { priority: Priority; acknowledge_minutes: number; resolve_minutes: number }[]; reason: string }) =>
    request<SlaPolicyOut>('/sla-policy', { method: 'PUT', body }),

  investigations: (scope: 'mine' | 'all', status: 'open' | 'submitted' | 'all', page = 1) =>
    request<Page<InvestigationSummary>>(`/investigations?scope=${scope}&status=${status}&page=${page}&page_size=50`),
  investigation: (id: string) => request<InvestigationWorkspace>(`/investigations/${encodeURIComponent(id)}`),
  updateInvestigation: (id: string, body: { notes?: string; checklist?: Record<string, boolean>; mitre_selected?: string[]; conclusion_draft?: InvestigationWorkspace['conclusion'] }) =>
    request<{ notes_updated_at: string | null; checklist: InvestigationWorkspace['checklist']; mitre_selected: string[]; conclusion: InvestigationWorkspace['conclusion'] }>(`/investigations/${encodeURIComponent(id)}`, { method: 'PATCH', body }),
  correlate: (id: string, field: string, value: string, minutes: number) =>
    request<CorrelationResult>(`/investigations/${encodeURIComponent(id)}/correlation?field=${field}&value=${encodeURIComponent(value)}&minutes=${minutes}`),
  correlationRelated: (id: string, minutes: number) =>
    request<RelatedResult>(`/investigations/${encodeURIComponent(id)}/correlation/related?minutes=${minutes}`),
  correlationExplain: (id: string, a: string, b: string) =>
    request<PairExplanation>(`/investigations/${encodeURIComponent(id)}/correlation/explain?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`),
  judgeCorrelation: (id: string, eventId: string, meaningful: boolean | null, note = '') =>
    request<{ correlation_judgements: Record<string, CorrelationJudgement> }>(
      `/investigations/${encodeURIComponent(id)}/correlation/judgements/${encodeURIComponent(eventId)}`, { method: 'PUT', body: { meaningful, note } }),
  investigationIntel: (id: string, value: string) => request<IntelLookup>(`/investigations/${encodeURIComponent(id)}/intel?value=${encodeURIComponent(value)}`),
  addEventEvidence: (id: string, body: { event_id: string; description: string; related_finding?: string }) =>
    request<InvestigationWorkspace>(`/investigations/${encodeURIComponent(id)}/evidence/event`, { method: 'POST', body }),
  addIntelEvidence: (id: string, body: { value: string; description: string; related_finding?: string }) =>
    request<InvestigationWorkspace>(`/investigations/${encodeURIComponent(id)}/evidence/intel`, { method: 'POST', body }),
  addContextEvidence: (id: string, body: { kind: 'asset' | 'identity'; key: string; description: string; related_finding?: string }) =>
    request<InvestigationWorkspace>(`/investigations/${encodeURIComponent(id)}/evidence/context`, { method: 'POST', body }),
  addObservation: (id: string, body: { content: string; description: string; related_finding?: string }) =>
    request<InvestigationWorkspace>(`/investigations/${encodeURIComponent(id)}/evidence/observation`, { method: 'POST', body }),
  retractEvidence: (id: string, evd: string, reason: string) =>
    request<InvestigationWorkspace>(`/investigations/${encodeURIComponent(id)}/evidence/${evd}/retract`, { method: 'POST', body: { reason } }),
  annotateEvidence: (id: string, evd: string, body: EvidenceAnnotation) =>
    request<InvestigationWorkspace>(`/investigations/${encodeURIComponent(id)}/evidence/${encodeURIComponent(evd)}`, { method: 'PATCH', body }),
  addFinding: (id: string, text: string) =>
    request<InvestigationWorkspace>(`/investigations/${encodeURIComponent(id)}/findings`, { method: 'POST', body: { text } }),
  editFinding: (id: string, fid: string, text: string) =>
    request<InvestigationWorkspace>(`/investigations/${encodeURIComponent(id)}/findings/${encodeURIComponent(fid)}`, { method: 'PATCH', body: { text } }),
  deleteFinding: (id: string, fid: string) =>
    request<InvestigationWorkspace>(`/investigations/${encodeURIComponent(id)}/findings/${encodeURIComponent(fid)}`, { method: 'DELETE' }),
  answerDecision: (id: string, did: string, option: string) =>
    request<{ decisions: DecisionPoint[] }>(`/investigations/${encodeURIComponent(id)}/decisions/${encodeURIComponent(did)}`, { method: 'POST', body: { option } }),
  decisionHint: (id: string, did: string) =>
    request<{ decisions: DecisionPoint[] }>(`/investigations/${encodeURIComponent(id)}/decisions/${encodeURIComponent(did)}/hint`, { method: 'POST' }),
  verifyEvidence: (id: string, evd: string) =>
    request<{ evidence_id: string; intact: boolean; sha256: string }>(`/investigations/${encodeURIComponent(id)}/evidence/${evd}/verify`, { method: 'POST' }),
  submitInvestigation: (id: string, body: { verdict: Verdict; justification?: string; conclusion?: InvestigationWorkspace['conclusion']; escalate: boolean; escalation_reason?: string | null }) =>
    request<InvestigationWorkspace>(`/investigations/${encodeURIComponent(id)}/submit`, { method: 'POST', body }),
  reviewInvestigation: (id: string, note: string) =>
    request<InvestigationWorkspace>(`/investigations/${encodeURIComponent(id)}/review`, { method: 'POST', body: { note } }),
  indicators: (params: URLSearchParams) => request<IntelIndicator[]>(`/threat-intel/indicators?${params.toString()}`),
  intelLookup: (value: string) => request<IntelLookup>(`/threat-intel/lookup?value=${encodeURIComponent(value)}`),
  addIndicator: (body: { value: string; verdict: string; confidence: string; description: string; tags: string[]; techniques: string[] }) =>
    request<IntelIndicator>('/threat-intel/indicators', { method: 'POST', body }),
  updateIndicator: (id: string, active: boolean, reason: string) =>
    request<IntelIndicator>(`/threat-intel/indicators/${id}`, { method: 'PATCH', body: { active, reason } }),
  playbooks: () => request<Playbook[]>('/playbooks'),

  rules: () => request<RuleSummary[]>('/rules'),
  rule: (id: string) => request<RuleDetail>(`/rules/${encodeURIComponent(id)}`),
  updateRule: (id: string, body: RuleUpdate) => request<RuleDetail>(`/rules/${encodeURIComponent(id)}`, { method: 'PATCH', body }),
  deleteRule: (id: string) => request<{ message: string }>(`/rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  ruleExportUrl: (id: string) => `/api/rules/${encodeURIComponent(id)}/export`,
  validateRule: (yaml: string) => request<RulePreview>('/rules/validate', { method: 'POST', body: { yaml } }),
  importRule: (yaml: string, enabled: boolean) => request<RuleDetail>('/rules/import', { method: 'POST', body: { yaml, enabled } }),
  runDetection: (rule_ids?: string[]) => request<DetectionRunOut>('/detection/run', { method: 'POST', body: rule_ids ? { rule_ids } : {} }),
  detectionRuns: (page = 1) => request<Page<DetectionRunOut>>(`/detection/runs?page=${page}&page_size=20`),
  mitreTechniques: () =>
    request<{ tactics: { id: string; name: string }[]; techniques: (MitreTechnique & { rules: { rule_id: string; title: string; enabled: boolean }[]; alert_count: number; recent_alerts: { public_id: string; title: string; severity: Severity; status: string; created_at: string }[] })[] }>('/mitre/techniques'),

  windowsEventReference: () =>
    request<{ disclaimer: { en: string; az: string }; events: WindowsEventRef[] }>('/reference/windows-events'),

  // Phase 6
  incidents: (status: string, q = '') => request<{ items: IncidentSummary[]; counts: Record<IncidentStatus, number> }>(`/incidents?status=${status}${q ? `&q=${encodeURIComponent(q)}` : ''}`),
  incident: (id: string) => request<IncidentDetail>(`/incidents/${encodeURIComponent(id)}`),
  incidentStatus: (id: string, status: IncidentStatus, note: string) =>
    request<IncidentDetail>(`/incidents/${encodeURIComponent(id)}/status`, { method: 'POST', body: { status, note } }),
  incidentUpdate: (id: string, kind: 'note' | 'containment', text: string) =>
    request<IncidentDetail>(`/incidents/${encodeURIComponent(id)}/updates`, { method: 'POST', body: { kind, text } }),
  editIncident: (id: string, body: Partial<{ severity: Severity; owner_id: string | null; impact: string; description: string; affected_hosts: string[]; affected_users: string[] }>) =>
    request<IncidentDetail>(`/incidents/${encodeURIComponent(id)}`, { method: 'PATCH', body }),
  cases: (status: 'open' | 'closed' | 'all', mine: boolean, q = '') =>
    request<{ items: CaseSummary[] }>(`/cases?status=${status}&mine=${mine}${q ? `&q=${encodeURIComponent(q)}` : ''}`),
  case: (id: string) => request<CaseDetail>(`/cases/${encodeURIComponent(id)}`),
  createCase: (body: { title: string; description: string; severity?: Severity | null; alert_ids: string[]; incident_ids: string[] }) =>
    request<CaseDetail>('/cases', { method: 'POST', body }),
  editCase: (id: string, body: Partial<{ title: string; description: string; severity: Severity; status: 'open' | 'in_progress' | 'pending_review' }>) =>
    request<CaseDetail>(`/cases/${encodeURIComponent(id)}`, { method: 'PATCH', body }),
  linkCase: (id: string, body: { alert_ids?: string[]; incident_ids?: string[]; evidence_ids?: string[] }) =>
    request<CaseDetail>(`/cases/${encodeURIComponent(id)}/links`, { method: 'POST', body }),
  unlinkCase: (id: string, kind: 'alert' | 'incident' | 'evidence', publicId: string, reason: string) =>
    request<CaseDetail>(`/cases/${encodeURIComponent(id)}/unlink`, { method: 'POST', body: { kind, public_id: publicId, reason } }),
  caseNote: (id: string, text: string) => request<CaseDetail>(`/cases/${encodeURIComponent(id)}/notes`, { method: 'POST', body: { text } }),
  closeCase: (id: string, verdict: Verdict, assessment: string) =>
    request<CaseDetail>(`/cases/${encodeURIComponent(id)}/close`, { method: 'POST', body: { verdict, assessment } }),
  reopenCase: (id: string, reason: string) => request<CaseDetail>(`/cases/${encodeURIComponent(id)}/reopen`, { method: 'POST', body: { reason } }),
  caseLinkOptions: (q = '') =>
    request<{ alerts: AlertRef[]; incidents: { public_id: string; title: string; severity: Severity; status: IncidentStatus }[] }>(`/cases-link-options${q ? `?q=${encodeURIComponent(q)}` : ''}`),
  reports: (scope: 'mine' | 'all') => request<{ items: ReportSummary[] }>(`/reports?scope=${scope}`),
  report: (id: string) => request<ReportDetail>(`/reports/${encodeURIComponent(id)}`),
  createReport: (body: { case_id?: string; incident_id?: string; title?: string }) => request<ReportDetail>('/reports', { method: 'POST', body }),
  updateReport: (id: string, body: { title?: string; sections?: Record<string, string> }) =>
    request<ReportDetail>(`/reports/${encodeURIComponent(id)}`, { method: 'PATCH', body }),
  finalizeReport: (id: string) => request<ReportDetail>(`/reports/${encodeURIComponent(id)}/finalize`, { method: 'POST' }),
  reportPdfUrl: (id: string) => `/api/reports/${encodeURIComponent(id)}/pdf`,
  currentShift: () => request<{ shift: ShiftRecord | null; live: ShiftStats | null; handover: ShiftRecord | null; now: string }>('/shifts/current'),
  startShift: (hours: number) => request<{ shift: ShiftRecord | null; live: ShiftStats | null; handover: ShiftRecord | null; now: string }>('/shifts/start', { method: 'POST', body: { hours } }),
  endShift: (handover_notes: string, handover_to: string | null) =>
    request<ShiftRecord>('/shifts/current/end', { method: 'POST', body: { handover_notes, handover_to } }),
  acknowledgeHandover: (id: string) => request<ShiftRecord>(`/shifts/${encodeURIComponent(id)}/acknowledge`, { method: 'POST' }),
  shifts: (scope: 'mine' | 'all') => request<{ items: ShiftRecord[] }>(`/shifts?scope=${scope}`),
  // Phase 7
  scenarios: () => request<{ items: ScenarioSummary[] }>('/scenarios'),
  scenario: (key: string) => request<ScenarioDetail>(`/scenarios/${encodeURIComponent(key)}`),
  startScenario: (key: string) => request<{ created: boolean; run: ScenarioRunOut }>(`/scenarios/${encodeURIComponent(key)}/start`, { method: 'POST' }),
  topics: () => request<{ pass_ratio: number; xp_per_topic: number; items: TopicSummary[] }>('/learning/topics'),
  topic: (key: string) => request<TopicDetail>(`/learning/topics/${encodeURIComponent(key)}`),
  submitCheck: (key: string, answers: Record<string, number>) =>
    request<CheckResult>(`/learning/topics/${encodeURIComponent(key)}/check`, { method: 'POST', body: { answers } }),
  revealWritten: (key: string, id: string, answer: string) =>
    request<WrittenReveal>(`/learning/topics/${encodeURIComponent(key)}/written/${encodeURIComponent(id)}`, { method: 'POST', body: { answer } }),
  saveCovered: (key: string, id: string, covered: number[]) =>
    request<{ covered: number[] }>(`/learning/topics/${encodeURIComponent(key)}/written/${encodeURIComponent(id)}/covered`, { method: 'PUT', body: { covered } }),
  glossary: () => request<{ items: GlossaryEntry[] }>('/learning/glossary'),
  tracks: () => request<{ items: TrackSummary[] }>('/learning/tracks'),
  track: (track: string) => request<TrackDetail>(`/learning/tracks/${encodeURIComponent(track)}`),
  networking: () => request<TrackDetail>('/learning/tracks/networking'),
  networkingCertificate: () => request<TrackCertificate>('/learning/tracks/networking/certificate'),
  trackCertificate: (track: string) => request<TrackCertificate>(`/learning/tracks/${encodeURIComponent(track)}/certificate`),
  verifyCertificate: (id: string) => request<CertificateCheck>(`/certificates/${encodeURIComponent(id)}`),
  netModule: (key: string, track = 'networking') => request<NetModuleDetail>(`/learning/tracks/${encodeURIComponent(track)}/${encodeURIComponent(key)}`),
  netLessonCheck: (key: string, lesson: string, answers: Record<string, number>, track = 'networking') =>
    request<NetLessonResult>(`/learning/tracks/${encodeURIComponent(track)}/${encodeURIComponent(key)}/lessons/${encodeURIComponent(lesson)}/check`, { method: 'POST', body: { answers } }),
  netLab: (key: string, answers: Record<string, string | number>, track = 'networking') =>
    request<NetTaskResult>(`/learning/tracks/${encodeURIComponent(track)}/${encodeURIComponent(key)}/lab`, { method: 'POST', body: { answers } }),
  netSoc: (key: string, answers: Record<string, string | number>, conclusion: string, track = 'networking') =>
    request<NetSocResult>(`/learning/tracks/${encodeURIComponent(track)}/${encodeURIComponent(key)}/soc`, { method: 'POST', body: { answers, conclusion } }),
  netPt: (key: string, id: string, done: boolean, track = 'networking') =>
    request<{ id: string; done: boolean }>(`/learning/tracks/${encodeURIComponent(track)}/${encodeURIComponent(key)}/pt/${encodeURIComponent(id)}`, { method: 'PUT', body: { done } }),
  trackExt: (track: string, key: string, id: string, done: boolean) =>
    request<{ id: string; done: boolean }>(`/learning/tracks/${encodeURIComponent(track)}/${encodeURIComponent(key)}/ext/${encodeURIComponent(id)}`, { method: 'PUT', body: { done } }),
  reportSave: (track: string, key: string, sections: Record<string, string>) =>
    request<{ saved: boolean; updated_at: string }>(`/learning/tracks/${encodeURIComponent(track)}/${encodeURIComponent(key)}/report`, { method: 'PUT', body: { sections } }),
  reportSubmit: (track: string, key: string, sections: Record<string, string>) =>
    request<ReportResult>(`/learning/tracks/${encodeURIComponent(track)}/${encodeURIComponent(key)}/report/submit`, { method: 'POST', body: { sections } }),
  labMeta: () => request<{ datasets: LabDataset[]; rules: LabRule[] }>('/detection/lab/datasets'),
  labRun: (body: { rule_id: string; dataset: string; threshold?: number | null; timeframe_seconds?: number | null }) =>
    request<LabResult>('/detection/lab/run', { method: 'POST', body }),
  mitreMatrix: () => request<{ tactics: { id: string; name: string }[]; techniques: MitreTechniqueRow[] }>('/mitre/techniques'),
  performance: () => request<Performance>('/performance/me'),
  leaderboard: () => request<Leaderboard>('/performance/leaderboard'),
}

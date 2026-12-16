export type ExplanationLanguage = 'az' | 'en'
export type ExperienceLevel = 'new_to_it' | 'it_background' | 'security_student' | 'some_soc_experience'

export interface MentorSummary {
  public_id: string
  full_name: string
  job_title: string
}

export interface CurrentUser {
  public_id: string
  username: string
  email: string
  full_name: string
  job_title: string
  department: string
  role: string
  role_label: string
  permissions: string[]
  timezone: string
  explanation_language: ExplanationLanguage
  experience_level: ExperienceLevel | null
  must_change_password: boolean
  onboarding_completed: boolean
  onboarding_completed_at: string | null
  lab_policy_acknowledged_at: string | null
  last_login_at: string | null
  password_changed_at: string | null
  created_at: string
  mentor: MentorSummary | null
}

export interface OnboardingStepState {
  key: string
  title: string
  completed: boolean
  completed_at: string | null
}

export interface OnboardingState {
  steps: OnboardingStepState[]
  completed: boolean
  completed_at: string | null
  next_step: string | null
}

export interface SessionInfo {
  id: string
  created_at: string
  last_seen_at: string
  expires_at: string
  ip_address: string | null
  user_agent: string | null
  current: boolean
}

export interface AuditEntry {
  public_id: string
  occurred_at: string
  action: string
  outcome: 'success' | 'failure'
  ip_address: string | null
  user_agent: string | null
  details: Record<string, unknown> | null
}

export interface OrganizationInfo {
  company: { name: string; unit: string; soc_model: string; environment: string }
  mentor: {
    public_id: string
    full_name: string
    job_title: string
    email: string
    years_experience: number
    specialties: string[]
    bio: string
  } | null
}

export interface ProfileSetup {
  full_name: string
  timezone: string
  explanation_language: ExplanationLanguage
  experience_level: ExperienceLevel
}

// ---------------------------------------------------------------- Phase 2: logs & dashboard

export type Severity = 'informational' | 'low' | 'medium' | 'high' | 'critical'
export type LogCategory = 'windows' | 'linux_auth' | 'application' | 'firewall' | 'network' | 'web'
export type DataOrigin = 'imported' | 'synthetic' | 'generated'
export type EventStatus = 'success' | 'failure' | 'unknown'

export interface Page<T> {
  total: number
  page: number
  page_size: number
  items: T[]
}

export interface BatchSummary {
  public_id: string
  origin: DataOrigin
  category: LogCategory
  file_format: string
  filename: string
  file_size_bytes: number
  sha256: string | null
  default_timezone: string
  default_hostname: string | null
  status: 'completed' | 'completed_with_errors' | 'failed'
  error_message: string | null
  total_records: number
  accepted_records: number
  rejected_records: number
  warning_records: number
  first_event_at: string | null
  last_event_at: string | null
  notes: string | null
  uploaded_by_name: string | null
  started_at: string
  completed_at: string | null
  alerts_created: number
}

export interface BatchDetail extends BatchSummary {
  errors: { record_number: number; raw_excerpt: string; reason: string }[]
  stored_error_limit: number
}

export interface SampleDataset {
  key: string
  title: string
  category: LogCategory
  file_format: string
  filename: string
  description: string
  size_bytes: number
  sha256: string
  loaded_batches: string[]
}

export interface IngestionOptions {
  categories: { value: LogCategory; label: string }[]
  formats: string[]
  accepted_extensions: string[]
  max_upload_bytes: number
  max_records_per_upload: number
  max_generated_events: number
  generator_intensity: Record<'low' | 'normal' | 'high', number>
  generator_category_share: Record<LogCategory, number>
}

export interface EventSummary {
  public_id: string
  timestamp: string
  ingested_at: string
  origin: DataOrigin
  category: LogCategory
  data_source: string
  event_type: string
  event_code: string | null
  action: string
  status: EventStatus
  severity: Severity
  source_ip: string | null
  source_port: number | null
  destination_ip: string | null
  destination_port: number | null
  username: string | null
  hostname: string | null
  message: string
  has_warnings: boolean
}

export interface EventDetail extends EventSummary {
  record_number: number
  protocol: string | null
  process_name: string | null
  command_line: string | null
  http_method: string | null
  url: string | null
  http_status: number | null
  user_agent: string | null
  bytes_out: number | null
  bytes_in: number | null
  raw_message: string
  parse_warnings: string[] | null
  extra: Record<string, unknown> | null
  batch: { public_id: string; filename: string; origin: DataOrigin; file_format: string }
  related_alert_ids: string[]
}

export type Facets = Record<'severity' | 'category' | 'origin' | 'status' | 'event_type', { value: string; count: number }[]>

export type DashboardRange = '24h' | '7d' | '30d' | 'all'

export interface DashboardData {
  range: DashboardRange
  generated_at: string
  window_start: string | null
  window_end: string
  bucket: 'hour' | 'day'
  metrics: {
    total_events: number
    total_alerts: number
    critical_alerts: number
    high_alerts: number
    open_investigations: number
    active_incidents: number
    resolved_incidents: number
    mttd_seconds: number | null
    mttd_sample_size: number
    mttr_seconds: number | null
    mttr_sample_size: number
    avg_eps: number | null
    peak_eps: number | null
    eps_window_seconds: number
  }
  event_trend: { bucket: string; count: number }[]
  alert_trend: ({ bucket: string } & Partial<Record<Severity, number>>)[]
  alert_severity: { severity: Severity; count: number }[]
  event_severity: { severity: Severity; count: number }[]
  events_by_category: { category: LogCategory; count: number }[]
  events_by_origin: Partial<Record<DataOrigin, number>>
  recent_events: {
    public_id: string
    timestamp: string
    severity: Severity
    category: LogCategory
    event_type: string
    action: string
    hostname: string | null
    username: string | null
    source_ip: string | null
    message: string
    origin: DataOrigin
  }[]
  recent_alerts: { public_id: string; title: string; severity: Severity; status: string; created_at: string }[]
  analyst_activity: {
    public_id: string
    occurred_at: string
    actor: string | null
    action: string
    outcome: string
    target_id: string | null
    details: Record<string, unknown> | null
  }[]
  data_coverage: {
    first_event_at: string | null
    last_event_at: string | null
    last_ingestion_at: string | null
    events_in_database: number
  }
}

export interface WindowsEventRef {
  event_id: number
  name: string
  meaning: string
  why_care: string
  investigation_context: string[]
  mitre: { id: string; name: string }[]
  az: string
  observed_count: number
}

// ---------------------------------------------------------------- Phase 3: detection

export interface MitreRef {
  id: string
  name: string
}

export interface MitreTechnique {
  id: string
  name: string
  tactics: { id: string; name: string }[]
  description: string
  log_evidence: string[]
  investigation: string[]
  az: string
  parent: string | null
  url: string
}

export interface RuleSummary {
  rule_id: string
  title: string
  source: 'native' | 'sigma'
  status: string
  level: Severity
  confidence: 'low' | 'medium' | 'high'
  enabled: boolean
  category: LogCategory
  logic: string
  threshold: number
  timeframe: string
  mitre: MitreRef[]
  alert_count: number
  open_alert_count: number
  last_match_at: string | null
  last_run_at: string | null
  version: number
}

export interface RuleDetail extends RuleSummary {
  sigma_id: string
  description: string
  author: string
  logsource: Record<string, string>
  detection: Record<string, unknown>
  condition: string
  aggregation: { func: 'count' | 'sum'; field: string | null; group_by: string[]; op: string }
  timeframe_seconds: number
  tags: string[]
  falsepositives: string[]
  references: string[]
  yaml: string
  source_yaml: string | null
  updated_at: string
  updated_by: string | null
  techniques: MitreTechnique[]
  recent_alerts: { public_id: string; title: string; severity: Severity; status: string; created_at: string; event_count: number }[]
}

export interface RulePreview {
  title: string
  sigma_id: string
  level: Severity
  status: string
  category: LogCategory
  logic: string
  mitre: MitreRef[]
  events_in_scope: number
  events_matched: number
  alerts_would_be_created: number
  sample_matches: { public_id: string; timestamp: string; message: string }[]
  normalized_yaml: string
}

export interface DetectionRunOut {
  public_id: string
  trigger: string
  status: string
  error: string | null
  rules_evaluated: number
  events_examined: number
  alerts_created: number
  details: { rule_id: string; title: string; events_examined: number; events_matched: number; alerts_created: number; alert_ids: string[] }[]
  started_at: string
  finished_at: string | null
  triggered_by: string | null
}

export interface RuleUpdate {
  enabled?: boolean
  level?: Severity
  confidence?: 'low' | 'medium' | 'high'
  threshold?: number
  timeframe_seconds?: number
  reason: string
}

// ---------------------------------------------------------------- Phase 4: alert queue
export type AlertStatus = 'new' | 'acknowledged' | 'investigating' | 'escalated' | 'resolved' | 'closed'
export type Priority = 'P1' | 'P2' | 'P3' | 'P4'
export type SlaStatus = 'on_track' | 'at_risk' | 'breached' | 'met' | 'missed' | 'n/a'

export interface UserRef {
  public_id: string
  full_name: string
  username: string
}

export interface SlaInfo {
  status: SlaStatus
  ack_status: 'pending' | 'breached' | 'met' | 'missed' | 'n/a'
  ack_due_at: string | null
  due_at: string | null
  remaining_seconds: number | null
  stopped_at?: string
}

export interface AlertSummary {
  public_id: string
  title: string
  severity: Severity
  priority: Priority
  priority_score: number
  status: AlertStatus
  rule_id: string | null
  rule_title: string | null
  category: LogCategory | null
  confidence: 'low' | 'medium' | 'high'
  mitre: string[]
  entity_user: string | null
  entity_host: string | null
  entity_src_ip: string | null
  entity_dst_ip: string | null
  event_count: number
  created_at: string
  first_event_at: string | null
  last_event_at: string | null
  assigned_to: UserRef | null
  sla: SlaInfo
  attention: string[]
  investigation_id: string | null
  resolution: string | null
}

export interface PriorityFactor {
  factor: 'severity' | 'confidence' | 'asset' | 'context' | 'impact'
  label: string
  points: number
  max_points: number
  explanation: string
}

export interface AssetContext {
  role: 'host' | 'source' | 'destination'
  hostname: string
  ip_address: string | null
  asset_type: string
  os: string
  criticality: 'low' | 'medium' | 'high' | 'critical'
  business_function: string
  owner: string
  location: string
  network_zone: string
  notes: string
}

export interface IdentityContext {
  username: string
  display_name: string
  department: string
  title: string
  account_type: 'user' | 'admin' | 'service'
  privileged: boolean
  primary_host: string | null
  manager: string | null
  notes: string
}

export interface AlertActivityEntry {
  action: string
  from_status: AlertStatus | null
  to_status: AlertStatus | null
  note: string
  details: Record<string, unknown>
  created_at: string
  actor: UserRef | null
}

export interface AlertDetail extends AlertSummary {
  description: string
  rule: {
    rule_id: string
    title: string
    version_at_alert: number | null
    current_version: number
    logic: string
    description: string
    falsepositives: string[]
    source: 'native' | 'sigma'
  } | null
  aggregate_value: number | null
  group_key: Record<string, unknown> | null
  priority_factors: PriorityFactor[]
  acknowledged_at: string | null
  escalated_at: string | null
  resolved_at: string | null
  closed_at: string | null
  assigned_at: string | null
  events: EventSummary[]
  events_total: number
  assets: AssetContext[]
  identity: IdentityContext | null
  techniques: MitreTechnique[]
  related_alerts: AlertSummary[]
  activity: AlertActivityEntry[]
}

export interface AlertQueueSummary {
  by_status: Record<AlertStatus, number>
  by_priority: Record<Priority, number>
  open: number
  unassigned: number
  mine: number
  breached: number
  at_risk: number
  attention: number
  ack_breached: number
  generated_at: string
}

export interface AnalystRef extends UserRef {
  role: string
  job_title: string
  open_alerts: number
}

export interface SlaPolicyOut {
  policies: { priority: Priority; acknowledge_minutes: number; resolve_minutes: number; updated_at: string; updated_by: string | null }[]
  thresholds: { priority: Priority; min_score: number }[]
  at_risk_fraction: number
  factors: { factor: string; label: string; max_points: number; scale: Record<string, number> }[]
  alerts_recalculated?: number
}

// ---------------------------------------------------------------- Phase 5: investigations
export type Verdict = 'true_positive' | 'false_positive' | 'benign_positive' | 'inconclusive'
export type EvidenceType = 'log_event' | 'threat_intel' | 'asset_context' | 'identity_context' | 'analyst_observation'

export interface PlaybookCheck {
  id: string
  text: string
  hint: string
}

export interface Playbook {
  key: string
  name: string
  triggers: string[]
  trigger_text: string
  objective: string
  checks: PlaybookCheck[]
  logs: string[]
  evidence: string[]
  escalation_criteria: string[]
  outcomes: Record<string, string>
  documentation: string[]
  mitre: string[]
  az_summary: string
  investigations?: number
  open_alerts?: number
}

export interface CustodyRecord {
  action: 'collected' | 'verified' | 'retracted' | 'annotated' | string
  at: string
  actor: UserRef | null
  sha256: string
  details: Record<string, unknown>
}

export interface EvidenceRecord {
  public_id: string
  evidence_type: EvidenceType
  source: string
  source_ref: string | null
  content: string
  description: string
  related_finding: string
  collected_at: string
  collected_by: UserRef | null
  sha256: string
  retracted_at: string | null
  retraction_reason: string | null
  relevance: EvidenceRelevance | null
  important: boolean
  analyst_notes: string
  finding_ids: string[]
  observed_at: string | null
  username: string | null
  hostname: string | null
  custody: CustodyRecord[]
}

export type EvidenceRelevance = 'confirmed' | 'supporting' | 'unverified' | 'irrelevant'

export interface Finding {
  id: string
  text: string
  created_at: string
}

export interface EvidenceAnnotation {
  relevance?: EvidenceRelevance | 'none'
  important?: boolean
  notes?: string
  finding_ids?: string[]
}

export interface IntelIndicator {
  public_id: string
  indicator_type: 'ip' | 'domain' | 'sha256' | 'url' | 'user_agent'
  value: string
  verdict: 'malicious' | 'suspicious' | 'benign' | 'unknown'
  confidence: 'low' | 'medium' | 'high'
  source: string
  description: string
  tags: string[]
  techniques: string[]
  first_seen: string | null
  last_seen: string | null
  created_at: string
  active: boolean
  sightings?: number | null
}

export interface IntelLookup {
  value: string
  type: string | null
  matches: IntelIndicator[]
  sightings: { events: number; first_seen: string | null; last_seen: string | null; hosts: string[] }
  looked_up_at: string
  summary: string
}

export interface EndpointInfo {
  ip: string | null
  hostname: string | null
  internal: boolean | null
  asset: { hostname: string; ip_address: string | null; asset_type: string; criticality: string; business_function: string; network_zone: string; owner: string; os: string; notes: string } | null
  intel?: { matches: IntelIndicator[]; summary: string; sightings: IntelLookup['sightings'] }
}

export type ActivityGroup = 'authentication' | 'process' | 'network' | 'account' | 'system'

export type TimelineEntry =
  | { kind: 'event'; at: string; in_alert: boolean; evidence_id: string | null; correlated: boolean; group: ActivityGroup; event: EventSummary }
  | { kind: 'alert_raised' | 'investigation_opened' | 'submitted'; at: string }

export interface Bilingual {
  en: string
  az: string
}

export interface Evaluation {
  graded: boolean
  verdict: Verdict
  escalated: boolean
  total: number | null
  outcome: 'correct_strong' | 'correct_weak' | 'incorrect_conclusion' | 'incomplete' | 'incorrect_escalation' | 'unnecessary_escalation' | 'ungraded'
  escalation_quality: 'correct' | 'missed' | 'unnecessary' | 'n/a'
  escalation_penalty?: number
  expected_verdict: Verdict | null
  escalation_required: boolean | null
  key_points: string[]
  explanation: Bilingual
  strengths: Bilingual[]
  improvements: Bilingual[]
  components: {
    classification: { points: number | null; max: number }
    evidence: { points: number; max: number; parts: Record<string, number> }
    justification: { points: number; max: number; parts: Record<string, number>; entities_expected: string[]; entities_mentioned: string[] }
  }
  evidence_stats: { collected: number; log_events: number; relevant: number; beyond_alert: number; context_items: number }
  checklist: { done: number; total: number }
  duration_seconds: number | null
  quality_score?: number | null
  skills?: SkillEvaluation
}

export type SkillCategory = 'evidence_collection' | 'log_analysis' | 'correlation' | 'timeline' | 'decision_making' | 'classification' | 'reasoning'

export interface SkillEvaluation {
  categories: Record<SkillCategory, { score: number | null; max: number; label: Bilingual; explanation: Bilingual }>
  overall: number | null
  decisions: { id: string; prompt: string; choice: string | null; quality: 'best' | 'acceptable' | 'poor' | null; points: number; hint_used: boolean; best_option: string }[]
  missed_evidence: { event_id: string; timestamp: string; summary: string; in_alert: boolean }[]
  unnecessary_steps: Bilingual[]
  recommended_topics: { key: string; title: string; because: SkillCategory }[]
  note: Bilingual
}

export interface InvestigationSummary {
  public_id: string
  status: 'open' | 'submitted' | 'closed'
  opened_at: string
  submitted_at: string | null
  analyst: UserRef | null
  alert: { public_id: string; title: string; severity: Severity; priority: Priority; status: AlertStatus; rule_id: string | null }
  verdict: Verdict | null
  score_total: number | null
  outcome: Evaluation['outcome'] | null
  graded?: boolean
  escalated?: boolean
  evidence_count: number
  duration_seconds: number | null
}

export interface InvestigationWorkspace extends InvestigationSummary {
  can_edit: boolean
  alert_detail: AlertDetail
  playbook: Playbook | null
  checklist: Record<string, { done: boolean; at: string }>
  notes: string
  notes_updated_at: string | null
  mitre_selected: string[]
  correlation_judgements: Record<string, CorrelationJudgement>
  findings: Finding[]
  decisions: DecisionPoint[]
  conclusion: Partial<Record<ConclusionKey, string>>
  conclusion_parts: { key: ConclusionKey; label: string; min: number }[]
  mitre_catalog: { id: string; name: string; tactics: string[] }[]
  evidence: EvidenceRecord[]
  timeline: TimelineEntry[]
  source_info: EndpointInfo | null
  destination_info: EndpointInfo | null
  host_info: EndpointInfo | null
  submission: { verdict: Verdict; justification: string; escalate: boolean; escalation_reason: string | null; submitted_at: string; duration_seconds: number } | null
  evaluation: Evaluation | null
  review: { note: string; at: string; by: UserRef | null } | null
  incident?: { public_id: string; status: string; severity: Severity } | null
  scenario?: { key: string; title: string; difficulty: Difficulty; run_id: string; tasks: string[] } | null
}

export interface CorrelationJudgement { meaningful: boolean; note: string; at: string }

export type CorrelationConfidence = 'none' | 'low' | 'medium' | 'high'

export interface CorrelationCriterion {
  key: 'same_user' | 'same_host' | 'related_ip' | 'related_process' | 'shared_indicator' | 'time_proximity' | 'relevant_event_type'
  label: string
  matched: boolean
  detail: string
  points: number
}

export interface RelatedEvent {
  event: EventSummary
  group: ActivityGroup
  score: number
  confidence: CorrelationConfidence
  criteria: CorrelationCriterion[]
  evidence_id: string | null
  judgement: CorrelationJudgement | null
}

export interface RelatedResult {
  window_start: string
  window_end: string
  anchor_count: number
  total: number
  weights: Record<string, number>
  time_points: { within_minutes: number; points: number }[]
  thresholds: { high: number; medium: number }
  items: RelatedEvent[]
}

export interface PairExplanation {
  a: EventSummary
  b: EventSummary
  criteria: CorrelationCriterion[]
  score: number
  confidence: CorrelationConfidence
  correlated: boolean
  summary: string
}

export interface CorrelationResult {
  field: string
  value: string
  window_start: string
  window_end: string
  total: number
  returned: number
  by_action: { key: string; count: number }[]
  by_category: { key: string; count: number }[]
  events: (EventSummary & { in_alert: boolean; evidence_id: string | null })[]
}

// ---------------------------------------------------------------- Phase 6: incidents, cases, reports, shifts
export type IncidentStatus = 'active' | 'contained' | 'resolved' | 'closed'
export type CaseStatus = 'open' | 'in_progress' | 'pending_review' | 'closed'

export interface AlertRef {
  public_id: string
  title: string
  severity: Severity
  priority: Priority
  status: AlertStatus
  rule_id: string | null
  created_at: string
  resolution: string | null
  entity_user: string | null
  entity_host: string | null
}

export interface InvestigationRef {
  public_id: string
  analyst: UserRef | null
  verdict: Verdict | null
  escalated: boolean | null
  submitted_at: string | null
  status: string
}

export interface IncidentSummary {
  public_id: string
  title: string
  severity: Severity
  status: IncidentStatus
  detected_at: string
  created_at: string
  contained_at: string | null
  resolved_at: string | null
  closed_at: string | null
  owner: UserRef | null
  alert_count: number
  affected_hosts: string[]
  affected_users: string[]
}

export interface IncidentDetail extends IncidentSummary {
  description: string
  impact: string
  resolution_summary: string | null
  created_by: UserRef | null
  techniques: MitreTechnique[]
  investigation: InvestigationRef | null
  alerts: AlertRef[]
  updates: { kind: string; from_status: string | null; to_status: string | null; note: string; details: Record<string, unknown>; created_at: string; actor: UserRef | null }[]
  cases: { public_id: string; title: string; status: CaseStatus }[]
  reports: { public_id: string; title: string; status: 'draft' | 'final' }[]
  transitions: IncidentStatus[]
}

export interface CaseSummary {
  public_id: string
  title: string
  severity: Severity
  status: CaseStatus
  owner: UserRef | null
  created_at: string
  updated_at: string
  closed_at: string | null
  alert_count: number
  incident_count: number
  evidence_count: number
  final_verdict: Verdict | null
}

export interface CaseDetail extends CaseSummary {
  description: string
  final_assessment: string | null
  created_by: UserRef | null
  closed_by: UserRef | null
  alerts: AlertRef[]
  incidents: IncidentSummary[]
  investigations: InvestigationRef[]
  evidence: { public_id: string; evidence_type: EvidenceType; description: string; source: string; source_ref: string | null; collected_at: string; collected_by: UserRef | null; sha256: string; investigation: string }[]
  available_evidence: { public_id: string; evidence_type: EvidenceType; description: string; investigation: string }[]
  entries: { kind: string; text: string; details: Record<string, unknown>; created_at: string; actor: UserRef | null }[]
  reports: { public_id: string; title: string; status: 'draft' | 'final'; quality_score: number | null }[]
  can_edit: boolean
  can_reopen: boolean
}

export interface ReportSummary {
  public_id: string
  title: string
  status: 'draft' | 'final'
  quality_score: number | null
  created_at: string
  updated_at: string
  finalized_at: string | null
  author: UserRef | null
  source: { kind: 'case' | 'incident'; public_id: string | null; title: string | null }
}

export interface ReportFacts {
  source: { kind: string; public_id: string | null; title: string; severity: Severity | null; status: string | null; description: string; created_at: string | null; closed_at: string | null; owner: string | null; final_verdict: Verdict | null; final_assessment: string | null }
  alerts: { public_id: string; title: string; rule_id: string; rule_title: string; severity: Severity; priority: Priority; status: string; created_at: string; first_event_at: string | null; last_event_at: string | null; event_count: number; entities: string[]; mitre: string[] }[]
  incidents: { public_id: string; title: string; severity: Severity; status: IncidentStatus; detected_at: string; created_at: string; contained_at: string | null; resolved_at: string | null; owner: string | null }[]
  investigations: { public_id: string; analyst: string | null; verdict: Verdict; escalated: boolean; justification: string; submitted_at: string; alert: string }[]
  evidence: { public_id: string; type: EvidenceType; source: string; source_ref: string | null; description: string; collected_at: string; collected_by: string | null; sha256: string; custody: number }[]
  timeline: { at: string | null; source: string; text: string }[]
  techniques: { id: string; name: string; tactics: string[]; basis: string; alerts: string[] }[]
  assets: { hostname: string; criticality: string; function: string; zone: string }[]
  identities: { username: string; display_name: string; privileged: boolean; account_type: string }[]
  suggested_actions: string[]
}

export interface ReportDetail extends ReportSummary {
  sections: Record<string, string>
  section_meta: { key: string; title: string; kind: 'narrative' | 'facts'; guidance: string | null; min_length: number | null }[]
  facts: ReportFacts
  quality: { score: number; max: number; checks: { id: string; label: string; ok: boolean; points: number; max: number }[] }
  pdf_sha256: string | null
  can_edit: boolean
}

export interface ShiftStats {
  window_start: string
  window_end: string
  alerts_acknowledged: number
  investigations_started: number
  investigations_submitted: number
  escalations: number
  verdicts: Record<string, number>
  incidents_raised: number
  reports_finalized: number
  my_open_alerts: { public_id: string; title: string; priority: Priority; status: AlertStatus; sla_status: string }[]
  pending_investigations: { public_id: string; alert_id: string; title: string; opened_at: string; evidence: number }[]
  queue: { open: number; unassigned: number; sla_breached: number; p1_open: number; escalated: number }
}

export interface ShiftRecord {
  public_id: string
  analyst: UserRef | null
  status: 'active' | 'ended'
  started_at: string
  planned_end_at: string
  ended_at: string | null
  handover_notes: string | null
  summary: ShiftStats | null
  handover_to: UserRef | null
  acknowledged_at: string | null
  acknowledged_by: UserRef | null
}

// ---------------------------------------------------------------- Phase 7: training and analyst development

export type Difficulty = 'beginner' | 'intermediate' | 'advanced'

export interface ScenarioRunOut {
  id: string
  scenario_key: string
  status: 'in_progress' | 'completed'
  started_at: string
  completed_at: string | null
  events_generated: number
  alert_id: string | null
  investigation_id: string | null
  score: number | null
  outcome: string | null
  verdict: Verdict | null
  duration_seconds: number | null
}

export interface ScenarioPublic {
  key: string
  title: string
  difficulty: Difficulty
  xp_multiplier: number
  background: string
  background_az: string
  logs: LogCategory[]
  tasks: string[]
  initial_alert_rule: string
}

export interface ScenarioSummary extends ScenarioPublic {
  attempts: number
  completed: number
  best_score: number | null
  active_run: ScenarioRunOut | null
}

export interface ScenarioReview {
  run_id: string
  expected_verdict: Verdict
  escalation_required: boolean
  your_verdict: Verdict
  you_escalated: boolean
  score: number | null
  outcome: string | null
  key_points: string[]
  explanation: { en: string; az: string }
  expected_timeline: string[]
  expected_evidence: string[]
  mentor_feedback_az: string
  common_mistakes_az: string[]
  techniques: MitreTechnique[]
}

export interface ScenarioDetail extends ScenarioPublic {
  runs: ScenarioRunOut[]
  review: ScenarioReview | null
}

export interface TopicStatus {
  attempts: number
  passed: boolean
  best: { correct: number; total: number } | null
}

export interface TopicSummary extends TopicStatus {
  key: string
  title: string
  title_az: string
  summary: string
  questions: number
}

export interface TopicDetail extends TopicStatus {
  key: string
  title: string
  title_az: string
  summary: string
  sections: { heading: string; body: string; simple: string; example: string }[]
  terms: { term: string; definition: string }[]
  examples: { label: string; description: string; path: string }[]
  questions: { id: string; text: string; options: string[] }[]
  written: { id: string; text: string; saved: SavedWritten | null }[]
  practice: { key: string; title: string; difficulty: 'beginner' | 'intermediate' | 'advanced' }[]
  pass_mark: number
  nav: { previous: string | null; next: string | null }
  history: { correct: number; total: number; passed: boolean; created_at: string }[]
}

export interface WrittenReveal {
  id: string
  model_answer: string
  key_points: string[]
  updated_at?: string
}

export interface SavedWritten {
  answer: string
  covered: number[]
  updated_at: string
  model_answer: string
  key_points: string[]
}

export interface GlossaryEntry {
  term: string
  definitions: string[]
  topics: { key: string; title: string }[]
}

export interface CheckResult {
  correct: number
  total: number
  passed: boolean
  xp_awarded: number
  results: { id: string; chosen: number | null; correct_option: number; is_correct: boolean; explanation: string }[]
}

export interface LabDataset { key: string; name: string; description: string; hours: number; intensity: string }

export interface LabRule {
  rule_id: string
  title: string
  category: LogCategory
  enabled: boolean
  threshold: number
  timeframe_seconds: number
  logic: string
  aggregation: { func: string; field: string | null; group_by: string[]; op: string }
}

export interface LabEvent {
  public_id: string
  timestamp: string
  event_code: string | null
  action: string | null
  status: string | null
  username: string | null
  hostname: string | null
  source_ip: string | null
  destination_ip: string | null
  destination_port: number | null
  process_name: string | null
  command_line: string | null
  url: string | null
  http_status: number | null
  bytes_out: number | null
  message: string | null
  label: 'malicious' | 'benign'
}

export interface LabResult {
  rule: { rule_id: string; title: string; category: LogCategory; logic: string; stored_threshold: number; stored_timeframe_seconds: number }
  dataset: string
  events_examined: number
  events_matching_selection: number
  threshold: number
  timeframe_seconds: number
  tuned: boolean
  confusion: { tp: number; fp: number; fn: number; tn: number }
  out_of_scope_malicious: number
  precision: number | null
  recall: number | null
  f1: number | null
  alerts: { group: string[]; events: number; value: number; first_seen: string; last_seen: string; classification: 'true_positive' | 'false_positive' | 'mixed'; background_events: number; patterns: string[] }[]
  samples: { tp: LabEvent[]; fp: LabEvent[]; fn: LabEvent[]; tn: LabEvent[] }
}

export interface MitreTechniqueRow extends MitreTechnique {
  rules: { rule_id: string; title: string; enabled: boolean }[]
  alert_count: number
  recent_alerts: { public_id: string; title: string; severity: Severity; status: string; created_at: string }[]
  scenarios: { key: string; title: string; difficulty: Difficulty }[]
}

export interface Performance {
  xp: number
  level: { level: number; name: string; floor: number; next_at: number | null; next_name: string | null; progress: number }
  levels: { floor: number; name: string }[]
  streak: { current: number; longest: number; active_today: boolean }
  investigations: {
    completed: number
    graded: number
    correct: number
    accuracy: number | null
    average_score: number | null
    average_duration_seconds: number | null
    escalation_quality: number | null
    escalation_breakdown: { correct: number; missed: number; unnecessary: number }
    components: { classification: number | null; evidence: number | null; justification: number | null }
    outcomes: Record<string, number>
    recent: { id: string; submitted_at: string; score: number | null; outcome: string | null; verdict: Verdict | null; duration_seconds: number | null }[]
  }
  reports: { finalized: number; average_quality: number | null }
  learning: { topics_total: number; topics_passed: number; attempts: number; progress: number | null }
  scenarios: { total: number; completed: number; attempts: number }
  ledger: { source_type: 'investigation' | 'report' | 'learning'; source_ref: string; points: number; reason: string; occurred_at: string }[]
  rules: string[]
  workspace: WorkspaceStats
}

export interface WorkspaceStats {
  assessed: number
  average_skills: number | null
  average_quality: number | null
  categories: Record<SkillCategory, { label: Bilingual; average: number | null }>
  accuracy: { classification: number | null; evidence: number | null; correlation: number | null; decisions: number | null }
  by_difficulty: Record<'beginner' | 'intermediate' | 'advanced', { scenarios_total: number; scenarios_completed: number; average_quality: number | null }>
  weakest: { key: SkillCategory; label: Bilingual; average: number }[]
  frequent_mistakes: { text: Bilingual; count: number }[]
  trend: { id: string; submitted_at: string; skills: number | null; quality: number | null }[]
  improvement: number | null
}

export type DecisionAssessment = 'appropriate' | 'partly_appropriate' | 'not_appropriate'

export interface DecisionPoint {
  id: string
  stage: 'first_step' | 'scope' | 'before_deciding'
  stage_label: string
  prompt: string
  options: { id: string; text: string }[]
  hint: string | null
  hint_used: boolean
  answer: {
    choice: string
    points: number
    max: number
    at: string
    feedback: { assessment: DecisionAssessment; why: string; consequence: string; evidence: string; missing: string; next_step: string }
  } | null
}

export type ConclusionKey = 'alert_summary' | 'objective' | 'evidence_summary' | 'timeline_findings' | 'related_events' | 'reasoning' | 'next_steps'

// ---- Learning tracks (Networking)
export interface TrackSummary {
  key: string; title: string; modules: number; available: number; completed: number
  title_az?: string; icon?: string; summary?: string; path?: string
}
export interface TrackInfo { key: string; title: string; title_az: string; icon: string; summary: string; path: string }
export type TaskLevel = 'beginner' | 'intermediate' | 'advanced'

export type NetModuleStatusKind = 'ready' | 'draft' | 'planned'

export interface NetModuleStatus {
  lessons_passed: boolean
  lesson_status: Record<string, boolean>
  lab_open: boolean
  lab_passed: boolean
  lab_best: { correct: number; total: number } | null
  soc_open: boolean
  soc_passed: boolean
  soc_best: { correct: number; total: number } | null
  completed: boolean
  pt_done: string[]
  xp_earned: number
  xp_possible: number
  ext_done?: string[]
  report_open?: boolean
  report_passed?: boolean
  report_best?: number | null
}

export interface NetModuleSummary extends NetModuleStatus {
  key: string
  num: number
  category: string
  title: string
  title_az: string
  icon: string
  summary: string
  status: NetModuleStatusKind
  lessons: { key: string; title: string }[]
  questions: number
  pt_tasks: number
  lab_tasks: number
  soc_tasks: number
  ext_tasks?: number
  capstone?: boolean
}

export interface NetPacket {
  no: number
  time: string
  src: string
  dst: string
  proto: string
  length: number
  info: string
  layers: { name: string; lines: string[] }[]
}

export type NetTool = 'terminal' | 'capture' | 'subnet' | 'evidence' | 'cli' | 'events'

export interface NetTask {
  id: string
  tool: NetTool
  kind: 'text' | 'choice'
  prompt: string
  hint: string
  evidence: string
  options: string[]
  level?: TaskLevel
}

export interface NetSection {
  heading: string
  body: string
  simple: string
  example: string
  table: string[][]
  code: string
  note: string
  note_kind: 'tip' | 'warn' | 'soc' | 'pt'
}

export interface NetPTLab {
  id: string
  title: string
  mode: 'ok' | 'lim' | 'no'
  note: string
  expected: string
  steps: { kind: 'do' | 'cmd' | 'sim' | 'look' | 'check' | 'site'; text: string }[]
}

export interface NetLesson {
  key: string
  title: string
  short: string
  sections: NetSection[]
  questions: { id: string; text: string; options: string[]; context?: string }[]
  pass_mark: number
  pt: NetPTLab[]
}

export interface NetLab {
  tasks: NetTask[]
  pass_mark: number
  real_tools: { tool: string; command: string; shows: string }[]
  capture: NetPacket[]
  cli: string
  platform: { label: string; path: string }[]
  events?: WinEventSet
}

/** One synthetic Windows event of the Event Viewer simulator (times are UTC). */
export interface WinEventRecord {
  rid: number
  time: string
  channel: string
  provider: string
  eid: number
  level: number
  task: string
  task_num: number
  opcode: string
  keywords: string
  user: string
  sid: string
  pid: number
  tid: number
  version: number
  message: string
  data: [string, string][]
}

export interface WinLogInfo {
  name: string
  group: string
  kind: string
  path: string
  max_kb: number
  size_kb: number
  retention: 'overwrite' | 'archive' | 'keep'
  enabled: boolean
  oldest: string
  records: number
}

export interface WinEventSet {
  computer: string
  utc_offset: number
  tz_name: string
  note: string
  logs: WinLogInfo[]
  events: WinEventRecord[]
}

export interface NetSoc {
  title: string
  brief: string
  evidence: { label: string; text: string }[]
  tasks: NetTask[]
  pass_mark: number
  conclusion: string
  level?: TaskLevel
}

export interface ExtTask {
  id: string
  tool: string
  title: string
  setup: string[]
  steps: { kind: 'do' | 'cmd' | 'look' | 'check' | 'site'; text: string }[]
  expected: string
  checklist: string[]
  note: string
  required: boolean
}

export interface ReportSectionResult { key: string; title: string; points: number; max: number; notes: string[] }
export interface ReportReveal {
  model_report?: { key: string; title: string; text: string }[]
  not_iocs?: { value: string; why: string }[]
}
export interface ReportResult extends ReportReveal {
  score: number
  passed: boolean
  pass_mark: number
  sections: ReportSectionResult[]
  submissions: number
}
export interface ReportView extends ReportReveal {
  form: { sections: { key: string; title: string; hint: string }[]; pass_mark: number; min_actions: number }
  open: boolean
  draft: Record<string, string>
  status: 'draft' | 'submitted'
  score: number | null
  best_score: number | null
  submissions: number
  last: Omit<ReportResult, 'submissions'> | null
  submitted_at: string | null
}
export interface CertificateCheck {
  valid: boolean
  certificate_id: string
  full_name: string
  track: string
  completed_at: string
  issued_at: string
}

export interface NetModuleDetail extends NetModuleSummary {
  nav: { previous: string | null; next: string | null }
  faq: { q: string; a: string }[]
  theory: NetLesson[]
  lab: NetLab | null
  soc: NetSoc | null
  history: { part: string; item: string; correct: number; total: number; passed: boolean; created_at: string }[]
  track?: TrackInfo
  ext?: ExtTask[]
  report?: ReportView
}

export interface NetLessonResult {
  correct: number
  total: number
  passed: boolean
  results: { id: string; chosen: number | null; correct_option: number; is_correct: boolean; explanation: string }[]
}

export interface NetTaskResult {
  correct: number
  total: number
  passed: boolean
  results: { id: string; given: string | number | null; is_correct: boolean; expected: string; correct_option: number | null; explanation: string }[]
}

export interface NetSocResult extends NetTaskResult {
  model_answer: string
  key_points: string[]
  solution?: { heading: string; text: string }[]
}

export interface TrackDetail {
  key: string
  title: string
  categories: { key: string; title: string }[]
  modules: NetModuleSummary[]
  title_az?: string
  icon?: string
  summary?: string
  path?: string
  cert_rule?: 'networking' | 'full'
}

export type UserRole = 'trainee_analyst' | 'junior_analyst' | 'senior_analyst' | 'soc_manager' | 'admin'

export interface AdminUser {
  public_id: string
  username: string
  email: string
  full_name: string
  job_title: string
  role: UserRole | string
  role_label: string
  is_active: boolean
  must_change_password: boolean
  onboarding_completed: boolean
  locked: boolean
  locked_until: string | null
  failed_login_attempts: number
  last_login_at: string | null
  password_changed_at: string | null
  created_at: string
  active_sessions: number
  is_you: boolean
  is_owner: boolean
  workspace: 'team' | 'personal'
}

export interface NewUserInput {
  username: string
  email: string
  full_name: string
  job_title?: string
  role: UserRole
}

export interface TemporaryPasswordResult {
  user: AdminUser
  temporary_password: string
}

export interface SignupInput {
  username: string
  email: string
  full_name: string
  password: string
}

export interface LeaderboardEntry { rank: number; name: string; xp: number; level: string; is_you: boolean }
export interface Leaderboard {
  entries: LeaderboardEntry[]
  total_ranked: number
  me: { rank: number; xp: number; level: string } | null
}
export interface TrackCertificate {
  track: string
  modules_total: number
  modules_completed: number
  earned: boolean
  track_key?: string
  requirements?: { key: string; label: string; done: number; total: number }[]
  issued_at?: string
  certificate_id?: string
  full_name?: string
  completed_at?: string
  xp?: number
}

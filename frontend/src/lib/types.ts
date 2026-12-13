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

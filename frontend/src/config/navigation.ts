import {
  AlertTriangle,
  BookOpen,
  BriefcaseBusiness,
  ClipboardList,
  Crosshair,
  FileBarChart,
  FileSearch,
  Flame,
  GaugeCircle,
  Globe2,
  LayoutDashboard,
  Network,
  ScrollText,
  Users,
  type LucideIcon,
} from 'lucide-react'

export interface ModuleDefinition {
  id: string
  path: string
  label: string
  icon: LucideIcon
  group: 'Monitoring' | 'Response' | 'Detection & Intelligence' | 'Operations' | 'Analyst Development'
  /** Phase in which the module becomes functional. */
  phase: number
  /** Permission required to see the module once implemented. */
  permission: string
  purpose: string
  capabilities: string[]
  workflowStage: string
}

/**
 * The 14 SOC console modules. A module whose `phase` is later than CURRENT_PHASE is not
 * functional yet and renders a clearly labelled "scheduled" page.
 */
export const MODULES: ModuleDefinition[] = [
  {
    id: 'overview',
    path: '/',
    label: 'Overview',
    icon: LayoutDashboard,
    group: 'Monitoring',
    phase: 2,
    permission: 'events:read',
    purpose: 'The SOC dashboard: a live picture of the monitored environment built entirely from stored events, alerts and investigations.',
    capabilities: [
      'Total events, alerts, critical and high severity alerts',
      'Open investigations, active and resolved incidents',
      'Average MTTD and MTTR, events per second (EPS)',
      'Alert trend, severity distribution, recent events and alerts, analyst activity',
      'Every metric calculated from database records, with empty states when there is no data',
    ],
    workflowStage: 'Situational awareness across the whole pipeline',
  },
  {
    id: 'alerts',
    path: '/alerts',
    label: 'Alert Queue',
    icon: AlertTriangle,
    group: 'Monitoring',
    phase: 4,
    permission: 'alerts:read',
    purpose: 'Your work queue. Alerts raised by detection rules arrive here for triage, assignment and lifecycle tracking.',
    capabilities: [
      'Severity and a priority model (confidence, asset importance, context, business impact)',
      'Statuses: New, Acknowledged, Investigating, Escalated, Resolved, Closed',
      'Assignment to analysts',
      'Configurable SLA with remaining time, overdue and attention indicators',
    ],
    workflowStage: 'Detection Rule → Alert',
  },
  {
    id: 'logs',
    path: '/logs',
    label: 'Log Explorer',
    icon: ScrollText,
    group: 'Monitoring',
    phase: 2,
    permission: 'events:read',
    purpose: 'Ingest, normalize and search security logs from synthetic or authorized lab sources.',
    capabilities: [
      'Windows Event, Linux auth, application, firewall, network and web server logs',
      'JSON, CSV and plain text uploads with validation and rejected-record reporting',
      'Normalized event schema with the original raw message preserved',
      'Filtering and search; clear origin labels (synthetic, imported, platform-generated)',
      'Windows Security Event ID reference',
    ],
    workflowStage: 'Raw Log → Normalized Event',
  },
  {
    id: 'investigations',
    path: '/investigations',
    label: 'Investigations',
    icon: FileSearch,
    group: 'Response',
    phase: 5,
    permission: 'investigations:work',
    purpose: 'The investigation workspace where you analyze an alert, collect evidence and submit a justified verdict for mentor review.',
    capabilities: [
      'Eleven panels: overview, related events, timeline, source/destination, user and host context, correlation, MITRE mapping, evidence, notes, verdict',
      'Verdicts: True Positive, False Positive, Benign Positive, Inconclusive, with mandatory justification',
      'Evidence chain of custody with integrity hashes and audit history',
      'Mentor evaluation by Michael Carter, explained in Azerbaijani',
    ],
    workflowStage: 'Alert → Investigation',
  },
  {
    id: 'incidents',
    path: '/incidents',
    label: 'Incidents',
    icon: Flame,
    group: 'Response',
    phase: 6,
    permission: 'incidents:manage',
    purpose: 'Confirmed security incidents raised from investigations that meet escalation criteria.',
    capabilities: ['Incident creation from investigations', 'Impact and severity tracking', 'Links to alerts, evidence and cases'],
    workflowStage: 'Investigation → Incident',
  },
  {
    id: 'cases',
    path: '/cases',
    label: 'Case Management',
    icon: BriefcaseBusiness,
    group: 'Response',
    phase: 6,
    permission: 'cases:manage',
    purpose: 'Formal case records that bring alerts, incidents, evidence and analyst notes together to a final assessment.',
    capabilities: [
      'Case ID, severity, related alerts and incidents, evidence, timeline, notes, status',
      'Case lifecycle from creation to closure',
      'Professional investigation report generation',
    ],
    workflowStage: 'Incident → Case',
  },
  {
    id: 'detection-rules',
    path: '/detection-rules',
    label: 'Detection Rules',
    icon: Crosshair,
    group: 'Detection & Intelligence',
    phase: 3,
    permission: 'rules:read',
    purpose: 'Configurable Python-based detection rules that turn normalized events into alerts.',
    capabilities: [
      'At least eight rules (failed logins, password spraying, PowerShell, privileged activity, outbound connections, lockouts, web requests, data transfer)',
      'Thresholds, time windows, enable/disable, false positive notes',
      'Sigma-inspired rule definitions, distinguished from native rules',
      'Detection Rule Testing Lab with precision and recall (Phase 7)',
    ],
    workflowStage: 'Normalized Event → Detection Rule → Alert',
  },
  {
    id: 'mitre',
    path: '/mitre',
    label: 'MITRE ATT&CK',
    icon: Network,
    group: 'Detection & Intelligence',
    phase: 7,
    permission: 'rules:read',
    purpose: 'A defensive reference that maps rules, alerts and scenarios to adversary tactics and techniques.',
    capabilities: [
      'Tactic, technique ID and name, description',
      'Related detection rules and alerts',
      'Investigation recommendations (defensive only)',
    ],
    workflowStage: 'Classification reference for every stage',
  },
  {
    id: 'threat-intel',
    path: '/threat-intel',
    label: 'Threat Intelligence',
    icon: Globe2,
    group: 'Detection & Intelligence',
    phase: 5,
    permission: 'alerts:read',
    purpose: 'Synthetic indicator context (IPs, domains, file hashes) to enrich alerts during investigation.',
    capabilities: [
      'Lab-only indicator database, no external lookups',
      'Indicator reputation and context shown in investigations',
      'Supports file hash and command-and-control scenarios',
    ],
    workflowStage: 'Enrichment during Investigation',
  },
  {
    id: 'playbooks',
    path: '/playbooks',
    label: 'Playbooks',
    icon: ClipboardList,
    group: 'Detection & Intelligence',
    phase: 5,
    permission: 'investigations:work',
    purpose: 'Defensive investigation playbooks that guide what to check, which evidence to collect and when to escalate.',
    capabilities: [
      'Objective, recommended checks, relevant logs, evidence to collect',
      'Escalation criteria, possible outcomes, documentation requirements',
      'Six playbooks covering the core detection scenarios',
    ],
    workflowStage: 'Guidance during Investigation',
  },
  {
    id: 'reports',
    path: '/reports',
    label: 'SOC Reports',
    icon: FileBarChart,
    group: 'Operations',
    phase: 6,
    permission: 'reports:create',
    purpose: 'Professional investigation reports generated from cases and exportable as PDF.',
    capabilities: [
      'Executive summary, incident overview, detection details, timeline',
      'Evidence, analysis, MITRE mapping, impact, verdict, recommended actions',
      'PDF export',
    ],
    workflowStage: 'Case → Report',
  },
  {
    id: 'shifts',
    path: '/shifts',
    label: 'Shift Management',
    icon: Users,
    group: 'Operations',
    phase: 6,
    permission: 'shifts:handover',
    purpose: 'Simulated SOC shifts with handover notes so unresolved work and context carry over to the next analyst.',
    capabilities: ['Current shift, start and end, assigned analyst', 'Open alerts and pending investigations', 'Handover notes and shift summary'],
    workflowStage: 'Continuity across the pipeline',
  },
  {
    id: 'learning',
    path: '/learning',
    label: 'Learning Center',
    icon: BookOpen,
    group: 'Analyst Development',
    phase: 7,
    permission: 'training:access',
    purpose: 'Contextual learning material in Azerbaijani with English technical terms, plus scenario-based training.',
    capabilities: [
      'SOC, SIEM, log analysis, Windows and Linux logs, triage, incident response',
      'MITRE ATT&CK, detection engineering, false positives/negatives, evidence handling, reporting',
      'Ten investigation scenarios with server-side answer keys',
    ],
    workflowStage: 'Analyst skills',
  },
  {
    id: 'performance',
    path: '/performance',
    label: 'My Performance',
    icon: GaugeCircle,
    group: 'Analyst Development',
    phase: 7,
    permission: 'training:access',
    purpose: 'Your progress measured from evaluated work: accuracy, evidence quality, escalation quality and documentation.',
    capabilities: [
      'XP, level, streak, completed investigations',
      'Accuracy, average investigation time, report and escalation quality',
      'XP only for meaningful, evaluated work; never for speed alone',
    ],
    workflowStage: 'Feedback loop',
  },
]

export const MODULE_GROUPS = [
  'Monitoring',
  'Response',
  'Detection & Intelligence',
  'Operations',
  'Analyst Development',
] as const

/** Build phase currently delivered. Phase 2: SOC Overview dashboard and Log Explorer. */
export const CURRENT_PHASE = 2

export function isAvailable(m: ModuleDefinition): boolean {
  return m.phase <= CURRENT_PHASE
}

export const WORKFLOW_STAGES = [
  'Raw Log',
  'Normalized Event',
  'Detection Rule',
  'Alert',
  'Investigation',
  'Incident',
  'Case',
  'Report',
] as const

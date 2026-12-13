import type { EvidenceType, Verdict } from '../lib/types'

export const VERDICT_LABEL: Record<Verdict, string> = {
  true_positive: 'True Positive',
  false_positive: 'False Positive',
  benign_positive: 'Benign Positive',
  inconclusive: 'Inconclusive',
}

export const VERDICT_HELP: Record<Verdict, string> = {
  true_positive: 'Malicious or unauthorized activity really happened (attempted or successful).',
  benign_positive: 'The rule matched real activity, but it is authorized and expected (e.g. approved administration).',
  false_positive: 'The rule fired on activity that is not what it was looking for (no attack, e.g. a stale credential).',
  inconclusive: 'The available evidence does not support a conclusion; normally escalated to Tier 2 for deeper analysis.',
}

export const EVIDENCE_TYPE_LABEL: Record<EvidenceType, string> = {
  log_event: 'Log event',
  threat_intel: 'Threat intelligence',
  asset_context: 'Asset record',
  identity_context: 'Identity record',
  analyst_observation: 'Analyst observation',
}

export const OUTCOME_TONE: Record<string, 'success' | 'warning' | 'error' | 'info'> = {
  correct_strong: 'success',
  correct_weak: 'warning',
  incorrect_conclusion: 'error',
  incomplete: 'warning',
  incorrect_escalation: 'error',
  unnecessary_escalation: 'warning',
  ungraded: 'info',
}

export const OUTCOME_LABEL: Record<string, { en: string; az: string }> = {
  correct_strong: { en: 'Correct conclusion, strong evidence', az: 'Doğru nəticə, güclü sübut' },
  correct_weak: { en: 'Correct conclusion, weak justification', az: 'Doğru nəticə, zəif əsaslandırma' },
  incorrect_conclusion: { en: 'Incorrect conclusion', az: 'Yanlış nəticə' },
  incomplete: { en: 'Incomplete investigation', az: 'Natamam araşdırma' },
  incorrect_escalation: { en: 'Incorrect escalation: escalation was required', az: 'Yanlış eskalasiya qərarı: eskalasiya tələb olunurdu' },
  unnecessary_escalation: { en: 'Unnecessary escalation', az: 'Lazımsız eskalasiya' },
  ungraded: { en: 'Not graded: no answer key for this data', az: 'Qiymətləndirilmədi: cavab açarı yoxdur' },
}

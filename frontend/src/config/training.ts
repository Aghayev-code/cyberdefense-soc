import type { Difficulty } from '../lib/types'

export const DIFFICULTY_TONE: Record<Difficulty, 'success' | 'accent' | 'warning'> = {
  beginner: 'success',
  intermediate: 'accent',
  advanced: 'warning',
}

export const LOG_LABEL: Record<string, string> = {
  windows: 'Windows Security',
  linux_auth: 'Linux auth',
  firewall: 'Firewall',
  network: 'Network connections',
  web: 'Web server',
  application: 'Application',
}

export const XP_SOURCE_LABEL: Record<string, string> = {
  investigation: 'Investigation',
  report: 'Report',
  learning: 'Knowledge check',
}

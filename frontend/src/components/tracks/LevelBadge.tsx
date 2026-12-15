import { Badge } from '../ui/Badge'
import type { TaskLevel } from '../../lib/types'

const LEVEL: Record<TaskLevel, { label: string; tone: 'success' | 'warning' | 'danger' }> = {
  beginner: { label: 'Beginner', tone: 'success' },
  intermediate: { label: 'Intermediate', tone: 'warning' },
  advanced: { label: 'Advanced', tone: 'danger' },
}

/** Difficulty of a lab task or SOC scenario (SOC expansion tracks). */
export function LevelBadge({ level }: { level?: TaskLevel }) {
  if (!level) return null
  const l = LEVEL[level]
  return <Badge tone={l.tone}><span lang="en">{l.label}</span></Badge>
}

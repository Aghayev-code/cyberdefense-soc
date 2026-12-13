import type { ActivityGroup, Severity, TimelineEntry } from './types'

export type EventEntry = Extract<TimelineEntry, { kind: 'event' }>

export interface TimelineFilters {
  category: string
  severity: string
  user: string
  host: string
  group: string
  showMarks: boolean
}

export const EMPTY_FILTERS: TimelineFilters = { category: '', severity: '', user: '', host: '', group: '', showMarks: true }

/** A gap of at least this many minutes between two consecutive shown events is pointed out. */
export const GAP_MINUTES = 15

export const GROUP_LABEL: Record<ActivityGroup, string> = {
  authentication: 'Authentication',
  process: 'Process',
  network: 'Network',
  account: 'Account / privilege',
  system: 'System / other',
}

export const GROUP_COLOR: Record<ActivityGroup, string> = {
  authentication: 'border-sky-400 bg-sky-900',
  process: 'border-violet-400 bg-violet-900',
  network: 'border-amber-400 bg-amber-900',
  account: 'border-rose-400 bg-rose-900',
  system: 'border-slate-400 bg-slate-800',
}

export function isEvent(t: TimelineEntry): t is EventEntry {
  return t.kind === 'event'
}

export function applyFilters(entries: TimelineEntry[], f: TimelineFilters): TimelineEntry[] {
  return entries.filter((t) => {
    if (!isEvent(t)) return f.showMarks
    const e = t.event
    if (f.category && e.category !== f.category) return false
    if (f.severity && e.severity !== (f.severity as Severity)) return false
    if (f.user && (e.username ?? '').toLowerCase() !== f.user.toLowerCase()) return false
    if (f.host && (e.hostname ?? '').toLowerCase() !== f.host.toLowerCase()) return false
    if (f.group && t.group !== f.group) return false
    return true
  })
}

/** Distinct, sorted values of one field across the events (for the filter menus). */
export function distinct(entries: TimelineEntry[], pick: (t: EventEntry) => string | null | undefined): string[] {
  const out = new Set<string>()
  for (const t of entries) if (isEvent(t)) { const v = pick(t); if (v) out.add(v) }
  return [...out].sort((a, b) => a.localeCompare(b))
}

export interface Gap { afterIndex: number; minutes: number }

/** Silences between consecutive events (analyst-action marks are ignored) of at least `minMinutes`. */
export function findGaps(entries: TimelineEntry[], minMinutes = GAP_MINUTES): Gap[] {
  const gaps: Gap[] = []
  let prev: { i: number; at: number } | null = null
  entries.forEach((t, i) => {
    if (!isEvent(t)) return
    const at = new Date(t.at).getTime()
    if (prev) {
      const minutes = Math.round((at - prev.at) / 60000)
      if (minutes >= minMinutes) gaps.push({ afterIndex: prev.i, minutes })
    }
    prev = { i, at }
  })
  return gaps
}

export function formatGap(minutes: number): string {
  if (minutes < 60) return `${minutes} min`
  const h = Math.floor(minutes / 60)
  const m = minutes % 60
  return m ? `${h} h ${m} min` : `${h} h`
}

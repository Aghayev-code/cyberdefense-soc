/**
 * Event Viewer simulator engine. Pure functions over a synthetic dataset that comes from the lab endpoint:
 * filtering (like "Filter Current Log"), event XML rendering (like "Details → XML View") and the equivalent
 * Get-WinEvent / XPath query text. Nothing is executed and no real system is queried.
 */
import type { WinEventRecord, WinEventSet } from '../../lib/types'

export const LEVEL_NAME: Record<number, string> = { 0: 'Information', 1: 'Critical', 2: 'Error', 3: 'Warning', 4: 'Information', 5: 'Verbose' }
/** The level checkboxes of the filter dialog; "Information" also covers Level 0 (LogAlways, used by Security audit). */
export const LEVEL_BOXES = [
  { key: 1, label: 'Critical' }, { key: 2, label: 'Error' }, { key: 3, label: 'Warning' }, { key: 4, label: 'Information' }, { key: 5, label: 'Verbose' },
] as const

const KEYWORD_HEX: Record<string, string> = {
  'Audit Success': '0x8020000000000000', 'Audit Failure': '0x8010000000000000', Classic: '0x80000000000000',
}
export const keywordsHex = (k: string) => KEYWORD_HEX[k] ?? k
export const keywordsName = (k: string) => (KEYWORD_HEX[k] ? k : '')

const PROVIDER_GUID: Record<string, string> = {
  'Microsoft-Windows-Security-Auditing': '{54849625-5478-4994-a5ba-3e3b0328c30d}',
  'Microsoft-Windows-Sysmon': '{5770385f-c22a-43e0-bf4c-06f5698ffbd9}',
  'Microsoft-Windows-PowerShell': '{a0c1853b-5c40-4b15-8766-3cf1c58f985a}',
  'Microsoft-Windows-Eventlog': '{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}',
  'Service Control Manager': '{555908d1-a6d7-4695-8e1e-26931d2012f4}',
  'Microsoft-Windows-Time-Service': '{06edcfeb-0fd0-4e53-acca-a6f8bbf81bcb}',
  'Microsoft-Windows-DNS-Client': '{1c95126e-7eea-49a9-a3fe-a378b03ddb4d}',
  'Microsoft-Windows-Security-SPP': '{e23b33b0-c8c9-472c-a5f9-f2bdfea0f156}',
}
const CLASSIC_SOURCE = new Set(['Service Control Manager', 'EventLog', 'User32', 'Application Error', 'Windows Error Reporting'])
const OPCODE_NUM: Record<string, number> = { Info: 0, Start: 1, Stop: 2, 'On create calls': 15 }

// ---------------------------------------------------------------- Event IDs field: "4624,4625,4670-4672,-4634"

export interface IdSpec { include: [number, number][]; exclude: number[] }

/** Parses the Event IDs box of the filter dialog. Returns null when the text is not valid. */
export function parseIds(text: string): IdSpec | null {
  const spec: IdSpec = { include: [], exclude: [] }
  const t = text.trim()
  if (!t) return spec
  for (const raw of t.split(',')) {
    const part = raw.trim()
    let m: RegExpMatchArray | null
    if ((m = part.match(/^-(\d{1,5})$/))) spec.exclude.push(Number(m[1]))
    else if ((m = part.match(/^(\d{1,5})\s*-\s*(\d{1,5})$/))) {
      const a = Number(m[1]); const b = Number(m[2])
      if (a > b) return null
      spec.include.push([a, b])
    } else if ((m = part.match(/^(\d{1,5})$/))) spec.include.push([Number(m[1]), Number(m[1])])
    else return null
  }
  return spec
}

const idMatches = (s: IdSpec, id: number) =>
  !s.exclude.includes(id) && (s.include.length === 0 || s.include.some(([a, b]) => id >= a && id <= b))

// ---------------------------------------------------------------- time

const pad = (n: number, w = 2) => String(n).padStart(w, '0')

/** "2026-11-18T08:51:02.148Z" shown in the host's local zone (offset minutes) or in UTC, like Event Viewer's "Logged". */
export function showTime(iso: string, offset: number, utc = false): string {
  const d = new Date(Date.parse(iso) + (utc ? 0 : offset * 60_000))
  return `${pad(d.getUTCDate())}.${pad(d.getUTCMonth() + 1)}.${d.getUTCFullYear()} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`
}

/** A datetime-local value ("2026-11-18T12:30") read as host-local time → UTC milliseconds. */
export function localToUtcMs(local: string, offset: number): number | null {
  const m = local.match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/)
  if (!m) return null
  const n = (i: number) => Number(m[i] ?? 0)
  return Date.UTC(n(1), n(2) - 1, n(3), n(4), n(5), n(6)) - offset * 60_000
}

const isoUtc = (ms: number) => new Date(ms).toISOString()

// ---------------------------------------------------------------- filter

export interface EvFilter {
  channel: string
  ids: string
  levels: number[]          // checked boxes; [] = any level
  source: string            // provider, '' = any
  user: string              // account name, '' = any
  from: string              // datetime-local, host time
  to: string
  find: string              // free text in the message and the event data
}

export const emptyFilter = (channel: string): EvFilter => ({ channel, ids: '', levels: [], source: '', user: '', from: '', to: '', find: '' })

export function levelMatches(levels: number[], level: number): boolean {
  if (!levels.length) return true
  return levels.includes(level) || (level === 0 && levels.includes(4))
}

/** Account names an event mentions: the User column and every *UserName / User field of its data. */
export function accounts(e: WinEventRecord): string[] {
  const out = [e.user]
  for (const [k, v] of e.data) if (/UserName$|^User$|^ParentUser$/.test(k)) out.push(v)
  return out.filter((x) => x && x !== 'N/A' && x !== '-')
}

export function applyFilter(set: WinEventSet, f: EvFilter): { events: WinEventRecord[]; error: string | null } {
  const ids = parseIds(f.ids)
  if (!ids) return { events: [], error: 'Event IDs: rəqəmlər vergüllə, aralıq 4670-4672, istisna -4634 kimi yazılır.' }
  const from = f.from ? localToUtcMs(f.from, set.utc_offset) : null
  const to = f.to ? localToUtcMs(f.to, set.utc_offset) : null
  const user = f.user.trim().toLowerCase()
  const find = f.find.trim().toLowerCase()
  const events = set.events.filter((e) => {
    if (e.channel !== f.channel) return false
    if (!idMatches(ids, e.eid) || !levelMatches(f.levels, e.level)) return false
    if (f.source && e.provider !== f.source) return false
    const t = Date.parse(e.time)
    if (from !== null && t < from) return false
    if (to !== null && t > to) return false
    if (user && !accounts(e).some((a) => a.toLowerCase() === user || a.toLowerCase().endsWith('\\' + user))) return false
    if (find && !(e.message.toLowerCase().includes(find) || e.data.some(([, v]) => v.toLowerCase().includes(find)))) return false
    return true
  })
  // Event Viewer lists the newest event first
  events.sort((a, b) => (a.time === b.time ? b.rid - a.rid : a.time < b.time ? 1 : -1))
  return { events, error: null }
}

// ---------------------------------------------------------------- XML view

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

export function systemTime(iso: string): string {
  return iso.replace(/\.(\d{3})Z$/, (_, ms: string) => `.${ms}0000Z`)
}

export function eventXml(e: WinEventRecord, computer: string): string {
  const guid = PROVIDER_GUID[e.provider]
  const provider = `<Provider Name="${esc(e.provider)}"${guid ? ` Guid="${guid}"` : ''}${CLASSIC_SOURCE.has(e.provider) && guid ? ` EventSourceName="${esc(e.provider)}"` : ''} />`
  const lines = [
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">',
    '  <System>',
    `    ${provider}`,
    `    <EventID>${e.eid}</EventID>`,
    `    <Version>${e.version}</Version>`,
    `    <Level>${e.level}</Level>`,
    `    <Task>${e.task_num}</Task>`,
    `    <Opcode>${OPCODE_NUM[e.opcode] ?? 0}</Opcode>`,
    `    <Keywords>${keywordsHex(e.keywords)}</Keywords>`,
    `    <TimeCreated SystemTime="${systemTime(e.time)}" />`,
    `    <EventRecordID>${e.rid}</EventRecordID>`,
    '    <Correlation />',
    `    <Execution ProcessID="${e.pid}" ThreadID="${e.tid}" />`,
    `    <Channel>${esc(e.channel)}</Channel>`,
    `    <Computer>${esc(computer)}</Computer>`,
    e.sid ? `    <Security UserID="${e.sid}" />` : '    <Security />',
    '  </System>',
  ]
  if (e.data.length) {
    lines.push('  <EventData>')
    for (const [k, v] of e.data) lines.push(v === '' ? `    <Data Name="${esc(k)}" />` : `    <Data Name="${esc(k)}">${esc(v)}</Data>`)
    lines.push('  </EventData>')
  } else lines.push('  <EventData />')
  lines.push('</Event>')
  return lines.join('\n')
}

// ---------------------------------------------------------------- equivalent queries

const q = (s: string) => `'${s.replace(/'/g, "''")}'`

function levelNumbers(levels: number[]): number[] {
  const out = new Set<number>()
  for (const l of levels) { out.add(l); if (l === 4) out.add(0) }
  return [...out].sort((a, b) => a - b)
}

/** XPath of the System block, as the XML tab of Event Viewer's filter dialog builds it (exclusions go to <Suppress>). */
export function xpath(f: EvFilter, offset: number): { select: string; suppress: string } {
  const ids = parseIds(f.ids) ?? { include: [], exclude: [] }
  const sys: string[] = []
  if (f.source) sys.push(`Provider[@Name=${q(f.source)}]`)
  if (ids.include.length) {
    const parts = ids.include.map(([a, b]) => (a === b ? `EventID=${a}` : `(EventID &gt;= ${a} and EventID &lt;= ${b})`))
    sys.push(parts.length > 1 ? `(${parts.join(' or ')})` : parts.join(''))
  }
  if (f.levels.length) {
    const ls = levelNumbers(f.levels).map((l) => `Level=${l}`)
    sys.push(ls.length > 1 ? `(${ls.join(' or ')})` : ls.join(''))
  }
  const from = f.from ? localToUtcMs(f.from, offset) : null
  const to = f.to ? localToUtcMs(f.to, offset) : null
  const time = [from !== null && `@SystemTime&gt;='${isoUtc(from)}'`, to !== null && `@SystemTime&lt;='${isoUtc(to)}'`].filter(Boolean)
  if (time.length) sys.push(`TimeCreated[${time.join(' and ')}]`)
  const conds: string[] = []
  if (sys.length) conds.push(`System[${sys.join(' and ')}]`)
  if (f.user.trim()) conds.push(`EventData[Data=${q(f.user.trim())}]`)
  const select = conds.length ? `*[${conds.join(' and ')}]` : '*'
  const suppress = ids.exclude.length ? `*[System[(${ids.exclude.map((x) => `EventID=${x}`).join(' or ')})]]` : ''
  return { select, suppress }
}

/** The QueryList XML that Event Viewer shows in Filter Current Log → XML (also usable with Get-WinEvent -FilterXml). */
export function queryList(f: EvFilter, offset: number): string {
  const { select, suppress } = xpath(f, offset)
  const path = esc(f.channel)
  return [
    '<QueryList>',
    `  <Query Id="0" Path="${path}">`,
    `    <Select Path="${path}">${select}</Select>`,
    ...(suppress ? [`    <Suppress Path="${path}">${suppress}</Suppress>`] : []),
    '  </Query>',
    '</QueryList>',
  ].join('\n')
}

const unXml = (s: string) => s.replace(/&gt;/g, '>').replace(/&lt;/g, '<')

/** An equivalent PowerShell command. FilterHashtable when it can express the filter, otherwise -FilterXPath / -FilterXml. */
export function powershell(f: EvFilter, offset: number): string {
  const ids = parseIds(f.ids) ?? { include: [], exclude: [] }
  const ranges = ids.include.some(([a, b]) => a !== b)
  const tail = f.find.trim() ? ` |\n  Where-Object { $_.Message -like ${q(`*${f.find.trim()}*`)} }` : ''
  if (ids.exclude.length) return `$q = @'\n${unXml(queryList(f, offset))}\n'@\nGet-WinEvent -FilterXml $q${tail}`
  if (ranges) return `Get-WinEvent -LogName ${q(f.channel)} -FilterXPath "${unXml(xpath(f, offset).select)}"${tail}`
  const h = [`LogName=${q(f.channel)}`]
  if (f.source) h.push(`ProviderName=${q(f.source)}`)
  if (ids.include.length) h.push(`Id=${ids.include.map(([a]) => a).join(',')}`)
  if (f.levels.length) h.push(`Level=${levelNumbers(f.levels).join(',')}`)
  const show = (local: string) => local.replace('T', ' ')
  if (f.from && localToUtcMs(f.from, offset) !== null) h.push(`StartTime=[datetime]${q(show(f.from))}`)
  if (f.to && localToUtcMs(f.to, offset) !== null) h.push(`EndTime=[datetime]${q(show(f.to))}`)
  if (f.user.trim()) h.push(`Data=${q(f.user.trim())}`)
  return `Get-WinEvent -FilterHashtable @{${h.join('; ')}}${tail}`
}

export const RETENTION_LABEL: Record<string, string> = {
  overwrite: 'Overwrite events as needed (oldest events first)',
  archive: 'Archive the log when full, do not overwrite events',
  keep: 'Do not overwrite events (Clear logs manually)',
}

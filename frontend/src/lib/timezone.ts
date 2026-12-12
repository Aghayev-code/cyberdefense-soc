export function browserTimezone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
  } catch {
    return 'UTC'
  }
}

/** Offset (ms) of `timeZone` from UTC at instant `utcMs`. */
function zoneOffsetMs(utcMs: number, timeZone: string): number {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone,
    hourCycle: 'h23',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).formatToParts(new Date(utcMs))
  const get = (t: string) => Number(parts.find((p) => p.type === t)?.value ?? 0)
  const asUtc = Date.UTC(get('year'), get('month') - 1, get('day'), get('hour'), get('minute'), get('second'))
  return asUtc - Math.floor(utcMs / 1000) * 1000
}

/** Convert a wall-clock value from <input type="datetime-local"> ("YYYY-MM-DDTHH:mm") in `timeZone` to a UTC ISO string. */
export function wallTimeToUtcIso(wall: string, timeZone: string): string | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(wall)
  if (!m) return null
  const naive = Date.UTC(+m[1]!, +m[2]! - 1, +m[3]!, +m[4]!, +m[5]!, +(m[6] ?? 0))
  let utc = naive - zoneOffsetMs(naive, timeZone)
  utc = naive - zoneOffsetMs(utc, timeZone) // second pass settles DST boundaries
  return new Date(utc).toISOString().replace('.000Z', 'Z')
}

/** Inverse of wallTimeToUtcIso: UTC ISO → "YYYY-MM-DDTHH:mm" wall clock in `timeZone`. */
export function utcIsoToWallTime(iso: string, timeZone: string): string {
  const ms = Date.parse(iso)
  if (Number.isNaN(ms)) return ''
  return new Date(ms + zoneOffsetMs(ms, timeZone)).toISOString().slice(0, 16)
}

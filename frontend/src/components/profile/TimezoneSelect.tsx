import { useMemo } from 'react'
import { Select } from '../ui/Field'

function allTimezones(): string[] {
  const intl = Intl as unknown as { supportedValuesOf?: (k: string) => string[] }
  const list = intl.supportedValuesOf?.('timeZone') ?? ['Asia/Baku', 'Europe/London', 'America/New_York']
  return Array.from(new Set(['UTC', ...list]))
}

export function TimezoneSelect({ id, value, onChange }: { id: string; value: string; onChange: (tz: string) => void }) {
  const zones = useMemo(() => allTimezones(), [])
  const options = zones.includes(value) ? zones : [value, ...zones]
  return (
    <Select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
      {options.map((z) => (
        <option key={z} value={z}>
          {z.replaceAll('_', ' ')}
        </option>
      ))}
    </Select>
  )
}

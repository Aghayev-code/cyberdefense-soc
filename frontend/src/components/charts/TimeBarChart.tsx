import { useMemo, useState } from 'react'
import { formatNumber } from '../../lib/format'
import { niceMax, useElementWidth } from './useWidth'

export interface SeriesDef {
  key: string
  label: string
  color: string
}

export interface TimeBucket {
  bucket: string // ISO start of bucket
  values: Record<string, number>
}

interface Props {
  data: TimeBucket[]
  series: SeriesDef[]
  unit: 'hour' | 'day'
  timeZone?: string
  height?: number
  ariaLabel: string
  valueLabel?: string
}

const PAD = { top: 8, right: 8, bottom: 22, left: 40 }

function fmt(iso: string, unit: 'hour' | 'day', timeZone?: string, withDate = false): string {
  const d = new Date(iso)
  const opts: Intl.DateTimeFormatOptions =
    unit === 'hour'
      ? withDate
        ? { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone }
        : { hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone }
      : { day: '2-digit', month: 'short', timeZone }
  try {
    return new Intl.DateTimeFormat('en-GB', opts).format(d)
  } catch {
    return d.toISOString().slice(0, 16)
  }
}

/** Column chart over time buckets. One series = plain columns; several = stacked with 2px gaps. */
export function TimeBarChart({ data, series, unit, timeZone, height = 180, ariaLabel, valueLabel = 'events' }: Props) {
  const [ref, width] = useElementWidth<HTMLDivElement>()
  const [hover, setHover] = useState<number | null>(null)

  const totals = useMemo(() => data.map((d) => series.reduce((s, ser) => s + (d.values[ser.key] ?? 0), 0)), [data, series])
  const max = niceMax(Math.max(0, ...totals))
  const plotW = Math.max(10, width - PAD.left - PAD.right)
  const plotH = height - PAD.top - PAD.bottom
  const band = plotW / Math.max(1, data.length)
  const barW = Math.max(1, Math.min(28, band * 0.72))
  const y = (v: number) => PAD.top + plotH - (v / max) * plotH
  const ticks = [0, max / 2, max]
  const labelEvery = Math.max(1, Math.ceil(data.length / Math.max(2, Math.floor(plotW / 70))))

  return (
    <div ref={ref} className="relative w-full select-none">
      {series.length > 1 && (
        <ul className="mb-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-fg-muted" aria-label="Legend">
          {series.map((s) => (
            <li key={s.key} className="flex items-center gap-1.5">
              <span className="size-2.5 rounded-sm" style={{ background: s.color }} aria-hidden />
              {s.label}
            </li>
          ))}
        </ul>
      )}
      <svg width={width} height={height} role="img" aria-label={ariaLabel} onMouseLeave={() => setHover(null)}>
        {ticks.map((t) => (
          <g key={t}>
            <line x1={PAD.left} x2={width - PAD.right} y1={y(t)} y2={y(t)} stroke="var(--color-grid)" strokeWidth={1} />
            <text x={PAD.left - 6} y={y(t)} dy="0.32em" textAnchor="end" className="fill-fg-subtle text-[10px]">
              {formatNumber(t % 1 === 0 ? t : Number(t.toFixed(1)))}
            </text>
          </g>
        ))}
        {data.map((d, i) => {
          const cx = PAD.left + band * i + band / 2
          let acc = 0
          const segs = series
            .map((s) => ({ s, v: d.values[s.key] ?? 0 }))
            .filter((x) => x.v > 0)
          return (
            <g key={d.bucket} opacity={hover === null || hover === i ? 1 : 0.45}>
              {segs.map(({ s, v }, j) => {
                const y0 = y(acc)
                acc += v
                const y1 = y(acc)
                const top = j === segs.length - 1
                const gap = j > 0 ? 2 : 0
                const h = Math.max(top ? 1.5 : 0.5, y0 - y1 - gap)
                return (
                  <rect
                    key={s.key}
                    x={cx - barW / 2}
                    y={y0 - gap - h}
                    width={barW}
                    height={h}
                    rx={top ? Math.min(2, barW / 2) : 0}
                    fill={s.color}
                  />
                )
              })}
              {i % labelEvery === 0 && (
                <text x={cx} y={height - 6} textAnchor="middle" className="fill-fg-subtle text-[10px]">
                  {fmt(d.bucket, unit, timeZone, unit === 'hour' && (i === 0 || fmt(d.bucket, 'day', timeZone) !== fmt(data[i - labelEvery]?.bucket ?? d.bucket, 'day', timeZone)))}
                </text>
              )}
              <rect
                x={PAD.left + band * i}
                y={PAD.top}
                width={band}
                height={plotH}
                fill="transparent"
                onMouseEnter={() => setHover(i)}
              />
            </g>
          )
        })}
        <line x1={PAD.left} x2={width - PAD.right} y1={y(0)} y2={y(0)} stroke="var(--color-line-strong)" strokeWidth={1} />
      </svg>
      {hover !== null && data[hover] && (
        <div
          role="tooltip"
          className="pointer-events-none absolute z-20 min-w-36 rounded-md border border-line-strong bg-surface-3 px-2.5 py-2 text-xs shadow-xl shadow-black/40"
          style={{
            left: Math.min(Math.max(0, PAD.left + band * hover + band / 2 - 72), width - 150),
            top: (series.length > 1 ? 24 : 0) + 4,
          }}
        >
          <p className="mb-1 font-medium text-fg">{fmt(data[hover].bucket, unit, timeZone, true)}{unit === 'hour' ? ' (1 h)' : ''}</p>
          {series.length > 1 ? (
            <>
              {series.map((s) => (
                <p key={s.key} className="flex items-center justify-between gap-4 text-fg-muted">
                  <span className="flex items-center gap-1.5">
                    <span className="size-2 rounded-sm" style={{ background: s.color }} aria-hidden />
                    {s.label}
                  </span>
                  <span className="tabular-nums text-fg">{formatNumber(data[hover]!.values[s.key] ?? 0)}</span>
                </p>
              ))}
              <p className="mt-1 flex justify-between border-t border-line pt-1 text-fg-muted">
                Total <span className="tabular-nums text-fg">{formatNumber(totals[hover])}</span>
              </p>
            </>
          ) : (
            <p className="text-fg-muted">
              <span className="tabular-nums text-fg">{formatNumber(totals[hover])}</span> {valueLabel}
            </p>
          )}
        </div>
      )}
    </div>
  )
}

export function TimeTable({ data, series, unit, timeZone }: Omit<Props, 'ariaLabel' | 'height' | 'valueLabel'>) {
  const rows = data.filter((d) => series.some((s) => (d.values[s.key] ?? 0) > 0))
  return (
    <div className="max-h-56 overflow-y-auto">
      <table className="w-full text-xs">
        <thead className="sticky top-0 bg-surface">
          <tr className="border-b border-line text-left text-fg-subtle">
            <th className="py-1.5 pr-3 font-medium">{unit === 'hour' ? 'Hour' : 'Day'}</th>
            {series.map((s) => (
              <th key={s.key} className="py-1.5 pr-3 text-right font-medium">{s.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 && (
            <tr>
              <td colSpan={series.length + 1} className="py-3 text-fg-subtle">No non-zero buckets.</td>
            </tr>
          )}
          {rows.map((d) => (
            <tr key={d.bucket} className="border-b border-line/50">
              <td className="py-1 pr-3 text-fg-muted">{fmt(d.bucket, unit, timeZone, true)}</td>
              {series.map((s) => (
                <td key={s.key} className="py-1 pr-3 text-right tabular-nums">{formatNumber(d.values[s.key] ?? 0)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

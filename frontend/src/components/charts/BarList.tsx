import { formatNumber } from '../../lib/format'

export interface BarListItem {
  key: string
  label: string
  value: number
  color?: string
  onClick?: () => void
}

/** Horizontal bars with direct labels and values (doubles as its own table view). */
export function BarList({ items, ariaLabel, total }: { items: BarListItem[]; ariaLabel: string; total?: number }) {
  const max = Math.max(1, ...items.map((i) => i.value))
  const sum = total ?? items.reduce((s, i) => s + i.value, 0)
  return (
    <ul className="space-y-2" aria-label={ariaLabel}>
      {items.map((item) => {
        const pct = sum > 0 ? (item.value / sum) * 100 : 0
        const content = (
          <>
            <div className="mb-1 flex items-baseline justify-between gap-3 text-xs">
              <span className="truncate text-fg-muted">{item.label}</span>
              <span className="shrink-0 tabular-nums text-fg">
                {formatNumber(item.value)} <span className="text-fg-subtle">· {pct.toFixed(pct < 1 && pct > 0 ? 1 : 0)}%</span>
              </span>
            </div>
            <div className="h-2 rounded-sm bg-surface-3">
              <div
                className="h-full rounded-sm"
                style={{ width: `${item.value > 0 ? Math.max(1, (item.value / max) * 100) : 0}%`, background: item.color ?? 'var(--color-series)' }}
              />
            </div>
          </>
        )
        return (
          <li key={item.key} title={`${item.label}: ${formatNumber(item.value)}`}>
            {item.onClick ? (
              <button type="button" onClick={item.onClick} className="block w-full rounded text-left hover:opacity-90">
                {content}
              </button>
            ) : (
              content
            )}
          </li>
        )
      })}
    </ul>
  )
}

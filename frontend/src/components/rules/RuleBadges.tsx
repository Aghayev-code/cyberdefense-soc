import { Badge } from '../ui/Badge'

export function SourceBadge({ source }: { source: 'native' | 'sigma' }) {
  return source === 'native' ? (
    <Badge tone="accent" className="whitespace-nowrap">Native</Badge>
  ) : (
    <Badge tone="warning" className="whitespace-nowrap">Sigma import</Badge>
  )
}

export function EnabledText({ enabled }: { enabled: boolean }) {
  return enabled ? (
    <span className="inline-flex items-center gap-1.5 text-xs text-emerald-300">
      <span className="size-1.5 rounded-full bg-emerald-400" aria-hidden /> Enabled
    </span>
  ) : (
    <span className="inline-flex items-center gap-1.5 text-xs text-fg-subtle">
      <span className="size-1.5 rounded-full bg-fg-subtle" aria-hidden /> Disabled
    </span>
  )
}

export const CONFIDENCE_LABEL = { low: 'Low', medium: 'Medium', high: 'High' } as const

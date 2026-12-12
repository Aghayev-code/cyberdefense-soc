import type { ReactNode } from 'react'
import { cn } from '../../lib/cn'

type Tone = 'neutral' | 'accent' | 'success' | 'warning' | 'danger'

const tones: Record<Tone, string> = {
  neutral: 'bg-surface-3 text-fg-muted border-line-strong',
  accent: 'bg-accent-soft text-sky-300 border-sky-900',
  success: 'bg-emerald-950/60 text-emerald-300 border-emerald-900',
  warning: 'bg-amber-950/60 text-amber-300 border-amber-900',
  danger: 'bg-rose-950/60 text-rose-300 border-rose-900',
}

export function Badge({ tone = 'neutral', children, className }: { tone?: Tone; children: ReactNode; className?: string }) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium leading-none tracking-wide',
        tones[tone],
        className,
      )}
    >
      {children}
    </span>
  )
}

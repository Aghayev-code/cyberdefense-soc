import { AlertTriangle, CheckCircle2, Info, XCircle } from 'lucide-react'
import type { ReactNode } from 'react'
import { cn } from '../../lib/cn'

type Tone = 'info' | 'success' | 'warning' | 'error'

const config = {
  info: { icon: Info, cls: 'border-sky-900 bg-sky-950/40 text-sky-200' },
  success: { icon: CheckCircle2, cls: 'border-emerald-900 bg-emerald-950/40 text-emerald-200' },
  warning: { icon: AlertTriangle, cls: 'border-amber-900 bg-amber-950/40 text-amber-200' },
  error: { icon: XCircle, cls: 'border-rose-900 bg-rose-950/40 text-rose-200' },
} as const

export function Callout({ tone = 'info', title, children, className }: { tone?: Tone; title?: string; children?: ReactNode; className?: string }) {
  const { icon: Icon, cls } = config[tone]
  return (
    <div role={tone === 'error' ? 'alert' : 'status'} className={cn('flex gap-3 rounded-md border px-3.5 py-3 text-sm', cls, className)}>
      <Icon className="mt-0.5 size-4 shrink-0" aria-hidden />
      <div className="space-y-1">
        {title && <p className="font-medium">{title}</p>}
        {children && <div className="text-[13px] leading-relaxed opacity-90">{children}</div>}
      </div>
    </div>
  )
}

import { ShieldCheck } from 'lucide-react'
import { cn } from '../../lib/cn'

export function Logo({ compact, className }: { compact?: boolean; className?: string }) {
  return (
    <div className={cn('flex items-center gap-2.5', className)}>
      <div className="flex size-8 items-center justify-center rounded-md border border-sky-900 bg-accent-soft">
        <ShieldCheck className="size-4.5 text-accent" aria-hidden />
      </div>
      {!compact && (
        <div className="leading-tight">
          <div className="text-[13px] font-semibold tracking-[0.08em] text-fg">CYBERDEFENSE</div>
          <div className="text-[10px] font-medium tracking-[0.22em] text-fg-subtle">SECURITY · SOC</div>
        </div>
      )}
    </div>
  )
}

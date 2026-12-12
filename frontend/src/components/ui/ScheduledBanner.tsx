import { CalendarClock } from 'lucide-react'

export function ScheduledBanner({ phase, label }: { phase: number; label: string }) {
  return (
    <div className="flex items-start gap-3 rounded-lg border border-dashed border-line-strong bg-surface-2/60 px-4 py-3">
      <CalendarClock className="mt-0.5 size-4 shrink-0 text-fg-subtle" aria-hidden />
      <div className="text-sm">
        <p className="font-medium text-fg">Not yet available · Scheduled for Phase {phase}</p>
        <p className="mt-0.5 text-[13px] text-fg-muted">
          {label} is not functional in the current build. This page describes what the module will do; it does not
          present any simulated security data or metrics.
        </p>
      </div>
    </div>
  )
}

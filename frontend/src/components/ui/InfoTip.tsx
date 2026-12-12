import { Info } from 'lucide-react'
import { useId, useState, type ReactNode } from 'react'

/** Accessible explanation popover (hover or focus). Used for metric definitions. */
export function InfoTip({ label, children }: { label: string; children: ReactNode }) {
  const [open, setOpen] = useState(false)
  const id = useId()
  return (
    <span className="relative inline-flex" onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
      <button
        type="button"
        aria-label={`How is ${label} calculated?`}
        aria-describedby={open ? id : undefined}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onClick={() => setOpen((o) => !o)}
        className="rounded text-fg-subtle hover:text-fg-muted"
      >
        <Info className="size-3.5" aria-hidden />
      </button>
      {open && (
        <span
          role="tooltip"
          id={id}
          className="absolute left-1/2 top-5 z-30 w-64 -translate-x-1/2 rounded-md border border-line-strong bg-surface-3 p-2.5 text-left text-xs font-normal normal-case leading-relaxed tracking-normal text-fg-muted shadow-xl shadow-black/40"
        >
          {children}
        </span>
      )}
    </span>
  )
}

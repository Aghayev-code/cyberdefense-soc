import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'

export function EmptyState({ icon: Icon, title, children }: { icon?: LucideIcon; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-6 py-8 text-center">
      {Icon && <Icon className="size-5 text-fg-subtle" aria-hidden />}
      <p className="text-sm font-medium text-fg-muted">{title}</p>
      {children && <div className="max-w-sm text-xs leading-relaxed text-fg-subtle">{children}</div>}
    </div>
  )
}

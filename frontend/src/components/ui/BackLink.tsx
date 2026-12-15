import { ArrowLeft } from 'lucide-react'
import { Link } from 'react-router-dom'

/** A clearly visible "back to parent page" button for nested pages. */
export function BackLink({ to, label }: { to: string; label: string }) {
  return (
    <Link
      to={to}
      className="mb-3 inline-flex items-center gap-1.5 rounded-md border border-line-strong bg-surface-2 px-3 py-1.5 text-sm text-fg-muted transition-colors hover:border-accent hover:text-fg"
    >
      <ArrowLeft className="size-4" aria-hidden /> {label}
    </Link>
  )
}

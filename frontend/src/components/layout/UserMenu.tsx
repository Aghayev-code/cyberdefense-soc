import { ChevronDown, LogOut, UserCircle2 } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../auth/AuthContext'
import { initials } from '../../lib/format'

export function UserMenu() {
  const { user, logout } = useAuth()
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const close = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
    }
    const esc = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false)
    document.addEventListener('mousedown', close)
    document.addEventListener('keydown', esc)
    return () => {
      document.removeEventListener('mousedown', close)
      document.removeEventListener('keydown', esc)
    }
  }, [open])

  if (!user) return null
  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-haspopup="menu"
        aria-expanded={open}
        className="flex items-center gap-2.5 rounded-md px-2 py-1 transition-colors hover:bg-surface-3"
      >
        <span className="flex size-7 items-center justify-center rounded-full bg-sky-900/60 text-[11px] font-semibold text-sky-200">
          {initials(user.full_name)}
        </span>
        <span className="hidden text-left leading-tight sm:block">
          <span className="block text-[13px] font-medium text-fg">{user.full_name}</span>
          <span className="block text-[11px] text-fg-subtle">{user.job_title}</span>
        </span>
        <ChevronDown className="size-3.5 text-fg-subtle" aria-hidden />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 z-30 mt-1.5 w-56 overflow-hidden rounded-md border border-line-strong bg-surface-2 shadow-xl shadow-black/40">
          <div className="border-b border-line px-3 py-2.5">
            <p className="text-[13px] font-medium">{user.full_name}</p>
            <p className="font-mono text-[11px] text-fg-subtle">{user.username}</p>
          </div>
          <Link
            role="menuitem"
            to="/profile"
            onClick={() => setOpen(false)}
            className="flex items-center gap-2 px-3 py-2 text-[13px] text-fg-muted hover:bg-surface-3 hover:text-fg"
          >
            <UserCircle2 className="size-4" aria-hidden /> My profile
          </Link>
          <button
            role="menuitem"
            type="button"
            onClick={() => void logout()}
            className="flex w-full items-center gap-2 px-3 py-2 text-left text-[13px] text-fg-muted hover:bg-surface-3 hover:text-fg"
          >
            <LogOut className="size-4" aria-hidden /> Sign out
          </button>
        </div>
      )}
    </div>
  )
}

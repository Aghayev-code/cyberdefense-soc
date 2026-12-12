import { FlaskConical } from 'lucide-react'
import type { ReactNode } from 'react'
import { Logo } from '../ui/Logo'

/** Full-screen layout for sign-in, password change and onboarding. */
export function AuthLayout({ children, wide, aside }: { children: ReactNode; wide?: boolean; aside?: ReactNode }) {
  return (
    <div className="flex min-h-full flex-col bg-canvas bg-[radial-gradient(ellipse_at_top,#0c2a3b55,transparent_60%)]">
      <header className="flex h-14 items-center justify-between border-b border-line px-6">
        <Logo />
        <div className="flex items-center gap-3">
          {aside}
          <span className="hidden items-center gap-1.5 text-[11px] font-medium tracking-wide text-amber-300/90 sm:inline-flex">
            <FlaskConical className="size-3.5" aria-hidden /> LAB ENVIRONMENT · SYNTHETIC DATA
          </span>
        </div>
      </header>
      <main className="flex flex-1 items-start justify-center px-4 py-10 sm:items-center">
        <div className={wide ? 'w-full max-w-4xl' : 'w-full max-w-md'}>{children}</div>
      </main>
      <footer className="px-6 py-4 text-center text-[11px] text-fg-subtle">
        CYBERDEFENSE SECURITY · Security Operations Center · Authorized personnel only. Activity on this platform is audited.
      </footer>
    </div>
  )
}

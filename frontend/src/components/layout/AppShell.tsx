import { FlaskConical, Menu, X } from 'lucide-react'
import { useState } from 'react'
import { Outlet, useLocation } from 'react-router-dom'
import { MODULES } from '../../config/navigation'
import { GuideProvider } from '../../guide/GuideContext'
import { GuidePanel, GuideToggle } from '../guide/GuidePanel'
import { Sidebar } from './Sidebar'
import { UserMenu } from './UserMenu'

function usePageTitle(): string {
  const { pathname } = useLocation()
  if (pathname.startsWith('/profile')) return 'My Profile'
  return MODULES.find((m) => (m.path === '/' ? pathname === '/' : pathname.startsWith(m.path)))?.label ?? 'SOC Console'
}

export function AppShell() {
  const [mobileOpen, setMobileOpen] = useState(false)
  const title = usePageTitle()

  return (
    <GuideProvider>
    <div className="flex h-full">
      <aside className="hidden w-60 shrink-0 border-r border-line bg-surface lg:block">
        <Sidebar />
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/60" onClick={() => setMobileOpen(false)} aria-hidden />
          <aside className="relative h-full w-64 border-r border-line bg-surface">
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              className="absolute right-2 top-3 rounded p-1.5 text-fg-muted hover:bg-surface-3"
              aria-label="Close navigation"
            >
              <X className="size-4" />
            </button>
            <Sidebar onNavigate={() => setMobileOpen(false)} />
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center gap-3 border-b border-line bg-surface/80 px-4 backdrop-blur">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            className="rounded p-1.5 text-fg-muted hover:bg-surface-3 lg:hidden"
            aria-label="Open navigation"
          >
            <Menu className="size-5" />
          </button>
          <div className="flex min-w-0 items-center gap-2 text-sm">
            <span className="hidden text-fg-subtle sm:inline">Security Operations Center</span>
            <span className="hidden text-fg-subtle sm:inline">/</span>
            <h1 className="truncate font-medium text-fg">{title}</h1>
          </div>
          <div className="ml-auto flex items-center gap-3">
            <span
              className="hidden items-center gap-1.5 rounded border border-amber-900/70 bg-amber-950/40 px-2 py-1 text-[11px] font-medium tracking-wide text-amber-300 md:inline-flex"
              title="This is an isolated training lab. All data is synthetic or authorized lab data."
            >
              <FlaskConical className="size-3.5" aria-hidden />
              LAB ENVIRONMENT · SYNTHETIC DATA
            </span>
            <GuideToggle />
            <UserMenu />
          </div>
        </header>
        <main className="flex-1 overflow-y-auto">
          <GuidePanel />
          <Outlet />
        </main>
      </div>
    </div>
    </GuideProvider>
  )
}

import { Users } from 'lucide-react'
import { NavLink } from 'react-router-dom'
import { useAuth } from '../../auth/AuthContext'
import { CURRENT_PHASE, MODULE_GROUPS, MODULES, isAvailable } from '../../config/navigation'
import { cn } from '../../lib/cn'
import { Logo } from '../ui/Logo'

export function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const { hasPermission } = useAuth()
  return (
    <nav aria-label="SOC modules" className="flex h-full flex-col">
      <div className="flex h-14 items-center border-b border-line px-4">
        <Logo />
      </div>
      <div className="flex-1 overflow-y-auto px-2.5 py-3">
        {MODULE_GROUPS.map((group) => (
          <div key={group} className="mb-4">
            <div className="px-2 pb-1.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-fg-subtle">{group}</div>
            <ul className="space-y-0.5">
              {MODULES.filter((m) => m.group === group).map((m) => {
                const Icon = m.icon
                const available = isAvailable(m)
                return (
                  <li key={m.id}>
                    <NavLink
                      to={m.path}
                      end={m.path === '/'}
                      onClick={onNavigate}
                      className={({ isActive }) =>
                        cn(
                          'group flex items-center gap-2.5 rounded-md px-2 py-1.5 text-[13px] transition-colors',
                          isActive
                            ? 'bg-surface-3 text-fg shadow-[inset_2px_0_0_var(--color-accent)]'
                            : 'text-fg-muted hover:bg-surface-2 hover:text-fg',
                        )
                      }
                    >
                      <Icon className="size-4 shrink-0 opacity-80" aria-hidden />
                      <span className="flex-1 truncate">{m.label}</span>
                      {!available && (
                        <span
                          className="rounded border border-line px-1 font-mono text-[9.5px] text-fg-subtle"
                          title={`Scheduled for Phase ${m.phase}`}
                        >
                          P{m.phase}
                        </span>
                      )}
                    </NavLink>
                  </li>
                )
              })}
            </ul>
          </div>
        ))}
        {hasPermission('users:manage') && (
          <div className="mb-4">
            <div className="px-2 pb-1.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-fg-subtle">Administration</div>
            <NavLink
              to="/admin/users"
              onClick={onNavigate}
              className={({ isActive }) =>
                cn(
                  'flex items-center gap-2.5 rounded-md px-2 py-1.5 text-[13px] transition-colors',
                  isActive
                    ? 'bg-surface-3 text-fg shadow-[inset_2px_0_0_var(--color-accent)]'
                    : 'text-fg-muted hover:bg-surface-2 hover:text-fg',
                )
              }
            >
              <Users className="size-4 shrink-0 opacity-80" aria-hidden />
              <span className="flex-1 truncate">Users</span>
            </NavLink>
          </div>
        )}
      </div>
      <div className="border-t border-line px-4 py-3 text-[11px] leading-relaxed text-fg-subtle">
        {MODULES.every(isAvailable)
          ? <>Isolated training lab · synthetic data only</>
          : <>Build phase {CURRENT_PHASE} of 8 · Modules tagged <span className="font-mono">P#</span> are scheduled for later phases.</>}
      </div>
    </nav>
  )
}

import type { ReactNode } from 'react'
import { Navigate, useLocation } from 'react-router-dom'
import { PageLoader } from '../components/ui/Spinner'
import { useAuth } from './AuthContext'

/**
 * Routing gates, applied in order:
 *   anonymous            -> /login
 *   temporary password   -> /change-password
 *   onboarding pending   -> /onboarding
 * The backend enforces the same rules; these only keep the UI consistent.
 */
type Stage = 'password' | 'onboarding' | 'app'

export function RequireStage({ stage, children }: { stage: Stage; children: ReactNode }) {
  const { status, user } = useAuth()
  const location = useLocation()

  if (status === 'loading') return <PageLoader label="Verifying session…" />
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname }} />

  const required: Stage = user.must_change_password ? 'password' : !user.onboarding_completed ? 'onboarding' : 'app'
  if (required !== stage) {
    const target = required === 'password' ? '/change-password' : required === 'onboarding' ? '/onboarding' : '/'
    return <Navigate to={target} replace />
  }
  return <>{children}</>
}

export function PublicOnly({ children }: { children: ReactNode }) {
  const { status, user } = useAuth()
  if (status === 'loading') return <PageLoader label="Verifying session…" />
  if (user) return <Navigate to="/" replace />
  return <>{children}</>
}

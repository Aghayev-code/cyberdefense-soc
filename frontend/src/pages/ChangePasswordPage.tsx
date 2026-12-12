import { KeyRound } from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { AuthLayout } from '../components/layout/AuthLayout'
import { PasswordChangeForm } from '../components/profile/PasswordChangeForm'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'

export function ChangePasswordPage() {
  const navigate = useNavigate()
  const { logout, user } = useAuth()
  return (
    <AuthLayout
      aside={
        <Button variant="ghost" size="sm" onClick={() => void logout()}>
          Sign out
        </Button>
      }
    >
      <div className="rounded-xl border border-line bg-surface p-7 shadow-2xl shadow-black/30">
        <div className="mb-5">
          <div className="mb-4 flex size-10 items-center justify-center rounded-lg border border-line-strong bg-surface-2">
            <KeyRound className="size-4.5 text-accent" aria-hidden />
          </div>
          <h1 className="text-lg font-semibold">Set your own password</h1>
          <p className="mt-1 text-sm text-fg-muted">
            Signed in as <span className="font-mono text-fg">{user?.username}</span>
          </p>
        </div>
        <Callout tone="warning" title="Temporary password in use" className="mb-5">
          Your account was issued a temporary password. Company policy requires you to replace it before accessing any
          SOC system.
        </Callout>
        <PasswordChangeForm submitLabel="Set password and continue" onChanged={() => navigate('/onboarding', { replace: true })} />
      </div>
    </AuthLayout>
  )
}

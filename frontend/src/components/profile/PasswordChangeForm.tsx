import { Check, X } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { useAuth } from '../../auth/AuthContext'
import { ApiError, api } from '../../lib/api'
import { cn } from '../../lib/cn'
import { PASSWORD_RULES, passwordMeetsPolicy } from '../../lib/password'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { Field, Input } from '../ui/Field'

export function PasswordChangeForm({ onChanged, submitLabel = 'Change password' }: { onChanged?: () => void; submitLabel?: string }) {
  const { user, setUser } = useAuth()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [success, setSuccess] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  const username = user?.username
  const mismatch = confirm.length > 0 && confirm !== next
  const canSubmit = current.length > 0 && passwordMeetsPolicy(next, username) && next === confirm && next !== current

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    setSuccess(null)
    if (!canSubmit) return
    setSubmitting(true)
    try {
      const updated = await api.changePassword(current, next)
      setCurrent('')
      setNext('')
      setConfirm('')
      setSuccess('Password changed. Other active sessions were signed out.')
      setUser(updated)
      onChanged?.()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Password change failed.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <form onSubmit={onSubmit} className="space-y-4" noValidate>
      {error && <Callout tone="error">{error}</Callout>}
      {success && <Callout tone="success">{success}</Callout>}
      <Field label="Current password" htmlFor="current-password">
        <Input id="current-password" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} maxLength={128} />
      </Field>
      <Field label="New password" htmlFor="new-password">
        <Input id="new-password" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} maxLength={128} />
      </Field>
      <ul className="grid grid-cols-1 gap-1 sm:grid-cols-2" aria-label="Password requirements">
        {PASSWORD_RULES.map((rule) => {
          const ok = next.length > 0 && rule.test(next, username)
          return (
            <li key={rule.id} className={cn('flex items-center gap-1.5 text-xs', ok ? 'text-emerald-400' : 'text-fg-subtle')}>
              {ok ? <Check className="size-3.5" aria-hidden /> : <X className="size-3.5" aria-hidden />}
              {rule.label}
            </li>
          )
        })}
        {next.length > 0 && next === current && <li className="text-xs text-rose-400">Must differ from the current password</li>}
      </ul>
      <Field label="Confirm new password" htmlFor="confirm-password" error={mismatch ? 'Passwords do not match.' : null}>
        <Input
          id="confirm-password"
          type="password"
          autoComplete="new-password"
          value={confirm}
          aria-invalid={mismatch}
          onChange={(e) => setConfirm(e.target.value)}
          maxLength={128}
        />
      </Field>
      <Button type="submit" disabled={!canSubmit} loading={submitting}>
        {submitLabel}
      </Button>
    </form>
  )
}

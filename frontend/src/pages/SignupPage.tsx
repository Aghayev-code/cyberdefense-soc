import { Check, UserPlus, X } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { AuthLayout } from '../components/layout/AuthLayout'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Field, Input } from '../components/ui/Field'
import { Spinner } from '../components/ui/Spinner'
import { ApiError, api } from '../lib/api'
import { cn } from '../lib/cn'
import { PASSWORD_RULES, passwordMeetsPolicy } from '../lib/password'

const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{2,63}$/

export function SignupPage() {
  const { refresh } = useAuth()
  const navigate = useNavigate()
  const [enabled, setEnabled] = useState<boolean | null>(null)
  const [form, setForm] = useState({ invite_code: '', full_name: '', username: '', email: '', password: '', confirm: '' })
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    let cancelled = false
    api.signupConfig().then(
      (c) => { if (!cancelled) setEnabled(c.enabled) },
      () => { if (!cancelled) setEnabled(false) },
    )
    return () => { cancelled = true }
  }, [])

  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm((f) => ({ ...f, [k]: e.target.value }))
  const username = form.username.trim().toLowerCase()
  const usernameError = username && !USERNAME_RE.test(username)
    ? '3-64 characters: lower-case letters, digits, dot, dash or underscore.'
    : null
  const mismatch = form.confirm.length > 0 && form.confirm !== form.password
  const ready = !!form.invite_code.trim() && form.full_name.trim().length >= 2 && !!username && !usernameError &&
    !!form.email.trim() && passwordMeetsPolicy(form.password, username) && form.password === form.confirm

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (!ready) return
    setSubmitting(true)
    setError(null)
    try {
      await api.signup({
        invite_code: form.invite_code.trim(),
        username,
        email: form.email.trim(),
        full_name: form.full_name.trim(),
        password: form.password,
      })
      await refresh()
      navigate('/onboarding', { replace: true })
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Sign-up failed.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AuthLayout>
      <div className="rounded-xl border border-line bg-surface p-7 shadow-2xl shadow-black/30">
        <div className="mb-6">
          <div className="mb-4 flex size-10 items-center justify-center rounded-lg border border-line-strong bg-surface-2">
            <UserPlus className="size-4.5 text-accent" aria-hidden />
          </div>
          <h1 className="text-lg font-semibold">Create your analyst account</h1>
          <p className="mt-1 text-sm text-fg-muted">
            You need the invite code from the platform administrator. New accounts join as Junior SOC Analysts.
          </p>
        </div>

        {enabled === null ? (
          <div className="flex justify-center py-6"><Spinner /></div>
        ) : !enabled ? (
          <Callout tone="info" title="Sign-up is closed">
            Accounts are created by the administrator. Ask them for access.
          </Callout>
        ) : (
          <form onSubmit={onSubmit} className="space-y-4" noValidate>
            {error && <Callout tone="error">{error}</Callout>}
            <Field label="Invite code" htmlFor="su-code">
              <Input id="su-code" autoComplete="off" spellCheck={false} maxLength={128} value={form.invite_code} onChange={set('invite_code')} />
            </Field>
            <Field label="Full name" htmlFor="su-name">
              <Input id="su-name" autoComplete="name" maxLength={120} value={form.full_name} onChange={set('full_name')} />
            </Field>
            <Field label="Username" htmlFor="su-username" error={usernameError} hint="Used to sign in, e.g. n.huseynova">
              <Input id="su-username" autoComplete="username" spellCheck={false} maxLength={64} value={form.username}
                aria-invalid={!!usernameError} onChange={set('username')} />
            </Field>
            <Field label="Email" htmlFor="su-email">
              <Input id="su-email" type="email" autoComplete="email" maxLength={254} value={form.email} onChange={set('email')} />
            </Field>
            <Field label="Password" htmlFor="su-password">
              <Input id="su-password" type="password" autoComplete="new-password" maxLength={128} value={form.password} onChange={set('password')} />
            </Field>
            <ul className="grid grid-cols-1 gap-1 sm:grid-cols-2" aria-label="Password requirements">
              {PASSWORD_RULES.map((rule) => {
                const ok = form.password.length > 0 && rule.test(form.password, username)
                return (
                  <li key={rule.id} className={cn('flex items-center gap-1.5 text-xs', ok ? 'text-emerald-400' : 'text-fg-subtle')}>
                    {ok ? <Check className="size-3.5" aria-hidden /> : <X className="size-3.5" aria-hidden />}
                    {rule.label}
                  </li>
                )
              })}
            </ul>
            <Field label="Confirm password" htmlFor="su-confirm" error={mismatch ? 'Passwords do not match.' : null}>
              <Input id="su-confirm" type="password" autoComplete="new-password" maxLength={128} value={form.confirm}
                aria-invalid={mismatch} onChange={set('confirm')} />
            </Field>
            <Button type="submit" className="w-full" loading={submitting} disabled={!ready}>
              Create account
            </Button>
          </form>
        )}
        <p className="mt-5 border-t border-line pt-4 text-center text-sm text-fg-muted">
          Already have an account? <Link to="/login" className="font-medium text-accent hover:underline">Sign in</Link>
        </p>
      </div>
    </AuthLayout>
  )
}

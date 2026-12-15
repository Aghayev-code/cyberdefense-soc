import { Lock } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { AuthLayout } from '../components/layout/AuthLayout'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Field, Input } from '../components/ui/Field'
import { ApiError, api } from '../lib/api'

export function LoginPage() {
  const { login, notice } = useAuth()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [signupOpen, setSignupOpen] = useState(false)

  useEffect(() => {
    let cancelled = false
    api.signupConfig().then(
      (c) => { if (!cancelled) setSignupOpen(c.enabled) },
      () => {},
    )
    return () => { cancelled = true }
  }, [])

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    if (!username.trim() || !password) {
      setError('Enter your username and password.')
      return
    }
    setSubmitting(true)
    try {
      await login(username.trim(), password)
      navigate('/', { replace: true })
    } catch (err) {
      setPassword('')
      setError(err instanceof ApiError ? err.message : 'Sign-in failed.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AuthLayout>
      <div className="rounded-xl border border-line bg-surface p-7 shadow-2xl shadow-black/30">
        <div className="mb-6">
          <div className="mb-4 flex size-10 items-center justify-center rounded-lg border border-line-strong bg-surface-2">
            <Lock className="size-4.5 text-accent" aria-hidden />
          </div>
          <h1 className="text-lg font-semibold">Sign in to the SOC Console</h1>
          <p className="mt-1 text-sm text-fg-muted">Use the analyst credentials provisioned by your SOC manager.</p>
        </div>

        {notice && !error && <Callout tone="info" className="mb-4">{notice}</Callout>}
        {error && <Callout tone="error" className="mb-4">{error}</Callout>}

        <form onSubmit={onSubmit} className="space-y-4" noValidate>
          <Field label="Username" htmlFor="username">
            <Input
              id="username"
              name="username"
              autoComplete="username"
              autoFocus
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              maxLength={64}
              spellCheck={false}
            />
          </Field>
          <Field label="Password" htmlFor="password">
            <Input
              id="password"
              name="password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              maxLength={128}
            />
          </Field>
          <Button type="submit" className="w-full" loading={submitting}>
            Sign in
          </Button>
        </form>
        {signupOpen && (
          <p className="mt-4 text-center text-sm text-fg-muted">
            Have an invite code?{' '}
            <Link to="/signup" className="font-medium text-accent hover:underline">Create an account</Link>
          </p>
        )}
        <p className="mt-5 border-t border-line pt-4 text-xs leading-relaxed text-fg-subtle">
          Accounts are locked temporarily after repeated failed attempts. First-time users must replace their
          temporary password before accessing the console.
        </p>
      </div>
    </AuthLayout>
  )
}

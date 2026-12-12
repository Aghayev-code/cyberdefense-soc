import { Monitor, ShieldCheck } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { useAuth } from '../auth/AuthContext'
import { PasswordChangeForm } from '../components/profile/PasswordChangeForm'
import { TimezoneSelect } from '../components/profile/TimezoneSelect'
import { Badge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Card } from '../components/ui/Card'
import { Field, Input, Select } from '../components/ui/Field'
import { Spinner } from '../components/ui/Spinner'
import { EXPERIENCE_LEVELS } from '../content/onboarding'
import { ApiError, api } from '../lib/api'
import { formatDateTime, initials, summarizeUserAgent } from '../lib/format'
import type { AuditEntry, ExperienceLevel, ExplanationLanguage, ProfileSetup, SessionInfo } from '../lib/types'

const ACTION_LABELS: Record<string, string> = {
  'auth.login': 'Sign-in',
  'auth.logout': 'Sign-out',
  'auth.account_locked': 'Account locked',
  'auth.password_change': 'Password change',
  'auth.sessions_revoked': 'Other sessions signed out',
  'profile.update': 'Profile updated',
  'onboarding.step_completed': 'Onboarding step completed',
  'onboarding.completed': 'Onboarding completed',
  'policy.lab_acknowledged': 'Lab policy acknowledged',
  'authz.permission_denied': 'Access denied',
}

export function ProfilePage() {
  const { user } = useAuth()
  const [sessions, setSessions] = useState<SessionInfo[] | null>(null)
  const [activity, setActivity] = useState<AuditEntry[] | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)

  const reload = useCallback(async () => {
    try {
      const [s, a] = await Promise.all([api.sessions(), api.activity(30)])
      setSessions(s)
      setActivity(a)
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load account data.')
    }
  }, [])

  useEffect(() => {
    void reload()
  }, [reload])

  if (!user) return null
  return (
    <div className="mx-auto max-w-6xl space-y-5 px-6 py-6">
      <div className="flex flex-col gap-4 rounded-lg border border-line bg-surface p-5 sm:flex-row sm:items-center">
        <div className="flex size-14 items-center justify-center rounded-full bg-sky-900/60 text-lg font-semibold text-sky-200">
          {initials(user.full_name)}
        </div>
        <div className="flex-1">
          <h2 className="text-lg font-semibold">{user.full_name}</h2>
          <p className="text-sm text-fg-muted">
            {user.job_title} · {user.department}
          </p>
          <div className="mt-2 flex flex-wrap gap-1.5">
            <Badge tone="accent">{user.role_label}</Badge>
            <Badge>
              <span className="font-mono">{user.public_id}</span>
            </Badge>
          </div>
        </div>
        <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-xs">
          <dt className="text-fg-subtle">Username</dt>
          <dd className="font-mono">{user.username}</dd>
          <dt className="text-fg-subtle">Email</dt>
          <dd className="font-mono">{user.email}</dd>
          <dt className="text-fg-subtle">Mentor</dt>
          <dd>{user.mentor?.full_name ?? '—'}</dd>
          <dt className="text-fg-subtle">Member since</dt>
          <dd>{formatDateTime(user.created_at, user.timezone)}</dd>
        </dl>
      </div>

      {loadError && <Callout tone="error">{loadError}</Callout>}

      <div className="grid gap-5 lg:grid-cols-2">
        <PreferencesCard onSaved={reload} />
        <Card title="Password" description={`Last changed: ${formatDateTime(user.password_changed_at, user.timezone)}`}>
          <PasswordChangeForm onChanged={reload} />
        </Card>
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <SessionsCard sessions={sessions} onChanged={reload} timezone={user.timezone} />
        <Card title="Access permissions" description="Granted by your role. Managed by the SOC manager.">
          <div className="flex flex-wrap gap-1.5">
            {user.permissions.map((p) => (
              <span key={p} className="rounded border border-line bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-fg-muted">
                {p}
              </span>
            ))}
          </div>
          <div className="mt-4 flex items-start gap-2 border-t border-line pt-3 text-xs text-fg-subtle">
            <ShieldCheck className="size-4 shrink-0" aria-hidden />
            Lab policy acknowledged {formatDateTime(user.lab_policy_acknowledged_at, user.timezone)} · Onboarding
            completed {formatDateTime(user.onboarding_completed_at, user.timezone)}
          </div>
        </Card>
      </div>

      <Card title="Account activity" description="Your recent security-relevant actions from the platform audit trail." bodyClassName="p-0">
        {activity === null ? (
          <div className="flex justify-center p-6">
            <Spinner />
          </div>
        ) : activity.length === 0 ? (
          <p className="p-5 text-sm text-fg-muted">No recorded activity.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
                  <th className="px-5 py-2 font-medium">Time</th>
                  <th className="px-3 py-2 font-medium">Action</th>
                  <th className="px-3 py-2 font-medium">Outcome</th>
                  <th className="px-3 py-2 font-medium">Source IP</th>
                  <th className="px-5 py-2 font-medium">Audit ID</th>
                </tr>
              </thead>
              <tbody>
                {activity.map((a) => (
                  <tr key={a.public_id} className="border-b border-line/60 last:border-0">
                    <td className="whitespace-nowrap px-5 py-2 text-fg-muted">{formatDateTime(a.occurred_at, user.timezone)}</td>
                    <td className="px-3 py-2">{ACTION_LABELS[a.action] ?? a.action}</td>
                    <td className="px-3 py-2">
                      <Badge tone={a.outcome === 'success' ? 'success' : 'danger'}>{a.outcome}</Badge>
                    </td>
                    <td className="px-3 py-2 font-mono text-xs text-fg-muted">{a.ip_address ?? '—'}</td>
                    <td className="px-5 py-2 font-mono text-xs text-fg-subtle">{a.public_id}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

function PreferencesCard({ onSaved }: { onSaved: () => void }) {
  const { user, setUser } = useAuth()
  const initial = (): ProfileSetup => ({
    full_name: user!.full_name,
    timezone: user!.timezone,
    explanation_language: user!.explanation_language,
    experience_level: user!.experience_level ?? 'security_student',
  })
  const [form, setForm] = useState<ProfileSetup>(initial)
  const [saving, setSaving] = useState(false)
  const [message, setMessage] = useState<{ tone: 'success' | 'error'; text: string } | null>(null)

  const changes = Object.fromEntries(
    Object.entries(form).filter(([k, v]) => {
      const current = (user as unknown as Record<string, unknown>)[k]
      return k === 'full_name' ? (v as string).trim() !== current : v !== current
    }),
  ) as Partial<ProfileSetup>
  const dirty = Object.keys(changes).length > 0

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (!dirty) return
    setSaving(true)
    setMessage(null)
    try {
      const updated = await api.updateProfile(changes)
      setUser(updated)
      setForm({
        full_name: updated.full_name,
        timezone: updated.timezone,
        explanation_language: updated.explanation_language,
        experience_level: updated.experience_level ?? 'security_student',
      })
      setMessage({ tone: 'success', text: 'Profile saved.' })
      onSaved()
    } catch (err) {
      setMessage({ tone: 'error', text: err instanceof ApiError ? err.message : 'Could not save profile.' })
    } finally {
      setSaving(false)
    }
  }

  return (
    <Card title="Profile and preferences" description="Role, title and email are provisioned by the SOC and cannot be changed here.">
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        {message && <Callout tone={message.tone}>{message.text}</Callout>}
        <Field label="Full name" htmlFor="pf-name">
          <Input id="pf-name" value={form.full_name} maxLength={120} onChange={(e) => setForm({ ...form, full_name: e.target.value })} />
        </Field>
        <Field label="Timezone" htmlFor="pf-tz">
          <TimezoneSelect id="pf-tz" value={form.timezone} onChange={(tz) => setForm({ ...form, timezone: tz })} />
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Mentor explanation language" htmlFor="pf-lang">
            <Select
              id="pf-lang"
              value={form.explanation_language}
              onChange={(e) => setForm({ ...form, explanation_language: e.target.value as ExplanationLanguage })}
            >
              <option value="az">Azərbaycanca</option>
              <option value="en">English</option>
            </Select>
          </Field>
          <Field label="Background" htmlFor="pf-exp">
            <Select
              id="pf-exp"
              value={form.experience_level}
              onChange={(e) => setForm({ ...form, experience_level: e.target.value as ExperienceLevel })}
            >
              {EXPERIENCE_LEVELS.map((l) => (
                <option key={l.value} value={l.value}>
                  {l.label}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <div className="flex gap-2">
          <Button type="submit" disabled={!dirty} loading={saving}>
            Save changes
          </Button>
          <Button type="button" variant="ghost" disabled={!dirty || saving} onClick={() => setForm(initial())}>
            Discard
          </Button>
        </div>
      </form>
    </Card>
  )
}

function SessionsCard({ sessions, onChanged, timezone }: { sessions: SessionInfo[] | null; onChanged: () => void; timezone: string }) {
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const others = sessions?.filter((s) => !s.current).length ?? 0

  async function revoke() {
    setBusy(true)
    try {
      const r = await api.revokeOtherSessions()
      setMessage(r.message)
      onChanged()
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'Failed to sign out other sessions.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card
      title="Active sessions"
      description="Sessions expire after one shift (8h) or 60 minutes of inactivity."
      actions={
        <Button size="sm" variant="secondary" onClick={() => void revoke()} disabled={others === 0} loading={busy}>
          Sign out other sessions
        </Button>
      }
    >
      {message && <Callout tone="info" className="mb-3">{message}</Callout>}
      {sessions === null ? (
        <Spinner />
      ) : (
        <ul className="divide-y divide-line">
          {sessions.map((s) => (
            <li key={s.id} className="flex items-start gap-3 py-2.5 first:pt-0 last:pb-0">
              <Monitor className="mt-0.5 size-4 text-fg-subtle" aria-hidden />
              <div className="flex-1 text-sm">
                <p className="flex items-center gap-2">
                  {summarizeUserAgent(s.user_agent)}
                  {s.current && <Badge tone="success">This session</Badge>}
                </p>
                <p className="text-xs text-fg-subtle">
                  <span className="font-mono">{s.ip_address ?? 'unknown IP'}</span> · started{' '}
                  {formatDateTime(s.created_at, timezone)} · expires {formatDateTime(s.expires_at, timezone)}
                </p>
              </div>
            </li>
          ))}
        </ul>
      )}
    </Card>
  )
}

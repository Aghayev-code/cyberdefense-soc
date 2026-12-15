import { Check, Copy, KeyRound, Lock, LockOpen, Power, UserPlus } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { useAuth } from '../auth/AuthContext'
import { Badge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Card } from '../components/ui/Card'
import { Field, Input, Select } from '../components/ui/Field'
import { Modal } from '../components/ui/Modal'
import { Spinner } from '../components/ui/Spinner'
import { ApiError, api } from '../lib/api'
import { cn } from '../lib/cn'
import { formatDateTime } from '../lib/format'
import type { AdminUser, TemporaryPasswordResult, UserRole } from '../lib/types'

const ROLES: { value: UserRole; label: string }[] = [
  { value: 'trainee_analyst', label: 'Trainee (self sign-up, no log upload)' },
  { value: 'junior_analyst', label: 'Junior SOC Analyst (Tier 1)' },
  { value: 'senior_analyst', label: 'Senior SOC Analyst (Tier 2)' },
  { value: 'soc_manager', label: 'SOC Manager' },
  { value: 'admin', label: 'Platform Administrator' },
]

// Short labels for the per-row role selector, where long labels are cut off.
const ROLE_SHORT: Record<UserRole, string> = {
  trainee_analyst: 'Trainee',
  junior_analyst: 'Junior (Tier 1)',
  senior_analyst: 'Senior (Tier 2)',
  soc_manager: 'SOC Manager',
  admin: 'Administrator',
}

const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{2,63}$/
const EMPTY_FORM = { username: '', email: '', full_name: '', job_title: '', role: 'junior_analyst' as UserRole }

function errorMessage(err: unknown, fallback: string): string {
  if (err instanceof ApiError) return err.message || fallback
  return err instanceof Error ? err.message : fallback
}

export function UsersPage() {
  const { user: me, hasPermission } = useAuth()
  const [users, setUsers] = useState<AdminUser[] | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [issued, setIssued] = useState<{ result: TemporaryPasswordResult; kind: 'created' | 'reset' } | null>(null)
  const [confirm, setConfirm] = useState<{ user: AdminUser; action: 'reset' | 'deactivate' } | null>(null)

  const canManage = hasPermission('users:manage')
  useEffect(() => {
    if (!canManage) return
    let cancelled = false
    api.users().then(
      (list) => { if (!cancelled) setUsers(list) },
      (err: unknown) => { if (!cancelled) setLoadError(errorMessage(err, 'Failed to load users.')) },
    )
    return () => { cancelled = true }
  }, [canManage])

  if (!me) return null
  if (!canManage) {
    return (
      <div className="mx-auto max-w-3xl px-6 py-10">
        <Callout tone="warning" title="Administrators only">
          User accounts are managed by the platform administrator.
        </Callout>
      </div>
    )
  }

  const replace = (u: AdminUser) => setUsers((list) => list?.map((x) => (x.public_id === u.public_id ? u : x)) ?? list)

  async function run(id: string, fn: () => Promise<void>) {
    setBusy(id)
    setActionError(null)
    try {
      await fn()
    } catch (err) {
      setActionError(errorMessage(err, 'The action failed.'))
    } finally {
      setBusy(null)
    }
  }

  const onConfirm = () => {
    if (!confirm) return
    const { user, action } = confirm
    setConfirm(null)
    void run(user.public_id, async () => {
      if (action === 'reset') {
        const result = await api.resetUserPassword(user.public_id)
        replace(result.user)
        setIssued({ result, kind: 'reset' })
      } else {
        replace(await api.setUserActive(user.public_id, false))
      }
    })
  }

  return (
    <div className="mx-auto max-w-6xl space-y-5 px-6 py-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold">Users</h1>
          <p className="text-sm text-fg-muted">
            Create accounts and help people who are locked out. New users get a one-time temporary password and must
            choose their own at first sign-in.
          </p>
        </div>
        <Button onClick={() => setCreateOpen(true)}>
          <UserPlus className="size-4" aria-hidden /> New user
        </Button>
      </div>

      {loadError && <Callout tone="error" title="Could not load users">{loadError}</Callout>}
      {actionError && <Callout tone="error">{actionError}</Callout>}

      <Card title="Accounts" description="System accounts (such as the mentor persona) are not listed." bodyClassName="p-0">
        {users === null && !loadError ? (
          <div className="flex justify-center py-10"><Spinner /></div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm max-md:block">
              <thead className="max-md:hidden border-b border-line text-[11px] uppercase tracking-wider text-fg-subtle">
                <tr>
                  <th className="px-4 py-2.5 font-medium">User</th>
                  <th className="px-4 py-2.5 font-medium">Role</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 font-medium">Last sign-in</th>
                  <th className="px-4 py-2.5 font-medium">Sessions</th>
                  <th className="px-4 py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line max-md:block">
                {users?.map((u) => (
                  <tr key={u.public_id} className={cn('max-md:block max-md:py-2', !u.is_active && 'opacity-60')}>
                    <td data-label="User" className="max-md:block max-md:py-1.5 px-4 py-3">
                      <div className="font-medium">
                        {u.full_name} {u.is_you && <Badge tone="accent" className="ml-1">You</Badge>}
                        {u.is_owner && <Badge tone="warning" className="ml-1">Owner</Badge>}
                      </div>
                      <div className="font-mono text-xs text-fg-muted">{u.username} · {u.email}</div>
                    </td>
                    <td data-label="Role" className="max-md:block max-md:py-1.5 max-md:before:mb-0.5 max-md:before:block max-md:before:text-[10px] max-md:before:uppercase max-md:before:tracking-wider max-md:before:text-fg-subtle max-md:before:content-[attr(data-label)] px-4 py-3">
                      {u.is_you || u.is_owner ? (
                        <div>{u.role_label}</div>
                      ) : (
                        <Select aria-label={`Role of ${u.username}`} className="h-8 min-w-44 text-xs" value={u.role}
                          disabled={!!busy}
                          onChange={(e) => {
                            const role = e.target.value as UserRole
                            void run(u.public_id, async () => replace(await api.setUserRole(u.public_id, role)))
                          }}>
                          {ROLES.map((r) => <option key={r.value} value={r.value}>{ROLE_SHORT[r.value]}</option>)}
                        </Select>
                      )}
                      <div className="mt-1 text-xs text-fg-subtle">
                        {u.job_title} · {u.workspace === 'team' ? 'Team workspace' : 'Personal workspace'}
                      </div>
                    </td>
                    <td data-label="Status" className="max-md:block max-md:py-1.5 max-md:before:mb-0.5 max-md:before:block max-md:before:text-[10px] max-md:before:uppercase max-md:before:tracking-wider max-md:before:text-fg-subtle max-md:before:content-[attr(data-label)] px-4 py-3">
                      <div className="flex flex-wrap gap-1 [&>span]:whitespace-nowrap">
                        {!u.is_active && <Badge tone="danger">Deactivated</Badge>}
                        {u.locked && <Badge tone="danger">Locked</Badge>}
                        {u.must_change_password && <Badge tone="warning">Must change password</Badge>}
                        {u.is_active && !u.locked && !u.must_change_password && <Badge tone="success">Active</Badge>}
                        {!u.onboarding_completed && <Badge>Onboarding pending</Badge>}
                      </div>
                      {u.failed_login_attempts > 0 && (
                        <div className="mt-1 text-xs text-fg-subtle">{u.failed_login_attempts} failed sign-in attempt(s)</div>
                      )}
                    </td>
                    <td data-label="Last sign-in" className="max-md:block max-md:py-1.5 max-md:before:mb-0.5 max-md:before:block max-md:before:text-[10px] max-md:before:uppercase max-md:before:tracking-wider max-md:before:text-fg-subtle max-md:before:content-[attr(data-label)] px-4 py-3 text-xs text-fg-muted">
                      {u.last_login_at ? formatDateTime(u.last_login_at, me.timezone) : 'Never'}
                    </td>
                    <td data-label="Sessions" className="max-md:block max-md:py-1.5 max-md:before:mb-0.5 max-md:before:block max-md:before:text-[10px] max-md:before:uppercase max-md:before:tracking-wider max-md:before:text-fg-subtle max-md:before:content-[attr(data-label)] px-4 py-3 font-mono text-xs">{u.active_sessions}</td>
                    <td data-label="Actions" className="max-md:block max-md:py-1.5 px-4 py-3">
                      <div className="flex flex-wrap justify-end gap-1.5 max-md:justify-start">
                        {busy === u.public_id && <Spinner />}
                        {u.locked && (
                          <Button size="sm" variant="secondary" disabled={!!busy}
                            onClick={() => void run(u.public_id, async () => replace(await api.unlockUser(u.public_id)))}>
                            <LockOpen className="size-3.5" aria-hidden /> Unlock
                          </Button>
                        )}
                        {u.is_owner && !u.is_you && (
                          <span className="text-xs text-fg-subtle">Protected account</span>
                        )}
                        {!u.is_you && !u.is_owner && (
                          <>
                            <Button size="sm" variant="secondary" disabled={!!busy || !u.is_active}
                              onClick={() => setConfirm({ user: u, action: 'reset' })}>
                              <KeyRound className="size-3.5" aria-hidden /> Reset password
                            </Button>
                            {u.is_active ? (
                              <Button size="sm" variant="ghost" disabled={!!busy}
                                onClick={() => setConfirm({ user: u, action: 'deactivate' })}>
                                <Power className="size-3.5" aria-hidden /> Deactivate
                              </Button>
                            ) : (
                              <Button size="sm" variant="ghost" disabled={!!busy}
                                onClick={() => void run(u.public_id, async () => replace(await api.setUserActive(u.public_id, true)))}>
                                <Power className="size-3.5" aria-hidden /> Activate
                              </Button>
                            )}
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {createOpen && <CreateUserModal
        open
        onClose={() => setCreateOpen(false)}
        onCreated={(result) => {
          setCreateOpen(false)
          setUsers((list) => [...(list ?? []), result.user])
          setIssued({ result, kind: 'created' })
        }}
      />}

      <Modal open={!!confirm} onClose={() => setConfirm(null)}
        title={confirm?.action === 'reset' ? 'Reset password' : 'Deactivate account'}>
        {confirm && (
          <div className="space-y-4 text-sm">
            <p className="text-fg-muted">
              {confirm.action === 'reset'
                ? <>A new temporary password will be issued for <b className="text-fg">{confirm.user.username}</b>. Their current password stops working and they are signed out everywhere.</>
                : <><b className="text-fg">{confirm.user.username}</b> will be signed out everywhere and will not be able to sign in until the account is activated again. Their work is kept.</>}
            </p>
            <div className="flex justify-end gap-2">
              <Button variant="ghost" onClick={() => setConfirm(null)}>Cancel</Button>
              <Button variant={confirm.action === 'reset' ? 'primary' : 'danger'} onClick={onConfirm}>
                {confirm.action === 'reset' ? 'Reset password' : 'Deactivate'}
              </Button>
            </div>
          </div>
        )}
      </Modal>

      <TemporaryPasswordModal key={issued?.result.temporary_password ?? 'none'} issued={issued} onClose={() => setIssued(null)} />
    </div>
  )
}

function CreateUserModal({ open, onClose, onCreated }: {
  open: boolean
  onClose: () => void
  onCreated: (r: TemporaryPasswordResult) => void
}) {
  const [form, setForm] = useState(EMPTY_FORM)
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  const set = (k: keyof typeof EMPTY_FORM) => (e: { target: { value: string } }) => setForm((f) => ({ ...f, [k]: e.target.value }))
  const username = form.username.trim().toLowerCase()
  const usernameError = username && !USERNAME_RE.test(username)
    ? '3-64 characters: lower-case letters, digits, dot, dash or underscore.'
    : null

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (usernameError) return
    setSaving(true)
    setError(null)
    try {
      onCreated(await api.createUser({
        username,
        email: form.email.trim(),
        full_name: form.full_name.trim(),
        job_title: form.job_title.trim() || undefined,
        role: form.role,
      }))
    } catch (err) {
      setError(errorMessage(err, 'Could not create the user.'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal open={open} onClose={onClose} title="New user">
      <form onSubmit={submit} className="space-y-3.5">
        <Field label="Full name" htmlFor="nu-name">
          <Input id="nu-name" required minLength={2} maxLength={120} value={form.full_name} onChange={set('full_name')} />
        </Field>
        <Field label="Username" htmlFor="nu-username" error={usernameError} hint="Used to sign in, e.g. n.huseynova">
          <Input id="nu-username" required autoComplete="off" maxLength={64} value={form.username}
            aria-invalid={!!usernameError} onChange={set('username')} />
        </Field>
        <Field label="Email" htmlFor="nu-email">
          <Input id="nu-email" type="email" required maxLength={254} value={form.email} onChange={set('email')} />
        </Field>
        <Field label="Role" htmlFor="nu-role" hint="Junior analysts are paired with mentor Michael Carter.">
          <Select id="nu-role" value={form.role} onChange={set('role')}>
            {ROLES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
          </Select>
        </Field>
        <Field label="Job title (optional)" htmlFor="nu-title" hint="Defaults to the role's title.">
          <Input id="nu-title" maxLength={120} value={form.job_title} onChange={set('job_title')} />
        </Field>
        {error && <Callout tone="error">{error}</Callout>}
        <div className="flex justify-end gap-2 pt-1">
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={saving}>Create user</Button>
        </div>
      </form>
    </Modal>
  )
}

function TemporaryPasswordModal({ issued, onClose }: {
  issued: { result: TemporaryPasswordResult; kind: 'created' | 'reset' } | null
  onClose: () => void
}) {
  const [copied, setCopied] = useState<'ok' | 'failed' | null>(null)
  if (!issued) return null
  const { user, temporary_password } = issued.result

  async function copy() {
    try {
      await navigator.clipboard.writeText(temporary_password)
      setCopied('ok')
    } catch {
      setCopied('failed')
    }
  }

  return (
    <Modal open onClose={onClose} title={issued.kind === 'created' ? 'User created' : 'Password reset'}>
      <div className="space-y-4 text-sm">
        <p className="text-fg-muted">
          Give these sign-in details to <b className="text-fg">{user.full_name}</b> privately. They must choose a new
          password at first sign-in.
        </p>
        <dl className="grid grid-cols-[auto_1fr] items-center gap-x-4 gap-y-2 rounded-md border border-line bg-surface-2 p-3">
          <dt className="text-xs text-fg-subtle">Username</dt>
          <dd className="font-mono">{user.username}</dd>
          <dt className="text-xs text-fg-subtle">Temporary password</dt>
          <dd className="flex items-center gap-2">
            <code data-testid="temp-password" className="select-all break-all font-mono text-fg">{temporary_password}</code>
            <Button size="sm" variant="secondary" onClick={() => void copy()} aria-label="Copy temporary password">
              {copied === 'ok' ? <Check className="size-3.5" aria-hidden /> : <Copy className="size-3.5" aria-hidden />}
              {copied === 'ok' ? 'Copied' : 'Copy'}
            </Button>
          </dd>
        </dl>
        {copied === 'failed' && <p className="text-xs text-amber-300">Copy is blocked by the browser. Select the password and copy it manually.</p>}
        <Callout tone="warning" title="Shown only once">
          <span className="inline-flex items-center gap-1"><Lock className="size-3.5" aria-hidden />
            The password is not stored in readable form and cannot be shown again. If it is lost, reset it.</span>
        </Callout>
        <div className="flex justify-end">
          <Button onClick={onClose}>Done</Button>
        </div>
      </div>
    </Modal>
  )
}

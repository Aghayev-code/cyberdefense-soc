import { ArrowLeft, ArrowRight, Building2, Check, CheckCircle2, Circle, Mail } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { useNavigate } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { AuthLayout } from '../components/layout/AuthLayout'
import { TimezoneSelect } from '../components/profile/TimezoneSelect'
import { Badge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Field, Input, Select } from '../components/ui/Field'
import { MentorNote } from '../components/ui/MentorNote'
import { PageLoader } from '../components/ui/Spinner'
import { WORKFLOW_STAGES } from '../config/navigation'
import {
  EXPERIENCE_LEVELS,
  LAB_POLICY_RULES,
  MENTOR_POLICY,
  MENTOR_PROFILE_SETUP,
  MENTOR_ROLE,
  MENTOR_WELCOME,
  MENTOR_WORKFLOW,
  NOT_YOUR_ROLE,
  RESPONSIBILITIES,
  WORKFLOW_DETAILS,
} from '../content/onboarding'
import { ApiError, api } from '../lib/api'
import { cn } from '../lib/cn'
import { browserTimezone } from '../lib/timezone'
import type { ExperienceLevel, ExplanationLanguage, OnboardingState, OrganizationInfo, ProfileSetup } from '../lib/types'

const FINAL = '__finish__'

export function OnboardingPage() {
  const { user, setUser, logout } = useAuth()
  const navigate = useNavigate()
  const [state, setState] = useState<OnboardingState | null>(null)
  const [org, setOrg] = useState<OrganizationInfo | null>(null)
  const [active, setActive] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  // Step-specific form state
  const [policyAck, setPolicyAck] = useState(false)
  const [profile, setProfile] = useState<ProfileSetup>({
    full_name: user?.full_name ?? '',
    timezone: user?.timezone && user.timezone !== 'UTC' ? user.timezone : browserTimezone(),
    explanation_language: user?.explanation_language ?? 'az',
    experience_level: user?.experience_level ?? 'security_student',
  })

  useEffect(() => {
    let cancelled = false
    Promise.all([api.onboarding(), api.organization()])
      .then(([s, o]) => {
        if (cancelled) return
        setState(s)
        setOrg(o)
        setActive(s.next_step ?? FINAL)
        setPolicyAck(s.steps.find((st) => st.key === 'lab_policy')?.completed ?? false)
      })
      .catch((err) => !cancelled && setError(err instanceof Error ? err.message : 'Failed to load onboarding.'))
    return () => {
      cancelled = true
    }
  }, [])

  const lang: ExplanationLanguage = profile.explanation_language

  const completeStep = useCallback(
    async (key: string, body: Parameters<typeof api.completeStep>[1] = {}) => {
      setBusy(true)
      setError(null)
      try {
        const s = await api.completeStep(key, body)
        setState(s)
        if (key === 'profile_setup') setUser(await api.me())
        const idx = s.steps.findIndex((st) => st.key === key)
        setActive(s.steps[idx + 1]?.key ?? FINAL)
      } catch (err) {
        setError(err instanceof ApiError ? err.message : 'Could not save progress.')
      } finally {
        setBusy(false)
      }
    },
    [setUser],
  )

  async function finish() {
    setBusy(true)
    setError(null)
    try {
      await api.finishOnboarding()
      setUser(await api.me())
      navigate('/', { replace: true })
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not complete onboarding.')
      setBusy(false)
    }
  }

  if (!state || !active) {
    return (
      <AuthLayout wide>
        {error ? <Callout tone="error">{error}</Callout> : <PageLoader label="Preparing your onboarding…" />}
      </AuthLayout>
    )
  }

  const steps = state.steps
  const activeIndex = active === FINAL ? steps.length : steps.findIndex((s) => s.key === active)
  const completedCount = steps.filter((s) => s.completed).length
  const canOpen = (i: number) => i === 0 || steps[i - 1]!.completed
  const goBack = () => activeIndex > 0 && setActive(steps[activeIndex - 1]!.key)

  const nav = (next: ReactNode) => (
    <div className="mt-8 flex items-center justify-between border-t border-line pt-5">
      <Button variant="ghost" type="button" onClick={goBack} disabled={activeIndex === 0 || busy}>
        <ArrowLeft className="size-4" aria-hidden /> Back
      </Button>
      {next}
    </div>
  )
  const continueBtn = (onClick?: () => void, disabled = false, type: 'button' | 'submit' = 'button') => (
    <Button type={type} onClick={onClick} disabled={disabled} loading={busy}>
      Continue <ArrowRight className="size-4" aria-hidden />
    </Button>
  )

  let body: ReactNode
  switch (active) {
    case 'welcome':
      body = (
        <>
          <StepHeader eyebrow="Day 1 · Orientation" title={`Welcome to ${org?.company.name ?? 'CYBERDEFENSE SECURITY'}`} />
          <p className="text-sm leading-relaxed text-fg-muted">
            You are joining the {org?.company.unit ?? 'Security Operations Center'} as a{' '}
            <span className="text-fg">Junior SOC Analyst (Tier 1)</span>. The SOC monitors client and internal
            environments around the clock, detects suspicious activity, investigates it and coordinates the response.
          </p>
          <dl className="mt-5 grid gap-3 sm:grid-cols-3">
            <Fact label="Operating model" value={org?.company.soc_model ?? '—'} />
            <Fact label="Your position" value={user?.role_label ?? '—'} />
            <Fact label="Reporting to" value={org?.mentor ? `${org.mentor.full_name}, ${org.mentor.job_title}` : '—'} />
          </dl>
          <Callout tone="info" title="What happens in onboarding" className="mt-5">
            Six short steps: meet your mentor, understand your role and the SOC workflow, accept the lab policy and
            set up your profile. Your progress is saved after each step.
          </Callout>
          {nav(continueBtn(() => completeStep('welcome')))}
        </>
      )
      break
    case 'meet_mentor':
      body = (
        <>
          <StepHeader eyebrow="Your mentor" title="Meet Michael Carter" />
          {org?.mentor && (
            <div className="flex flex-col gap-4 rounded-lg border border-line bg-surface-2 p-4 sm:flex-row">
              <div className="flex size-14 shrink-0 items-center justify-center rounded-full bg-indigo-900/70 text-lg font-semibold text-indigo-200">
                MC
              </div>
              <div className="space-y-2">
                <div>
                  <p className="font-medium">{org.mentor.full_name}</p>
                  <p className="text-sm text-fg-muted">
                    {org.mentor.job_title} · {org.mentor.years_experience} years in security operations
                  </p>
                </div>
                <p className="text-sm text-fg-muted">{org.mentor.bio}</p>
                <div className="flex flex-wrap gap-1.5">
                  {org.mentor.specialties.map((s) => (
                    <Badge key={s}>{s}</Badge>
                  ))}
                </div>
                <p className="flex items-center gap-1.5 font-mono text-xs text-fg-subtle">
                  <Mail className="size-3.5" aria-hidden /> {org.mentor.email}
                </p>
              </div>
            </div>
          )}
          <MentorNote className="mt-4" defaultLanguage={lang} en={MENTOR_WELCOME.en} az={MENTOR_WELCOME.az} />
          {nav(continueBtn(() => completeStep('meet_mentor')))}
        </>
      )
      break
    case 'role_responsibilities':
      body = (
        <>
          <StepHeader eyebrow="Your role" title="What a Tier 1 SOC Analyst does" />
          <ul className="grid gap-2.5 sm:grid-cols-2">
            {RESPONSIBILITIES.map((r) => (
              <li key={r.title} className="rounded-md border border-line bg-surface-2 p-3">
                <p className="flex items-center gap-2 text-sm font-medium">
                  <Check className="size-4 text-emerald-400" aria-hidden /> {r.title}
                </p>
                <p className="mt-1 text-xs leading-relaxed text-fg-muted">{r.text}</p>
              </li>
            ))}
          </ul>
          <div className="mt-4 rounded-md border border-line p-3">
            <p className="text-xs font-semibold uppercase tracking-wider text-fg-subtle">Outside your authority</p>
            <ul className="mt-2 space-y-1 text-sm text-fg-muted">
              {NOT_YOUR_ROLE.map((t) => (
                <li key={t}>— {t}</li>
              ))}
            </ul>
          </div>
          <MentorNote className="mt-4" defaultLanguage={lang} en={MENTOR_ROLE.en} az={MENTOR_ROLE.az} />
          {nav(continueBtn(() => completeStep('role_responsibilities')))}
        </>
      )
      break
    case 'soc_workflow':
      body = (
        <>
          <StepHeader eyebrow="How work flows" title="The SOC workflow" />
          <ol className="mb-5 flex flex-wrap items-center gap-1.5" aria-label="SOC workflow stages">
            {WORKFLOW_STAGES.map((s, i) => (
              <li key={s} className="flex items-center gap-1.5">
                <span className="rounded border border-line-strong bg-surface-2 px-2 py-1 text-xs font-medium">{s}</span>
                {i < WORKFLOW_STAGES.length - 1 && <ArrowRight className="size-3.5 text-fg-subtle" aria-hidden />}
              </li>
            ))}
          </ol>
          <dl className="divide-y divide-line rounded-md border border-line">
            {WORKFLOW_DETAILS.map((d, i) => (
              <div key={d.stage} className="grid grid-cols-[2rem_9rem_1fr] gap-2 px-3 py-2 text-sm">
                <span className="font-mono text-xs text-fg-subtle">{String(i + 1).padStart(2, '0')}</span>
                <dt className="font-medium">{d.stage}</dt>
                <dd className="text-fg-muted">{d.text}</dd>
              </div>
            ))}
          </dl>
          <MentorNote className="mt-4" defaultLanguage={lang} en={MENTOR_WORKFLOW.en} az={MENTOR_WORKFLOW.az} />
          {nav(continueBtn(() => completeStep('soc_workflow')))}
        </>
      )
      break
    case 'lab_policy': {
      const alreadyAck = steps.find((s) => s.key === 'lab_policy')?.completed
      body = (
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            void completeStep('lab_policy', { acknowledge_policy: policyAck })
          }}
        >
          <StepHeader eyebrow="Acceptable use" title="Lab environment policy" />
          <ul className="space-y-2">
            {LAB_POLICY_RULES.map((r, i) => (
              <li key={r} className="flex gap-3 rounded-md border border-line bg-surface-2 px-3 py-2.5 text-sm text-fg-muted">
                <span className="font-mono text-xs text-fg-subtle">{i + 1}.</span>
                {r}
              </li>
            ))}
          </ul>
          <label className="mt-4 flex cursor-pointer items-start gap-3 rounded-md border border-line-strong p-3 text-sm">
            <input
              type="checkbox"
              className="mt-0.5 size-4 accent-sky-500"
              checked={policyAck}
              disabled={alreadyAck}
              onChange={(e) => setPolicyAck(e.target.checked)}
            />
            <span>
              I have read and accept the lab environment policy. I understand that this platform is for defensive
              training with synthetic data only.
            </span>
          </label>
          <MentorNote className="mt-4" defaultLanguage={lang} en={MENTOR_POLICY.en} az={MENTOR_POLICY.az} />
          {nav(continueBtn(undefined, !policyAck, 'submit'))}
        </form>
      )
      break
    }
    case 'profile_setup':
      body = (
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            void completeStep('profile_setup', { profile })
          }}
        >
          <StepHeader eyebrow="Analyst profile" title="Set up your profile" />
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Full name" htmlFor="ob-name" hint="Shown on investigations, evidence and reports.">
              <Input
                id="ob-name"
                value={profile.full_name}
                maxLength={120}
                onChange={(e) => setProfile({ ...profile, full_name: e.target.value })}
              />
            </Field>
            <Field label="Timezone" htmlFor="ob-tz" hint="Used to display event and shift times.">
              <TimezoneSelect id="ob-tz" value={profile.timezone} onChange={(tz) => setProfile({ ...profile, timezone: tz })} />
            </Field>
            <Field label="Mentor explanation language" htmlFor="ob-lang" hint="The console itself always stays in English.">
              <Select
                id="ob-lang"
                value={profile.explanation_language}
                onChange={(e) => setProfile({ ...profile, explanation_language: e.target.value as ExplanationLanguage })}
              >
                <option value="az">Azərbaycanca (Azerbaijani)</option>
                <option value="en">English</option>
              </Select>
            </Field>
            <Field label="Background" htmlFor="ob-exp">
              <Select
                id="ob-exp"
                value={profile.experience_level}
                onChange={(e) => setProfile({ ...profile, experience_level: e.target.value as ExperienceLevel })}
              >
                {EXPERIENCE_LEVELS.map((l) => (
                  <option key={l.value} value={l.value}>
                    {l.label}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          <MentorNote className="mt-5" defaultLanguage={lang} en={MENTOR_PROFILE_SETUP.en} az={MENTOR_PROFILE_SETUP.az} />
          {nav(continueBtn(undefined, profile.full_name.trim().length < 2, 'submit'))}
        </form>
      )
      break
    default:
      body = (
        <>
          <StepHeader eyebrow="Ready" title="Onboarding complete" />
          <p className="text-sm leading-relaxed text-fg-muted">
            Your profile is set up. Start with the Learning Center and your first guided scenario, or go straight to the
            alert queue. Everything you do is recorded and feeds My Performance.
          </p>
          <ul className="mt-4 space-y-1.5 text-sm">
            {steps.map((s) => (
              <li key={s.key} className="flex items-center gap-2 text-fg-muted">
                <CheckCircle2 className="size-4 text-emerald-400" aria-hidden /> {s.title}
              </li>
            ))}
          </ul>
          {nav(
            <Button onClick={() => void finish()} loading={busy}>
              Enter the SOC Console <ArrowRight className="size-4" aria-hidden />
            </Button>,
          )}
        </>
      )
  }

  return (
    <AuthLayout
      wide
      aside={
        <Button variant="ghost" size="sm" onClick={() => void logout()}>
          Sign out
        </Button>
      }
    >
      <div className="grid overflow-hidden rounded-xl border border-line bg-surface shadow-2xl shadow-black/30 md:grid-cols-[15rem_1fr]">
        <aside className="border-b border-line bg-surface-2/60 p-5 md:border-b-0 md:border-r">
          <div className="flex items-center gap-2 text-xs font-medium text-fg-muted">
            <Building2 className="size-4" aria-hidden /> New analyst onboarding
          </div>
          <div className="mt-3 h-1 overflow-hidden rounded bg-surface-3" aria-hidden>
            <div className="h-full bg-accent transition-all" style={{ width: `${(completedCount / steps.length) * 100}%` }} />
          </div>
          <p className="mt-1.5 text-[11px] text-fg-subtle">
            {completedCount} of {steps.length} steps completed
          </p>
          <ol className="mt-4 space-y-0.5">
            {steps.map((s, i) => (
              <li key={s.key}>
                <button
                  type="button"
                  disabled={!canOpen(i) || busy}
                  onClick={() => setActive(s.key)}
                  aria-current={active === s.key ? 'step' : undefined}
                  className={cn(
                    'flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-[13px] transition-colors disabled:cursor-not-allowed',
                    active === s.key ? 'bg-surface-3 text-fg' : 'text-fg-muted enabled:hover:bg-surface-3/60',
                    !canOpen(i) && 'opacity-50',
                  )}
                >
                  {s.completed ? (
                    <CheckCircle2 className="size-4 shrink-0 text-emerald-400" aria-label="Completed" />
                  ) : (
                    <Circle className="size-4 shrink-0 text-fg-subtle" aria-hidden />
                  )}
                  {s.title}
                </button>
              </li>
            ))}
          </ol>
        </aside>
        <div className="p-6 sm:p-8">
          {error && (
            <Callout tone="error" className="mb-5">
              {error}
            </Callout>
          )}
          {body}
        </div>
      </div>
    </AuthLayout>
  )
}

function StepHeader({ eyebrow, title }: { eyebrow: string; title: string }) {
  return (
    <div className="mb-5">
      <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-accent">{eyebrow}</p>
      <h1 className="mt-1 text-xl font-semibold">{title}</h1>
    </div>
  )
}

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border border-line bg-surface-2 p-3">
      <dt className="text-[11px] uppercase tracking-wider text-fg-subtle">{label}</dt>
      <dd className="mt-1 text-sm">{value}</dd>
    </div>
  )
}

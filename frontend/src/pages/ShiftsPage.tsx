import { Clock, LogOut, Play } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { textareaClass } from '../components/cases/shared'
import { PriorityBadge } from '../components/alerts/AlertBadges'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Field, Select } from '../components/ui/Field'
import { MentorNote } from '../components/ui/MentorNote'
import { Spinner } from '../components/ui/Spinner'
import { VERDICT_LABEL } from '../config/investigation'
import { api } from '../lib/api'
import { formatDateTime } from '../lib/format'
import type { AnalystRef, ShiftRecord, ShiftStats, Verdict } from '../lib/types'

type Current = Awaited<ReturnType<typeof api.currentShift>>

function duration(ms: number) {
  const m = Math.max(0, Math.floor(ms / 60000))
  return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, '0')}m`
}

function Tile({ label, value, hint }: { label: string; value: number | string; hint?: string }) {
  return (
    <div className="rounded-lg border border-line bg-surface px-4 py-3">
      <div className="text-[11px] uppercase tracking-wider text-fg-subtle">{label}</div>
      <div className="mt-1 font-mono text-2xl">{value}</div>
      {hint && <div className="text-[11px] text-fg-subtle">{hint}</div>}
    </div>
  )
}

function Summary({ s }: { s: ShiftStats }) {
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Tile label="Alerts acknowledged" value={s.alerts_acknowledged} />
        <Tile label="Investigations submitted" value={s.investigations_submitted} hint={`${s.investigations_started} started`} />
        <Tile label="Escalations" value={s.escalations} hint={`${s.incidents_raised} incident(s) raised`} />
        <Tile label="Reports finalized" value={s.reports_finalized} />
      </div>
      {Object.keys(s.verdicts).length > 0 && (
        <p className="text-xs text-fg-muted">Verdicts: {Object.entries(s.verdicts).map(([v, n]) => `${VERDICT_LABEL[v as Verdict] ?? v} ${n}`).join(' · ')}</p>
      )}
    </div>
  )
}

export function ShiftsPage() {
  const { user } = useAuth()
  const [cur, setCur] = useState<Current | null>(null)
  const [history, setHistory] = useState<ShiftRecord[]>([])
  const [error, setError] = useState<string | null>(null)
  const [hours, setHours] = useState(8)
  const [busy, setBusy] = useState(false)
  const [now, setNow] = useState(() => Date.now())
  const canAll = !!user?.permissions.includes('alerts:assign')

  const load = useCallback(() => {
    api.currentShift().then(setCur, (e: Error) => setError(e.message))
    api.shifts(canAll ? 'all' : 'mine').then((r) => setHistory(r.items), () => setHistory([]))
  }, [canAll])
  useEffect(load, [load])
  useEffect(() => { const t = window.setInterval(() => setNow(Date.now()), 30_000); return () => window.clearInterval(t) }, [])
  useEffect(() => { const t = window.setInterval(() => api.currentShift().then(setCur, () => undefined), 60_000); return () => window.clearInterval(t) }, [])

  if (!user) return null
  if (!cur) return error ? <div className="mx-auto max-w-[1500px] px-6 py-6"><Callout tone="error">{error}</Callout></div> : <div className="flex justify-center p-16"><Spinner /></div>
  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true)
    setError(null)
    try { await fn(); load() } catch (e) { setError(e instanceof Error ? e.message : 'Action failed.') } finally { setBusy(false) }
  }
  const shift = cur.shift
  const ho = cur.handover

  return (
    <div className="mx-auto max-w-[1500px] space-y-4 px-6 py-6">
      <div>
        <h2 className="text-xl font-semibold">Shift Management</h2>
        <p className="mt-1 text-sm text-fg-muted">Start your shift, work the queue, and hand over with notes. Shift statistics are computed from your recorded actions.</p>
      </div>
      {error && <Callout tone="error">{error}</Callout>}

      {ho && (
        <section className="rounded-lg border border-line bg-surface p-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold">Latest handover from {ho.analyst?.full_name}</h3>
              <p className="text-xs text-fg-subtle">Shift {ho.public_id} · ended {formatDateTime(ho.ended_at, user.timezone)}{ho.handover_to && <> · addressed to {ho.handover_to.public_id === user.public_id ? 'you' : ho.handover_to.full_name}</>}</p>
            </div>
            {ho.acknowledged_at ? <span className="text-xs text-emerald-300">Acknowledged by {ho.acknowledged_by?.full_name} {formatDateTime(ho.acknowledged_at, user.timezone)}</span>
              : <Button size="sm" loading={busy} onClick={() => run(() => api.acknowledgeHandover(ho.public_id))}>Acknowledge handover</Button>}
          </div>
          <p className="mt-3 whitespace-pre-wrap rounded-md bg-surface-2 p-3 text-sm">{ho.handover_notes}</p>
          {ho.summary && (
            <div className="mt-3 grid gap-3 text-xs md:grid-cols-2">
              <div><h4 className="mb-1 font-medium text-fg-muted">Open alerts left with {ho.analyst?.full_name}</h4>
                {ho.summary.my_open_alerts.length ? <ul className="space-y-0.5">{ho.summary.my_open_alerts.map((a) => <li key={a.public_id}><Link to={`/alerts/${a.public_id}`} className="font-mono text-accent hover:underline">{a.public_id}</Link> {a.priority} · {a.title}</li>)}</ul> : <p className="text-fg-subtle">None</p>}</div>
              <div><h4 className="mb-1 font-medium text-fg-muted">Pending investigations</h4>
                {ho.summary.pending_investigations.length ? <ul className="space-y-0.5">{ho.summary.pending_investigations.map((i) => <li key={i.public_id}><span className="font-mono">{i.public_id}</span> · {i.title}</li>)}</ul> : <p className="text-fg-subtle">None</p>}</div>
            </div>
          )}
        </section>
      )}

      {!shift ? (
        <section className="flex flex-wrap items-end gap-3 rounded-lg border border-line bg-surface p-5">
          <div className="mr-auto"><h3 className="text-sm font-semibold">You are off shift</h3><p className="text-xs text-fg-muted">Read the handover above, then start your shift.</p></div>
          <div className="w-36"><Field label="Shift length" htmlFor="shift-hours"><Select id="shift-hours" value={hours} onChange={(e) => setHours(Number(e.target.value))}>{[4, 6, 8, 10, 12].map((h) => <option key={h} value={h}>{h} hours</option>)}</Select></Field></div>
          <Button loading={busy} onClick={() => run(() => api.startShift(hours))}><Play className="size-4" aria-hidden /> Start shift</Button>
        </section>
      ) : (
        <ActiveShift shift={shift} live={cur.live!} now={now} timeZone={user.timezone} onEnded={load} selfId={user.public_id} />
      )}

      <section className="rounded-lg border border-line bg-surface">
        <header className="border-b border-line px-4 py-2.5"><h3 className="text-sm font-semibold">Shift history{canAll && ' (team)'}</h3></header>
        {history.length === 0 ? <p className="px-4 py-4 text-xs text-fg-muted">No shifts recorded yet.</p> : (
          <table className="w-full text-sm">
            <thead><tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle"><th className="px-4 py-2 font-medium">Shift</th><th className="px-3 py-2 font-medium">Analyst</th>
              <th className="px-3 py-2 font-medium">Window</th><th className="px-3 py-2 font-medium">Submitted / escalated</th><th className="px-3 py-2 font-medium">Handover</th></tr></thead>
            <tbody>{history.map((s) => (
              <tr key={s.public_id} className="border-b border-line/60 align-top">
                <td className="px-4 py-2 font-mono text-xs">{s.public_id}<span className="block font-sans text-fg-subtle">{s.status}</span></td>
                <td className="px-3 py-2 text-xs">{s.analyst?.full_name}</td>
                <td className="px-3 py-2 text-xs text-fg-muted">{formatDateTime(s.started_at, user.timezone)} → {s.ended_at ? formatDateTime(s.ended_at, user.timezone) : 'now'}</td>
                <td className="px-3 py-2 font-mono text-xs">{s.summary ? `${s.summary.investigations_submitted} / ${s.summary.escalations}` : '–'}</td>
                <td className="max-w-md px-3 py-2 text-xs"><span className="line-clamp-2">{s.handover_notes ?? '–'}</span>{s.acknowledged_by && <span className="block text-emerald-300">Acknowledged by {s.acknowledged_by.full_name}</span>}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </section>
    </div>
  )
}

function ActiveShift({ shift, live, now, timeZone, onEnded, selfId }: { shift: ShiftRecord; live: ShiftStats; now: number; timeZone: string; onEnded: () => void; selfId: string }) {
  const { user } = useAuth()
  const [notes, setNotes] = useState('')
  const [to, setTo] = useState('')
  const [analysts, setAnalysts] = useState<AnalystRef[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => { api.analysts().then((a) => setAnalysts(a.filter((x) => x.public_id !== selfId)), () => setAnalysts([])) }, [selfId])
  const started = new Date(shift.started_at).getTime()
  const end = new Date(shift.planned_end_at).getTime()
  const overdue = now > end
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try { await api.endShift(notes.trim(), to || null); onEnded() } catch (x) { setError(x instanceof Error ? x.message : 'Could not end the shift.'); setBusy(false) }
  }
  return (
    <div className="space-y-4">
      <section className="rounded-lg border border-line bg-surface p-5">
        <div className="flex flex-wrap items-center gap-6">
          <div className="flex items-center gap-2"><Clock className="size-5 text-accent" aria-hidden /><div><div className="text-sm font-semibold">On shift · {shift.public_id}</div>
            <div className="text-xs text-fg-subtle">Started {formatDateTime(shift.started_at, timeZone)} · planned end {formatDateTime(shift.planned_end_at, timeZone)}</div></div></div>
          <div className="font-mono text-lg">{duration(now - started)} <span className="text-xs text-fg-subtle">elapsed</span></div>
          <div className={overdue ? 'text-sm text-amber-300' : 'text-sm text-fg-muted'}>{overdue ? `Past planned end by ${duration(now - end)}; hand over when ready.` : `${duration(end - now)} remaining`}</div>
        </div>
      </section>
      <Summary s={live} />
      <div className="grid gap-4 lg:grid-cols-3">
        <section className="rounded-lg border border-line bg-surface p-4 lg:col-span-1">
          <h3 className="mb-2 text-sm font-semibold">Queue now</h3>
          <dl className="grid grid-cols-2 gap-2 text-xs">
            <dt className="text-fg-subtle">Open alerts</dt><dd className="font-mono">{live.queue.open}</dd>
            <dt className="text-fg-subtle">Unassigned</dt><dd className="font-mono">{live.queue.unassigned}</dd>
            <dt className="text-fg-subtle">SLA breached</dt><dd className="font-mono">{live.queue.sla_breached}</dd>
            <dt className="text-fg-subtle">P1 open</dt><dd className="font-mono">{live.queue.p1_open}</dd>
            <dt className="text-fg-subtle">Escalated</dt><dd className="font-mono">{live.queue.escalated}</dd>
          </dl>
          <Link to="/alerts" className="mt-3 inline-block text-xs text-accent hover:underline">Open the alert queue</Link>
        </section>
        <section className="rounded-lg border border-line bg-surface p-4">
          <h3 className="mb-2 text-sm font-semibold">My open alerts ({live.my_open_alerts.length})</h3>
          {live.my_open_alerts.length === 0 ? <p className="text-xs text-fg-muted">None assigned to you.</p> : (
            <ul className="space-y-1 text-xs">{live.my_open_alerts.map((a) => <li key={a.public_id} className="flex items-center gap-2"><PriorityBadge priority={a.priority} />
              <Link to={`/alerts/${a.public_id}`} className="font-mono text-accent hover:underline">{a.public_id}</Link><span className="truncate">{a.title}</span></li>)}</ul>
          )}
        </section>
        <section className="rounded-lg border border-line bg-surface p-4">
          <h3 className="mb-2 text-sm font-semibold">Pending investigations ({live.pending_investigations.length})</h3>
          {live.pending_investigations.length === 0 ? <p className="text-xs text-fg-muted">No open investigations.</p> : (
            <ul className="space-y-1 text-xs">{live.pending_investigations.map((i) => <li key={i.public_id}><Link to={`/investigations/${i.public_id}`} className="font-mono text-accent hover:underline">{i.public_id}</Link> {i.title} <span className="text-fg-subtle">· {i.evidence} evidence</span></li>)}</ul>
          )}
        </section>
      </div>
      <form onSubmit={(e) => void submit(e)} className="space-y-3 rounded-lg border border-line bg-surface p-5">
        <h3 className="text-sm font-semibold">End shift and hand over</h3>
        <Field label="Handover notes" htmlFor="handover" hint={`What the next analyst must know: open work, hypotheses, pending contacts, risks (at least 30 characters; ${notes.trim().length} now).`}>
          <textarea id="handover" rows={5} className={textareaClass} value={notes} onChange={(e) => setNotes(e.target.value)} />
        </Field>
        <div className="w-72"><Field label="Hand over to (optional)" htmlFor="handover-to"><Select id="handover-to" value={to} onChange={(e) => setTo(e.target.value)}><option value="">Next analyst on duty</option>{analysts.map((a) => <option key={a.public_id} value={a.public_id}>{a.full_name}</option>)}</Select></Field></div>
        {error && <Callout tone="error">{error}</Callout>}
        <Button type="submit" variant="secondary" loading={busy} disabled={notes.trim().length < 30}><LogOut className="size-4" aria-hidden /> End shift</Button>
      </form>
      {user && <MentorNote defaultLanguage={user.explanation_language}
        az="Yaxşı handover qısa və konkret olur: hansı alertlər açıq qalıb və niyə, hansı araşdırma hansı mərhələdədir, kimdən cavab gözlənilir və növbəti analitik ilk nə etməlidir. 'Hər şey qaydasındadır' kimi ümumi qeydlər yazma."
        en="A good handover is short and specific: which alerts remain open and why, where each investigation stands, who you are waiting on, and what the next analyst should do first. Avoid generic notes like 'all fine'." />}
    </div>
  )
}

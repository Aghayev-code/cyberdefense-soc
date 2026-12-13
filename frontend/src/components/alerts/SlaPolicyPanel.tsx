import { useEffect, useState, type FormEvent } from 'react'
import { api } from '../../lib/api'
import { formatDateTime } from '../../lib/format'
import type { Priority, SlaPolicyOut } from '../../lib/types'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { Card } from '../ui/Card'
import { Input } from '../ui/Field'
import { MentorNote } from '../ui/MentorNote'
import { Spinner } from '../ui/Spinner'
import { PriorityBadge } from './AlertBadges'

function minutesText(m: number): string {
  if (m % 1440 === 0) return `${m / 1440} d`
  if (m % 60 === 0) return `${m / 60} h`
  return `${m} min`
}

export function SlaPolicyPanel({ canManage, timeZone, language }: { canManage: boolean; timeZone: string; language: 'az' | 'en' }) {
  const [data, setData] = useState<SlaPolicyOut | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [draft, setDraft] = useState<Record<Priority, { ack: string; resp: string }> | null>(null)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)

  const adopt = (d: SlaPolicyOut) => {
    setData(d)
    setDraft(Object.fromEntries(d.policies.map((p) => [p.priority, { ack: String(p.acknowledge_minutes), resp: String(p.resolve_minutes) }])) as Record<Priority, { ack: string; resp: string }>)
  }
  useEffect(() => {
    api.slaPolicy().then(adopt, (e: Error) => setError(e.message))
  }, [])

  if (error) return <Callout tone="error">{error}</Callout>
  if (!data || !draft) return <div className="flex justify-center p-10"><Spinner /></div>

  const save = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    setNotice(null)
    const policies = data.policies.map((p) => ({ priority: p.priority, acknowledge_minutes: Number(draft[p.priority].ack), resolve_minutes: Number(draft[p.priority].resp) }))
    if (policies.some((p) => !Number.isInteger(p.acknowledge_minutes) || !Number.isInteger(p.resolve_minutes) || p.acknowledge_minutes < 1 || p.resolve_minutes < 5))
      return setError('Targets must be whole minutes (acknowledge ≥ 1, response ≥ 5).')
    if (reason.trim().length < 5) return setError('Explain the change (at least 5 characters).')
    setBusy(true)
    try {
      const r = await api.updateSlaPolicy({ policies, reason: reason.trim() })
      adopt(r)
      setReason('')
      setNotice(`Policy saved. Deadlines of ${r.alerts_recalculated ?? 0} open alert(s) were recalculated.`)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Save failed.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="SLA targets" description="Two clocks start when an alert is raised: acknowledge (stops on acknowledgement) and response (stops when the alert is resolved or escalated to incident response). The last 25% of the response window counts as at risk.">
        <form onSubmit={(e) => void save(e)}>
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-[11px] uppercase tracking-wider text-fg-subtle">
                <th className="py-2 pr-4 font-medium">Priority</th>
                <th className="py-2 font-medium">Acknowledge within</th>
                <th className="py-2 font-medium">Respond within</th>
                <th className="py-2 font-medium">Last change</th>
              </tr>
            </thead>
            <tbody>
              {data.policies.map((p) => (
                <tr key={p.priority} className="border-t border-line/60">
                  <td className="py-2"><PriorityBadge priority={p.priority} /></td>
                  <td className="py-2 pr-3">
                    {canManage ? (
                      <div className="flex items-center gap-1"><Input aria-label={`${p.priority} acknowledge minutes`} type="number" min={1} className="w-24" value={draft[p.priority].ack}
                        onChange={(e) => setDraft({ ...draft, [p.priority]: { ...draft[p.priority], ack: e.target.value } })} /><span className="text-xs text-fg-subtle">min</span></div>
                    ) : minutesText(p.acknowledge_minutes)}
                  </td>
                  <td className="py-2 pr-3">
                    {canManage ? (
                      <div className="flex items-center gap-1"><Input aria-label={`${p.priority} response minutes`} type="number" min={5} className="w-24" value={draft[p.priority].resp}
                        onChange={(e) => setDraft({ ...draft, [p.priority]: { ...draft[p.priority], resp: e.target.value } })} /><span className="text-xs text-fg-subtle">min</span></div>
                    ) : minutesText(p.resolve_minutes)}
                  </td>
                  <td className="py-2 text-xs text-fg-subtle">{p.updated_by ? `${p.updated_by}, ${formatDateTime(p.updated_at, timeZone)}` : 'Default'}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {canManage ? (
            <div className="mt-3 space-y-2">
              <Input aria-label="Reason for change" placeholder="Reason for change (recorded in the audit log)" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} />
              <p className="text-xs text-fg-subtle">Saving recalculates the deadlines of alerts whose clocks are still running.</p>
              <Button type="submit" loading={busy}>Save SLA policy</Button>
            </div>
          ) : (
            <p className="mt-3 text-xs text-fg-subtle">SLA targets are maintained by the shift lead.</p>
          )}
          {error && <Callout tone="error" className="mt-3">{error}</Callout>}
          {notice && <Callout tone="success" className="mt-3">{notice}</Callout>}
        </form>
      </Card>
      <Card title="Priority model" description="Each alert's priority is calculated once, when it is raised, from five factors. The alert page shows the points it received and why.">
        <ul className="space-y-3 text-sm">
          {data.factors.map((f) => (
            <li key={f.factor}>
              <div className="flex justify-between"><span className="font-medium">{f.label}</span><span className="text-xs text-fg-subtle">up to {f.max_points} pts</span></div>
              <p className="mt-0.5 text-xs text-fg-muted">{Object.entries(f.scale).map(([k, v]) => `${k} ${v}`).join(' · ')}</p>
            </li>
          ))}
        </ul>
        <p className="mt-4 text-xs text-fg-muted">
          Score (capped at 100) → {data.thresholds.map((t) => `${t.priority} ≥ ${t.min_score}`).join(', ')}.
        </p>
        <MentorNote defaultLanguage={language} className="mt-4"
          az="Prioritet sənin iş sıranı müəyyən edir, amma qərarını yox. P4 alert də real hücum ola bilər. Əvvəl SLA-sı yaxınlaşan P1/P2 alertləri götür, sonra qalanlarını sırayla yoxla. Prioritetin səbəbini (asset kritikliyi, imtiyazlı hesab) araşdırmada da istifadə et."
          en="Priority decides the order you work in, not the verdict. A P4 alert can still be a real attack. Take P1/P2 alerts whose SLA is closing first, then work through the rest. Reuse the reasons behind the priority (asset criticality, privileged account) in your investigation." />
      </Card>
    </div>
  )
}

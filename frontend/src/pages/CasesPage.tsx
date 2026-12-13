import { FolderOpen, Plus } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { CaseStatusBadge, textareaClass } from '../components/cases/shared'
import { SeverityBadge } from '../components/soc/badges'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { EmptyState } from '../components/ui/EmptyState'
import { Field, Input, Select } from '../components/ui/Field'
import { Modal } from '../components/ui/Modal'
import { Spinner } from '../components/ui/Spinner'
import { Segmented } from '../components/ui/Tabs'
import { SEVERITIES } from '../config/cases'
import { VERDICT_LABEL } from '../config/investigation'
import { api } from '../lib/api'
import { cn } from '../lib/cn'
import { formatDateTime } from '../lib/format'
import type { CaseSummary, Severity } from '../lib/types'

export function CasesPage() {
  const { user } = useAuth()
  const [sp, setSp] = useSearchParams()
  const status = (['open', 'closed', 'all'] as const).find((s) => s === sp.get('status')) ?? 'open'
  const mine = sp.get('mine') === '1'
  const [q, setQ] = useState('')
  const [items, setItems] = useState<CaseSummary[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const creating = sp.get('new') === '1'

  useEffect(() => {
    const t = window.setTimeout(() => api.cases(status, mine, q.trim()).then((r) => setItems(r.items), (e: Error) => setError(e.message)), 200)
    return () => window.clearTimeout(t)
  }, [status, mine, q])
  if (!user) return null
  const set = (k: string, v: string | null) => { const n = new URLSearchParams(sp); if (v === null) n.delete(k); else n.set(k, v); setSp(n) }

  return (
    <div className="mx-auto max-w-[1500px] space-y-4 px-6 py-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">Case Management</h2>
          <p className="mt-1 text-sm text-fg-muted">Cases group related alerts, incidents and evidence into one documented record with a final assessment.</p>
        </div>
        <Button onClick={() => set('new', '1')}><Plus className="size-4" aria-hidden /> New case</Button>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Segmented label="Status" value={status} onChange={(v) => set('status', v === 'open' ? null : v)} options={[{ value: 'open', label: 'Open' }, { value: 'closed', label: 'Closed' }, { value: 'all', label: 'All' }]} />
        <Segmented label="Owner" value={mine ? 'mine' : 'all'} onChange={(v) => set('mine', v === 'mine' ? '1' : null)} options={[{ value: 'all', label: 'Everyone' }, { value: 'mine', label: 'Mine' }]} />
        <div className="w-72"><Input aria-label="Search cases" placeholder="Search title or ID" value={q} onChange={(e) => setQ(e.target.value)} /></div>
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {!items ? <div className="flex justify-center p-10"><Spinner /></div> : items.length === 0 ? (
        <EmptyState icon={FolderOpen} title="No cases in this view">Open a case from an incident, or create one and link the alerts it covers.</EmptyState>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-line bg-surface">
          <table className="w-full text-sm">
            <thead><tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
              <th className="px-4 py-2.5 font-medium">Case</th><th className="px-3 py-2.5 font-medium">Severity</th><th className="px-3 py-2.5 font-medium">Status</th>
              <th className="px-3 py-2.5 font-medium">Linked</th><th className="px-3 py-2.5 font-medium">Owner</th><th className="px-3 py-2.5 font-medium">Updated</th>
              <th className="px-3 py-2.5 font-medium">Final verdict</th></tr></thead>
            <tbody>
              {items.map((c) => (
                <tr key={c.public_id} className="border-b border-line/60 hover:bg-surface-2">
                  <td className="px-4 py-2.5"><Link to={`/cases/${c.public_id}`} className="font-mono text-xs text-accent hover:underline">{c.public_id}</Link><div className="truncate">{c.title}</div></td>
                  <td className="px-3 py-2.5"><SeverityBadge severity={c.severity} /></td>
                  <td className="px-3 py-2.5"><CaseStatusBadge status={c.status} /></td>
                  <td className="px-3 py-2.5 text-xs text-fg-muted">{c.alert_count} alert(s) · {c.incident_count} incident(s) · {c.evidence_count} evidence</td>
                  <td className="px-3 py-2.5 text-xs">{c.owner?.full_name}</td>
                  <td className="whitespace-nowrap px-3 py-2.5 text-xs text-fg-muted">{formatDateTime(c.updated_at, user.timezone)}</td>
                  <td className="px-3 py-2.5 text-xs">{c.final_verdict ? VERDICT_LABEL[c.final_verdict] : <span className="text-fg-subtle">–</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Modal open={creating} onClose={() => set('new', null)} title="New case">
        {creating && <NewCaseForm incident={sp.get('incident')} alert={sp.get('alert')} onClose={() => set('new', null)} />}
      </Modal>
    </div>
  )
}

function NewCaseForm({ incident, alert, onClose }: { incident: string | null; alert: string | null; onClose: () => void }) {
  const navigate = useNavigate()
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [severity, setSeverity] = useState<Severity | ''>('')
  const [q, setQ] = useState('')
  const [options, setOptions] = useState<Awaited<ReturnType<typeof api.caseLinkOptions>> | null>(null)
  const [alerts, setAlerts] = useState<string[]>(alert ? [alert] : [])
  const [incidents, setIncidents] = useState<string[]>(incident ? [incident] : [])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    const t = window.setTimeout(() => api.caseLinkOptions(q.trim()).then(setOptions, () => setOptions({ alerts: [], incidents: [] })), 200)
    return () => window.clearTimeout(t)
  }, [q])
  const toggle = (list: string[], set: (v: string[]) => void, id: string) => set(list.includes(id) ? list.filter((x) => x !== id) : [...list, id])
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const c = await api.createCase({ title: title.trim(), description: description.trim(), severity: severity || null, alert_ids: alerts, incident_ids: incidents })
      onClose()
      navigate(`/cases/${c.public_id}`)
    } catch (x) { setError(x instanceof Error ? x.message : 'Could not create the case.'); setBusy(false) }
  }
  const row = 'flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-xs hover:bg-surface-2'
  return (
    <form onSubmit={(e) => void submit(e)} className="space-y-3">
      <Field label="Title" htmlFor="case-title"><Input id="case-title" value={title} onChange={(e) => setTitle(e.target.value)} /></Field>
      <Field label="Description" htmlFor="case-desc" hint="What the case covers and why it was opened (at least 10 characters).">
        <textarea id="case-desc" rows={3} className={textareaClass} value={description} onChange={(e) => setDescription(e.target.value)} />
      </Field>
      <Field label="Severity" htmlFor="case-sev" hint="Leave on automatic to use the highest severity of the linked records.">
        <Select id="case-sev" value={severity} onChange={(e) => setSeverity(e.target.value as Severity | '')}><option value="">Automatic</option>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</Select>
      </Field>
      <div>
        <div className="mb-1 text-xs font-medium">Link alerts and incidents <span className="text-fg-subtle">({alerts.length + incidents.length} selected)</span></div>
        <Input aria-label="Search alerts and incidents" placeholder="Search by title or ID" value={q} onChange={(e) => setQ(e.target.value)} />
        <div className="mt-2 max-h-52 overflow-auto rounded-md border border-line p-1">
          {options?.incidents.map((i) => (
            <label key={i.public_id} className={cn(row, incidents.includes(i.public_id) && 'bg-accent-soft')}>
              <input type="checkbox" checked={incidents.includes(i.public_id)} onChange={() => toggle(incidents, setIncidents, i.public_id)} />
              <span className="font-mono">{i.public_id}</span><span className="truncate">{i.title}</span><span className="ml-auto text-fg-subtle">{i.status}</span>
            </label>
          ))}
          {options?.alerts.map((a) => (
            <label key={a.public_id} className={cn(row, alerts.includes(a.public_id) && 'bg-accent-soft')}>
              <input type="checkbox" checked={alerts.includes(a.public_id)} onChange={() => toggle(alerts, setAlerts, a.public_id)} />
              <span className="font-mono">{a.public_id}</span><span className="truncate">{a.title}</span><span className="ml-auto text-fg-subtle">{a.priority} · {a.status}</span>
            </label>
          ))}
          {options && options.alerts.length + options.incidents.length === 0 && <p className="p-2 text-xs text-fg-muted">No matches.</p>}
        </div>
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      <div className="flex justify-end gap-2"><Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button type="submit" loading={busy} disabled={title.trim().length < 5 || description.trim().length < 10}>Create case</Button></div>
    </form>
  )
}

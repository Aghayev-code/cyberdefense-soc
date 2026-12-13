import { Plus, Search } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { useAuth } from '../auth/AuthContext'
import { IntelVerdict } from '../components/investigation/ContextPanels'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Field, Input, Select } from '../components/ui/Field'
import { MentorNote } from '../components/ui/MentorNote'
import { Modal } from '../components/ui/Modal'
import { Spinner } from '../components/ui/Spinner'
import { api } from '../lib/api'
import { cn } from '../lib/cn'
import { formatDateTime } from '../lib/format'
import type { IntelIndicator, IntelLookup } from '../lib/types'

export function ThreatIntelPage() {
  const { user } = useAuth()
  const [rows, setRows] = useState<IntelIndicator[] | null>(null)
  const [q, setQ] = useState('')
  const [type, setType] = useState('')
  const [verdict, setVerdict] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [lookupValue, setLookupValue] = useState('')
  const [lookup, setLookup] = useState<IntelLookup | null>(null)
  const [adding, setAdding] = useState(false)
  const [toggle, setToggle] = useState<IntelIndicator | null>(null)
  const canManage = !!user?.permissions.includes('intel:manage')

  const load = useCallback(() => {
    const p = new URLSearchParams()
    if (q.trim()) p.set('q', q.trim())
    if (type) p.set('indicator_type', type)
    if (verdict) p.set('verdict', verdict)
    api.indicators(p).then(setRows, (e: Error) => setError(e.message))
  }, [q, type, verdict])
  useEffect(() => { const t = window.setTimeout(load, 250); return () => window.clearTimeout(t) }, [load])

  if (!user) return null
  const doLookup = async (e: FormEvent) => {
    e.preventDefault()
    if (lookupValue.trim().length < 2) return
    setError(null)
    try { setLookup(await api.intelLookup(lookupValue.trim())) } catch (x) { setError(x instanceof Error ? x.message : 'Lookup failed.') }
  }

  return (
    <div className="mx-auto max-w-[1500px] space-y-4 px-6 py-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">Threat Intelligence</h2>
          <p className="mt-1 text-sm text-fg-muted">Lab indicator store (synthetic data from documentation address ranges). Lookups also count sightings in the ingested lab logs.</p>
        </div>
        {canManage && <Button onClick={() => setAdding(true)}><Plus className="size-4" aria-hidden /> Add indicator</Button>}
      </div>

      <form onSubmit={doLookup} className="flex flex-wrap items-end gap-2 rounded-lg border border-line bg-surface p-4">
        <div className="min-w-72 flex-1"><Field label="Look up an indicator" htmlFor="ti-lookup"><Input id="ti-lookup" value={lookupValue} onChange={(e) => setLookupValue(e.target.value)} placeholder="IP address, domain, URL or SHA-256" /></Field></div>
        <Button type="submit"><Search className="size-4" aria-hidden /> Look up</Button>
        {lookup && (
          <div className="w-full pt-2 text-sm">
            <p><span className="font-mono">{lookup.value}</span> <span className="text-fg-subtle">({lookup.type ?? 'unrecognised type'})</span>: {lookup.summary}</p>
            {lookup.matches.map((m) => <p key={m.public_id} className="mt-1 text-xs"><IntelVerdict verdict={m.verdict} /> <span className="ml-1">{m.description}</span> <span className="text-fg-subtle">· {m.source}</span></p>)}
            {lookup.sightings.events > 0 && <p className="mt-1 text-xs text-fg-muted">{lookup.sightings.events} lab event(s) between {formatDateTime(lookup.sightings.first_seen, user.timezone)} and {formatDateTime(lookup.sightings.last_seen, user.timezone)} on {lookup.sightings.hosts.join(', ') || 'unknown hosts'}.</p>}
          </div>
        )}
      </form>

      <div className="flex flex-wrap gap-2">
        <div className="w-72"><Input aria-label="Search indicators" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search value or description" /></div>
        <div className="w-40"><Select aria-label="Indicator type" value={type} onChange={(e) => setType(e.target.value)}><option value="">All types</option><option value="ip">IP</option><option value="domain">Domain</option><option value="sha256">SHA-256</option><option value="url">URL</option></Select></div>
        <div className="w-40"><Select aria-label="Reputation" value={verdict} onChange={(e) => setVerdict(e.target.value)}><option value="">All reputations</option><option value="malicious">Malicious</option><option value="suspicious">Suspicious</option><option value="benign">Benign</option><option value="unknown">Unknown</option></Select></div>
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {!rows ? <div className="flex justify-center p-10"><Spinner /></div> : (
        <div className="overflow-x-auto rounded-lg border border-line bg-surface">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
                <th className="px-4 py-2.5 font-medium">Indicator</th><th className="px-3 py-2.5 font-medium">Reputation</th>
                <th className="px-3 py-2.5 font-medium">Description</th><th className="px-3 py-2.5 font-medium">Source</th>
                <th className="px-3 py-2.5 font-medium">Lab sightings</th>{canManage && <th className="px-3 py-2.5" />}
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 && <tr><td colSpan={6} className="px-4 py-6 text-center text-xs text-fg-muted">No indicators match.</td></tr>}
              {rows.map((r) => (
                <tr key={r.public_id} className={cn('border-b border-line/60 align-top', !r.active && 'opacity-50')}>
                  <td className="px-4 py-2.5"><span className="break-all font-mono text-xs">{r.value}</span><span className="block text-[10.5px] text-fg-subtle">{r.public_id} · {r.indicator_type}{!r.active && ' · inactive'}</span></td>
                  <td className="px-3 py-2.5"><IntelVerdict verdict={r.verdict} /><span className="block text-[10.5px] text-fg-subtle">{r.confidence} confidence</span></td>
                  <td className="px-3 py-2.5 text-xs">{r.description}{r.tags.length > 0 && <span className="block text-fg-subtle">{r.tags.join(' · ')}</span>}{r.techniques.length > 0 && <span className="block font-mono text-fg-subtle">{r.techniques.join(', ')}</span>}</td>
                  <td className="px-3 py-2.5 text-xs text-fg-muted">{r.source}</td>
                  <td className="px-3 py-2.5 font-mono text-xs">{r.sightings ?? '–'}</td>
                  {canManage && <td className="px-3 py-2.5 text-right"><Button size="sm" variant="ghost" onClick={() => setToggle(r)}>{r.active ? 'Deactivate' : 'Reactivate'}</Button></td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <MentorNote defaultLanguage={user.explanation_language}
        az="Threat intelligence kontekst verir, hökm vermir. 'Malicious' reputasiyalı IP ilə əlaqə özlüyündə kompromis demək deyil: hansı hostun, hansı prosesin, nə qədər data ilə və hansı tezlikdə əlaqə qurduğuna bax. Benign kimi işarələnmiş vendor ünvanları isə Benign Positive qərarı üçün güclü sübutdur."
        en="Threat intelligence gives context, not a verdict. A connection to an IP with a malicious reputation is not compromise by itself: check which host and process connected, how much data moved and how regularly. Vendor addresses marked benign are strong evidence for a Benign Positive." />

      {adding && <AddIndicator onClose={() => setAdding(false)} onSaved={() => { setAdding(false); load() }} />}
      {toggle && <ToggleIndicator ind={toggle} onClose={() => setToggle(null)} onSaved={() => { setToggle(null); load() }} />}
    </div>
  )
}

function AddIndicator({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [value, setValue] = useState('')
  const [verdict, setVerdict] = useState('suspicious')
  const [confidence, setConfidence] = useState('medium')
  const [description, setDescription] = useState('')
  const [tags, setTags] = useState('')
  const [techniques, setTechniques] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const split = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api.addIndicator({ value: value.trim(), verdict, confidence, description: description.trim(), tags: split(tags), techniques: split(techniques).map((t) => t.toUpperCase()) })
      onSaved()
    } catch (x) { setError(x instanceof Error ? x.message : 'Could not add.') } finally { setBusy(false) }
  }
  return (
    <Modal open onClose={onClose} title="Add indicator">
      <form onSubmit={submit} className="space-y-3">
        <Field label="Value" htmlFor="ind-value" hint="Type is detected automatically (IP, domain, URL, SHA-256)."><Input id="ind-value" value={value} onChange={(e) => setValue(e.target.value)} /></Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Reputation" htmlFor="ind-verdict"><Select id="ind-verdict" value={verdict} onChange={(e) => setVerdict(e.target.value)}>{['malicious', 'suspicious', 'benign', 'unknown'].map((v) => <option key={v} value={v}>{v}</option>)}</Select></Field>
          <Field label="Confidence" htmlFor="ind-conf"><Select id="ind-conf" value={confidence} onChange={(e) => setConfidence(e.target.value)}>{['low', 'medium', 'high'].map((v) => <option key={v} value={v}>{v}</option>)}</Select></Field>
        </div>
        <Field label="Description" htmlFor="ind-desc"><Input id="ind-desc" value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
        <Field label="Tags (comma separated)" htmlFor="ind-tags"><Input id="ind-tags" value={tags} onChange={(e) => setTags(e.target.value)} /></Field>
        <Field label="ATT&CK techniques (comma separated)" htmlFor="ind-tech"><Input id="ind-tech" value={techniques} onChange={(e) => setTechniques(e.target.value)} placeholder="T1071" /></Field>
        {error && <Callout tone="error">{error}</Callout>}
        <div className="flex justify-end gap-2"><Button variant="ghost" onClick={onClose}>Cancel</Button><Button type="submit" loading={busy} disabled={value.trim().length < 2 || description.trim().length < 5}>Add</Button></div>
      </form>
    </Modal>
  )
}

function ToggleIndicator({ ind, onClose, onSaved }: { ind: IntelIndicator; onClose: () => void; onSaved: () => void }) {
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    try { await api.updateIndicator(ind.public_id, !ind.active, reason.trim()); onSaved() } catch (x) { setError(x instanceof Error ? x.message : 'Could not update.') } finally { setBusy(false) }
  }
  return (
    <Modal open onClose={onClose} title={`${ind.active ? 'Deactivate' : 'Reactivate'} ${ind.public_id}`}>
      <form onSubmit={submit} className="space-y-3">
        <p className="text-sm text-fg-muted"><span className="font-mono">{ind.value}</span>. {ind.active ? 'Inactive indicators no longer match lookups.' : 'The indicator will match lookups again.'}</p>
        <Field label="Reason (audited)" htmlFor="ind-reason"><Input id="ind-reason" value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
        {error && <Callout tone="error">{error}</Callout>}
        <div className="flex justify-end gap-2"><Button variant="ghost" onClick={onClose}>Cancel</Button><Button type="submit" loading={busy} disabled={reason.trim().length < 5}>Confirm</Button></div>
      </form>
    </Modal>
  )
}

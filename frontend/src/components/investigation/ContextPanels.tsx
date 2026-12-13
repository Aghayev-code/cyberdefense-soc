import { Check, Plus } from 'lucide-react'
import { useState } from 'react'
import { api } from '../../lib/api'
import { cn } from '../../lib/cn'
import type { EndpointInfo, IntelIndicator, InvestigationWorkspace } from '../../lib/types'
import { Badge } from '../ui/Badge'
import { Panel, type CollectRequest } from './shared'

interface Ctx {
  ws: InvestigationWorkspace
  onUpdate: (ws: InvestigationWorkspace) => void
  requestCollect: (r: CollectRequest) => void
}

const VERDICT_TONE: Record<IntelIndicator['verdict'], 'danger' | 'warning' | 'success' | 'neutral'> = {
  malicious: 'danger', suspicious: 'warning', benign: 'success', unknown: 'neutral',
}

export function IntelVerdict({ verdict }: { verdict: IntelIndicator['verdict'] }) {
  return <Badge tone={VERDICT_TONE[verdict]}>{verdict}</Badge>
}

function collectedRefs(ws: InvestigationWorkspace, type: string) {
  return new Set(ws.evidence.filter((e) => e.evidence_type === type && !e.retracted_at).map((e) => e.source_ref))
}

function KV({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[130px_1fr] gap-2 py-1 text-xs">
      <dt className="text-fg-subtle">{k}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  )
}

function SaveButton({ done, label, onClick, disabled }: { done: boolean; label: string; onClick: () => void; disabled?: boolean }) {
  if (done) return <span className="inline-flex items-center gap-1 text-xs text-emerald-300"><Check className="size-3" aria-hidden /> In evidence</span>
  if (disabled) return null
  return (
    <button type="button" onClick={onClick} className="inline-flex items-center gap-1 text-xs text-accent hover:underline">
      <Plus className="size-3" aria-hidden /> {label}
    </button>
  )
}

function Endpoint({ info, ctx }: { info: EndpointInfo | null; ctx: Ctx }) {
  if (!info) return <p className="text-xs text-fg-muted">The alert carries no entity for this side of the activity.</p>
  const intelRefs = collectedRefs(ctx.ws, 'threat_intel')
  const assetRefs = collectedRefs(ctx.ws, 'asset_context')
  const key = info.ip ?? info.hostname ?? ''
  return (
    <div className="space-y-3">
      <dl className="divide-y divide-line/60">
        {info.ip && <KV k="IP address"><span className="font-mono">{info.ip}</span></KV>}
        {info.hostname && <KV k="Hostname"><span className="font-mono">{info.hostname}</span></KV>}
        {info.internal !== null && <KV k="Network">{info.internal ? 'Internal (RFC 1918)' : 'External / internet'}</KV>}
      </dl>
      <div className="rounded-md border border-line p-3">
        <div className="mb-1.5 flex items-center justify-between">
          <h4 className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Asset inventory</h4>
          {info.asset && (
            <SaveButton done={assetRefs.has(info.asset.hostname)} disabled={!ctx.ws.can_edit} label="Save as evidence"
              onClick={() => ctx.requestCollect({
                title: 'Save asset record as evidence',
                subject: `Asset ${info.asset!.hostname} (${info.asset!.criticality})`,
                run: async (d, f) => ctx.onUpdate(await api.addContextEvidence(ctx.ws.public_id, { kind: 'asset', key: info.asset!.hostname, description: d, related_finding: f })),
              })} />
          )}
        </div>
        {info.asset ? (
          <dl>
            <KV k="Asset"><span className="font-mono">{info.asset.hostname}</span> · {info.asset.asset_type}</KV>
            <KV k="Criticality"><span className="capitalize">{info.asset.criticality}</span></KV>
            <KV k="Function">{info.asset.business_function}</KV>
            <KV k="Zone / OS">{info.asset.network_zone} · {info.asset.os}</KV>
            <KV k="Owner">{info.asset.owner}</KV>
            {info.asset.notes && <KV k="Notes">{info.asset.notes}</KV>}
          </dl>
        ) : <p className="text-xs text-fg-muted">No inventory record. {info.internal === false ? 'External addresses are not in the CMDB.' : 'Unknown internal assets are worth noting in your analysis.'}</p>}
      </div>
      {info.intel && (
        <div className="rounded-md border border-line p-3">
          <div className="mb-1.5 flex items-center justify-between">
            <h4 className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Threat intelligence</h4>
            <SaveButton done={intelRefs.has(key)} disabled={!ctx.ws.can_edit} label="Save lookup as evidence"
              onClick={() => ctx.requestCollect({
                title: 'Save threat-intel lookup as evidence',
                subject: `Lookup ${key}: ${info.intel!.summary}`,
                run: async (d, f) => ctx.onUpdate(await api.addIntelEvidence(ctx.ws.public_id, { value: key, description: d, related_finding: f })),
              })} />
          </div>
          <p className="text-xs text-fg-muted">{info.intel.summary}</p>
          {info.intel.matches.map((m) => (
            <div key={m.public_id} className="mt-2 rounded bg-surface-2 p-2 text-xs">
              <div className="flex flex-wrap items-center gap-2"><IntelVerdict verdict={m.verdict} /><span className="text-fg-subtle">{m.confidence} confidence · {m.source}</span></div>
              <p className="mt-1">{m.description}</p>
              {m.tags.length > 0 && <p className="mt-1 text-fg-subtle">{m.tags.join(' · ')}</p>}
            </div>
          ))}
          {info.intel.sightings.events > 0 && (
            <p className="mt-2 text-[11px] text-fg-subtle">Seen in {info.intel.sightings.events} lab event(s) on {info.intel.sightings.hosts.slice(0, 5).join(', ') || 'unknown hosts'}.</p>
          )}
        </div>
      )}
    </div>
  )
}

export function SourcePanel(ctx: Ctx) {
  return <Panel id="source" n={5} title="Source Information" description="Where the activity came from: network location, inventory and reputation."><Endpoint info={ctx.ws.source_info} ctx={ctx} /></Panel>
}

export function DestinationPanel(ctx: Ctx) {
  return <Panel id="destination" n={6} title="Destination Information" description="What the activity was directed at."><Endpoint info={ctx.ws.destination_info} ctx={ctx} /></Panel>
}

export function UserHostPanel(ctx: Ctx) {
  const id = ctx.ws.alert_detail.identity
  const host = ctx.ws.host_info
  const idRefs = collectedRefs(ctx.ws, 'identity_context')
  const assetRefs = collectedRefs(ctx.ws, 'asset_context')
  return (
    <Panel id="user-host" n={7} title="User / Host Context" description="Who the account belongs to and how important the affected host is to the business.">
      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-md border border-line p-3">
          <div className="mb-1.5 flex items-center justify-between">
            <h4 className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Identity</h4>
            {id && <SaveButton done={idRefs.has(id.username)} disabled={!ctx.ws.can_edit} label="Save as evidence"
              onClick={() => ctx.requestCollect({
                title: 'Save identity record as evidence',
                subject: `Account ${id.username} (${id.account_type}${id.privileged ? ', privileged' : ''})`,
                run: async (d, f) => ctx.onUpdate(await api.addContextEvidence(ctx.ws.public_id, { kind: 'identity', key: id.username, description: d, related_finding: f })),
              })} />}
          </div>
          {id ? (
            <dl>
              <KV k="Account"><span className="font-mono">{id.username}</span>{id.privileged && <Badge tone="warning" className="ml-2">privileged</Badge>}</KV>
              <KV k="Name / title">{id.display_name} · {id.title}</KV>
              <KV k="Department">{id.department}</KV>
              <KV k="Account type"><span className="capitalize">{id.account_type}</span></KV>
              {id.primary_host && <KV k="Primary host"><span className="font-mono">{id.primary_host}</span></KV>}
              {id.manager && <KV k="Manager">{id.manager}</KV>}
              {id.notes && <KV k="Notes">{id.notes}</KV>}
            </dl>
          ) : <p className="text-xs text-fg-muted">{ctx.ws.alert_detail.entity_user ? `No directory record for ${ctx.ws.alert_detail.entity_user}. Accounts that do not exist are a finding in themselves (e.g. username guessing).` : 'The alert has no user entity.'}</p>}
        </div>
        <div className="rounded-md border border-line p-3">
          <div className="mb-1.5 flex items-center justify-between">
            <h4 className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">Host</h4>
            {host?.asset && <SaveButton done={assetRefs.has(host.asset.hostname)} disabled={!ctx.ws.can_edit} label="Save as evidence"
              onClick={() => ctx.requestCollect({
                title: 'Save host record as evidence',
                subject: `Asset ${host.asset!.hostname} (${host.asset!.criticality})`,
                run: async (d, f) => ctx.onUpdate(await api.addContextEvidence(ctx.ws.public_id, { kind: 'asset', key: host.asset!.hostname, description: d, related_finding: f })),
              })} />}
          </div>
          {host?.asset ? (
            <dl>
              <KV k="Host"><span className="font-mono">{host.asset.hostname}</span></KV>
              <KV k="Criticality"><span className={cn('capitalize', host.asset.criticality === 'critical' && 'text-red-300')}>{host.asset.criticality}</span></KV>
              <KV k="Function">{host.asset.business_function}</KV>
              <KV k="Owner">{host.asset.owner}</KV>
              <KV k="Zone / OS">{host.asset.network_zone} · {host.asset.os}</KV>
            </dl>
          ) : <p className="text-xs text-fg-muted">{ctx.ws.alert_detail.entity_host ? `No inventory record for ${ctx.ws.alert_detail.entity_host}.` : 'The alert has no host entity.'}</p>}
        </div>
      </div>
    </Panel>
  )
}

export function MitrePanel({ ws, onSaved }: { ws: InvestigationWorkspace; onSaved: (sel: string[]) => void }) {
  const [filter, setFilter] = useState('')
  const [error, setError] = useState<string | null>(null)
  const selected = new Set(ws.mitre_selected)
  const alertIds = new Set(ws.alert_detail.techniques.map((t) => t.id))
  const toggle = async (id: string) => {
    const next = new Set(selected)
    if (next.has(id)) next.delete(id)
    else next.add(id)
    setError(null)
    onSaved([...next])
    try {
      const r = await api.updateInvestigation(ws.public_id, { mitre_selected: [...next] })
      onSaved(r.mitre_selected)
    } catch (e) {
      onSaved([...selected])
      setError(e instanceof Error ? e.message : 'Could not save.')
    }
  }
  const q = filter.trim().toLowerCase()
  const catalog = ws.mitre_catalog.filter((t) => !q || t.id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q))
  return (
    <Panel id="mitre" n={9} title="MITRE ATT&CK Mapping"
      description="The rule suggests techniques; select the ones your evidence actually supports. For a benign or false positive, leave it empty or keep only what was observed.">
      {ws.alert_detail.techniques.length > 0 && (
        <div className="mb-3 text-xs text-fg-muted">Rule mapping: {ws.alert_detail.techniques.map((t) => <span key={t.id} className="mr-2 font-mono text-fg">{t.id} {t.name}</span>)}</div>
      )}
      <input aria-label="Filter techniques" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter techniques…"
        className="mb-2 h-8 w-full rounded-md border border-line-strong bg-surface-2 px-2.5 text-xs outline-none focus:border-accent" />
      <div className="grid max-h-64 gap-1 overflow-auto sm:grid-cols-2">
        {catalog.map((t) => (
          <label key={t.id} className={cn('flex cursor-pointer items-start gap-2 rounded px-2 py-1.5 text-xs hover:bg-surface-2', selected.has(t.id) && 'bg-accent-soft')}>
            <input type="checkbox" checked={selected.has(t.id)} disabled={!ws.can_edit} onChange={() => void toggle(t.id)} className="mt-0.5" />
            <span><span className="font-mono">{t.id}</span> {t.name}{alertIds.has(t.id) && <span className="ml-1 text-fg-subtle">(rule)</span>}
              <span className="block text-[10.5px] text-fg-subtle">{t.tactics.join(', ')}</span></span>
          </label>
        ))}
      </div>
      {error && <p className="mt-2 text-xs text-red-300" role="alert">{error}</p>}
    </Panel>
  )
}

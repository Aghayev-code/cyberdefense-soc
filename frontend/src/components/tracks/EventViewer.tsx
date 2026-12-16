import { AlertTriangle, Info, OctagonX, ScrollText, Settings2, XCircle } from 'lucide-react'
import { useMemo, useState } from 'react'
import { cn } from '../../lib/cn'
import type { WinEventRecord, WinEventSet, WinLogInfo } from '../../lib/types'
import {
  LEVEL_BOXES, LEVEL_NAME, RETENTION_LABEL, applyFilter, emptyFilter, eventXml, keywordsName, powershell, queryList, showTime,
  type EvFilter,
} from './eventViewerEngine'

const LEVEL_ICON: Record<number, typeof Info> = { 0: Info, 1: OctagonX, 2: XCircle, 3: AlertTriangle, 4: Info, 5: Info }
const LEVEL_TONE: Record<number, string> = { 0: 'text-sky-300', 1: 'text-rose-400', 2: 'text-rose-300', 3: 'text-amber-300', 4: 'text-sky-300', 5: 'text-fg-subtle' }
const field = 'rounded border border-line-strong bg-surface px-2 py-1 text-xs outline-none focus:border-accent'

function LevelCell({ level }: { level: number }) {
  const Icon = LEVEL_ICON[level] ?? Info
  return <span className={cn('inline-flex items-center gap-1 whitespace-nowrap', LEVEL_TONE[level])}><Icon className="size-3.5" aria-hidden />{LEVEL_NAME[level]}</span>
}

const kb = (n: number) => `${n.toLocaleString('en-US')} KB`

function Properties({ log, set, onClose }: { log: WinLogInfo; set: WinEventSet; onClose: () => void }) {
  return (
    <section aria-label={`Log properties: ${log.name}`} className="border-b border-line bg-surface px-3 py-2 text-xs">
      <div className="flex items-center justify-between">
        <p className="font-semibold">Log Properties — {log.name} (Type: {log.kind})</p>
        <button type="button" onClick={onClose} className="rounded border border-line px-2 py-0.5 text-[11px] text-fg-muted hover:text-fg">Close</button>
      </div>
      <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 font-mono text-[11.5px]">
        <dt className="text-fg-subtle">Full Name:</dt><dd className="break-all">{log.name}</dd>
        <dt className="text-fg-subtle">Log path:</dt><dd className="break-all">{log.path}</dd>
        <dt className="text-fg-subtle">Log size:</dt><dd>{kb(log.size_kb)}</dd>
        <dt className="text-fg-subtle">Enable logging:</dt><dd className={log.enabled ? '' : 'text-amber-300'}>{log.enabled ? 'Yes' : 'No (disabled)'}</dd>
        <dt className="text-fg-subtle">Maximum log size:</dt><dd>{kb(log.max_kb)}</dd>
        <dt className="text-fg-subtle">Events in file:</dt><dd>{log.records.toLocaleString('en-US')}</dd>
        <dt className="text-fg-subtle">Oldest event:</dt><dd>{log.oldest ? `${showTime(log.oldest, set.utc_offset)} (local) · ${showTime(log.oldest, 0, true)} UTC` : '—'}</dd>
      </dl>
      <fieldset className="mt-2" disabled>
        <legend className="text-fg-subtle">When maximum event log size is reached:</legend>
        {(['overwrite', 'archive', 'keep'] as const).map((r) => (
          <label key={r} className="mt-0.5 flex items-center gap-1.5"><input type="radio" readOnly checked={log.retention === r} name={`ret-${log.name}`} />{RETENTION_LABEL[r]}</label>
        ))}
      </fieldset>
      <p className="mt-1 text-[11px] text-fg-subtle" lang="az">Simulyatorda xassələr yalnız oxunur.</p>
    </section>
  )
}

function Detail({ e, set, utc }: { e: WinEventRecord; set: WinEventSet; utc: boolean }) {
  const [tab, setTab] = useState<'general' | 'details' | 'xml'>('general')
  const rows: [string, string][] = [
    ['Log Name', e.channel], ['Source', e.provider], ['Event ID', String(e.eid)], ['Level', LEVEL_NAME[e.level] ?? String(e.level)],
    ['User', e.user], ['OpCode', e.opcode], ['Logged', `${showTime(e.time, set.utc_offset, utc)}${utc ? ' UTC' : ''}`],
    ['Task Category', e.task], ['Keywords', keywordsName(e.keywords)], ['Computer', set.computer], ['Record ID', String(e.rid)],
  ]
  return (
    <section aria-label={`Event ${e.eid}, record ${e.rid}`} className="border-t border-line bg-surface">
      <div role="tablist" aria-label="Event detail view" className="flex gap-1 border-b border-line px-2 pt-1.5 text-xs">
        {([['general', 'General'], ['details', 'Details'], ['xml', 'XML View']] as const).map(([k, label]) => (
          <button key={k} type="button" role="tab" aria-selected={tab === k} onClick={() => setTab(k)}
            className={cn('rounded-t border border-b-0 px-2 py-1', tab === k ? 'border-line bg-surface-2 text-fg' : 'border-transparent text-fg-muted hover:text-fg')}>{label}</button>
        ))}
        <span className="ml-auto self-center text-[11px] text-fg-subtle">Event {e.eid}, {e.provider}</span>
      </div>
      <div className="max-h-72 overflow-auto px-3 py-2">
        {tab === 'general' && (
          <>
            <pre className="whitespace-pre-wrap break-words font-mono text-[11.5px] leading-relaxed text-fg-muted">{e.message}</pre>
            <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 border-t border-line pt-2 text-[11.5px] sm:grid-cols-[auto_1fr_auto_1fr]">
              {rows.map(([k, v]) => <div key={k} className="contents"><dt className="text-fg-subtle">{k}:</dt><dd className="break-all font-mono">{v || '—'}</dd></div>)}
            </dl>
          </>
        )}
        {tab === 'details' && (
          <table className="w-full font-mono text-[11.5px]">
            <caption className="text-left text-[11px] text-fg-subtle">EventData ({e.data.length} fields)</caption>
            <tbody>
              {e.data.map(([k, v], i) => (
                <tr key={k + i} className="border-t border-line align-top"><th scope="row" className="whitespace-nowrap py-0.5 pr-3 text-left font-normal text-fg-subtle">{k}</th><td className="whitespace-pre-wrap break-all py-0.5">{v === '' ? <span className="text-amber-300">(empty)</span> : v}</td></tr>
              ))}
              {!e.data.length && <tr><td className="py-1 text-fg-subtle">No EventData.</td></tr>}
            </tbody>
          </table>
        )}
        {tab === 'xml' && <pre aria-label="Event XML" className="overflow-x-auto font-mono text-[11px] leading-relaxed text-fg-muted">{eventXml(e, set.computer)}</pre>}
      </div>
    </section>
  )
}

/**
 * Event Viewer simulator: a log tree, "Filter Current Log", the event list, General / Details / XML views, log
 * properties and the equivalent Get-WinEvent or XPath query of the current filter. Synthetic data only.
 */
export function EventViewer({ set }: { set: WinEventSet }) {
  const groups = useMemo(() => [...new Set(set.logs.map((l) => l.group))], [set.logs])
  const counts = useMemo(() => {
    const c: Record<string, number> = {}
    for (const e of set.events) c[e.channel] = (c[e.channel] ?? 0) + 1
    return c
  }, [set.events])
  const [f, setF] = useState<EvFilter>(() => emptyFilter(set.logs.find((l) => l.name === 'Security')?.name ?? set.logs[0]?.name ?? ''))
  const [utc, setUtc] = useState(false)
  const [sel, setSel] = useState<number | null>(null)
  const [props, setProps] = useState(false)
  const [query, setQuery] = useState<'ps' | 'xml'>('ps')
  const log = set.logs.find((l) => l.name === f.channel) ?? set.logs[0]!
  const { events, error } = applyFilter(set, f)
  const sources = [...new Set(set.events.filter((e) => e.channel === f.channel).map((e) => e.provider))]
  const selected = events.find((e) => e.rid === sel) ?? null
  const filtered = !!(f.ids || f.levels.length || f.source || f.user || f.from || f.to || f.find)
  const set1 = (patch: Partial<EvFilter>) => setF((x) => ({ ...x, ...patch }))

  return (
    <section aria-label="Event Viewer simulator" className="min-w-0 overflow-hidden rounded-lg border border-line">
      <div className="flex flex-wrap items-center gap-2 border-b border-line bg-surface-2 px-3 py-1.5">
        <ScrollText className="size-4 text-accent" aria-hidden />
        <span className="min-w-0 truncate font-mono text-xs text-fg-muted">Event Viewer (simulator) — {set.computer}</span>
        <span className="rounded border border-line px-1.5 text-[10px] uppercase tracking-wide text-fg-subtle">Synthetic</span>
        <label className="ml-auto flex items-center gap-1.5 text-[11px] text-fg-muted">
          <input type="checkbox" checked={utc} onChange={(e) => setUtc(e.target.checked)} /> Show times in UTC
        </label>
      </div>

      <div className="flex flex-wrap items-end gap-2 border-b border-line px-3 py-2">
        <label className="flex min-w-0 flex-1 flex-col text-[11px] text-fg-subtle">Log
          <select aria-label="Log" value={f.channel} onChange={(e) => { setF(emptyFilter(e.target.value)); setSel(null); setProps(false) }} className={cn(field, 'mt-0.5 min-w-0 font-mono')}>
            {groups.map((g) => (
              <optgroup key={g} label={g}>
                {set.logs.filter((l) => l.group === g).map((l) => <option key={l.name} value={l.name}>{l.name} ({counts[l.name] ?? 0}){l.enabled ? '' : ' — disabled'}</option>)}
              </optgroup>
            ))}
          </select>
        </label>
        <button type="button" onClick={() => setProps((p) => !p)} aria-expanded={props} className="inline-flex items-center gap-1 rounded border border-line px-2 py-1 text-xs text-fg-muted hover:text-fg">
          <Settings2 className="size-3.5" aria-hidden />Properties
        </button>
      </div>
      {props && <Properties log={log} set={set} onClose={() => setProps(false)} />}

      <details open className="border-b border-line px-3 py-2">
        <summary className="cursor-pointer text-xs font-medium">Filter Current Log</summary>
        <div className="mt-2 grid gap-2 sm:grid-cols-2">
          <label className="flex flex-col text-[11px] text-fg-subtle">Event IDs
            <input aria-label="Event IDs" value={f.ids} onChange={(e) => set1({ ids: e.target.value })} spellCheck={false} placeholder="4624,4625,4670-4672,-4634"
              className={cn(field, 'mt-0.5 font-mono', error && 'border-rose-700')} />
          </label>
          <label className="flex flex-col text-[11px] text-fg-subtle">Event source
            <select aria-label="Event source" value={f.source} onChange={(e) => set1({ source: e.target.value })} className={cn(field, 'mt-0.5')}>
              <option value="">&lt;All Event Sources&gt;</option>
              {sources.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </label>
          <label className="flex flex-col text-[11px] text-fg-subtle">User (account name)
            <input aria-label="User" value={f.user} onChange={(e) => set1({ user: e.target.value })} spellCheck={false} placeholder="a.karimova" className={cn(field, 'mt-0.5 font-mono')} />
          </label>
          <label className="flex flex-col text-[11px] text-fg-subtle">Find (message text)
            <input aria-label="Find" value={f.find} onChange={(e) => set1({ find: e.target.value })} spellCheck={false} placeholder="powershell" className={cn(field, 'mt-0.5 font-mono')} />
          </label>
          <label className="flex flex-col text-[11px] text-fg-subtle">From — {set.tz_name}
            <input aria-label="From" type="datetime-local" step={1} value={f.from} onChange={(e) => set1({ from: e.target.value })} className={cn(field, 'mt-0.5')} />
          </label>
          <label className="flex flex-col text-[11px] text-fg-subtle">To — {set.tz_name}
            <input aria-label="To" type="datetime-local" step={1} value={f.to} onChange={(e) => set1({ to: e.target.value })} className={cn(field, 'mt-0.5')} />
          </label>
        </div>
        <fieldset className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
          <legend className="sr-only">Event level</legend>
          <span className="text-[11px] text-fg-subtle">Event level:</span>
          {LEVEL_BOXES.map((b) => (
            <label key={b.key} className="flex items-center gap-1">
              <input type="checkbox" checked={f.levels.includes(b.key)}
                onChange={(e) => set1({ levels: e.target.checked ? [...f.levels, b.key] : f.levels.filter((x) => x !== b.key) })} />{b.label}
            </label>
          ))}
          {filtered && <button type="button" onClick={() => { setF(emptyFilter(f.channel)); setSel(null) }} className="ml-auto rounded border border-line px-2 py-0.5 text-[11px] text-fg-muted hover:text-fg">Clear Filter</button>}
        </fieldset>
        {error && <p role="alert" className="mt-1 text-[11px] text-rose-300" lang="az">{error}</p>}
      </details>

      <p className="border-b border-line px-3 py-1 text-[11px] text-fg-subtle" aria-live="polite">
        {log.name}: {filtered ? `Filtered: showing ${events.length} of ${counts[log.name] ?? 0}` : `Number of events: ${events.length}`}
        {!log.enabled && <span className="ml-2 text-amber-300" lang="az">Bu log söndürülüb (Enable logging: No): heç nə yazılmır.</span>}
      </p>
      <div className="max-h-64 overflow-auto">
        <table className="w-full text-[11.5px]">
          <thead className="sticky top-0 bg-surface-2 text-left text-fg-subtle">
            <tr className="[&>th]:px-2 [&>th]:py-1 [&>th]:font-medium [&>th]:whitespace-nowrap"><th>Level</th><th>Date and Time{utc ? ' (UTC)' : ''}</th><th>Source</th><th>Event ID</th><th>Task Category</th></tr>
          </thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.channel + e.rid} onClick={() => setSel(e.rid)} aria-selected={sel === e.rid} tabIndex={0}
                onKeyDown={(k) => { if (k.key === 'Enter' || k.key === ' ') { k.preventDefault(); setSel(e.rid) } }}
                className={cn('cursor-pointer border-t border-line [&>td]:px-2 [&>td]:py-1', sel === e.rid ? 'bg-accent-soft' : 'hover:bg-surface-2')}>
                <td><LevelCell level={e.level} /></td>
                <td className="whitespace-nowrap font-mono">{showTime(e.time, set.utc_offset, utc)}</td>
                <td className="max-w-[12rem] truncate" title={e.provider}>{e.provider}</td>
                <td className="font-mono">{e.eid}</td>
                <td className="whitespace-nowrap">{e.task}</td>
              </tr>
            ))}
            {!events.length && <tr><td colSpan={5} className="px-2 py-3 text-center text-fg-subtle" lang="az">{error ? 'Filtr düzgün deyil.' : 'Filtrə uyğun hadisə yoxdur.'}</td></tr>}
          </tbody>
        </table>
      </div>
      {selected && <Detail key={selected.channel + selected.rid} e={selected} set={set} utc={utc} />}

      <section aria-label="Equivalent query" className="border-t border-line bg-surface-2/50 px-3 py-2">
        <div className="flex flex-wrap items-center gap-2">
          <p className="text-[11px] font-semibold uppercase tracking-wide text-fg-subtle">Equivalent query</p>
          {(['ps', 'xml'] as const).map((k) => (
            <button key={k} type="button" aria-pressed={query === k} onClick={() => setQuery(k)}
              className={cn('rounded border px-1.5 py-0.5 text-[11px]', query === k ? 'border-accent text-fg' : 'border-line text-fg-muted hover:text-fg')}>{k === 'ps' ? 'PowerShell' : 'XML (XPath)'}</button>
          ))}
        </div>
        <pre aria-label={query === 'ps' ? 'PowerShell query' : 'XPath query'} className="mt-1 overflow-x-auto whitespace-pre-wrap break-all font-mono text-[11px] text-fg-muted">{error ? '—' : query === 'ps' ? powershell(f, set.utc_offset) : queryList(f, set.utc_offset)}</pre>
        <details className="mt-1 text-[11px] text-fg-subtle" lang="az">
          <summary className="cursor-pointer">Simulyatorda nə dəstəklənir?</summary>
          <ul className="mt-1 list-disc space-y-0.5 pl-4">
            <li>Event IDs: siyahı <code>4624,4625</code>, aralıq <code>4670-4672</code>, istisna <code>-4634</code>.</li>
            <li>Level: Information həm Level 4-ü, həm də Level 0-ı (Security audit) göstərir, Event Viewer-dəki kimi.</li>
            <li>User: hesab adını User sütununda və EventData-dakı *UserName / User sahələrində axtarır. Event Viewer-in öz User filtri yalnız System/Security/@UserID-yə baxır; ona görə sorğuda <code>EventData[Data=...]</code> istifadə olunur.</li>
            <li>From / To kompüterin yerli vaxtıdır ({set.tz_name}); XPath-da UTC-yə çevrilir.</li>
            <li>Find yalnız mesaj mətnində və sahələrdə axtarır; XPath-a çevrilmir, PowerShell-də Where-Object kimi göstərilir.</li>
            <li>Keywords, Computer və Custom Views simulyatorda yoxdur. Real sistemə heç bir sorğu getmir.</li>
          </ul>
        </details>
        {set.note && <p className="mt-1 text-[11px] text-fg-subtle" lang="az">{set.note}</p>}
      </section>
    </section>
  )
}

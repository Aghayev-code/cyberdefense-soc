import { Download, FileUp, FlaskConical, PlayCircle } from 'lucide-react'
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { CATEGORIES, CATEGORY_LABEL } from '../../config/soc'
import { api, ApiError } from '../../lib/api'
import { formatBytes, formatNumber, formatTimestamp } from '../../lib/format'
import type { BatchSummary, IngestionOptions, LogCategory, Page, SampleDataset } from '../../lib/types'
import { TimezoneSelect } from '../profile/TimezoneSelect'
import { OriginBadge } from '../soc/badges'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { Card } from '../ui/Card'
import { EmptyState } from '../ui/EmptyState'
import { Field, Input, Select } from '../ui/Field'
import { Pagination } from '../ui/Pagination'
import { BatchStatusText } from './BatchStatus'

const HISTORY_PAGE = 15

export function IngestionTab({ timeZone, canIngest, onOpenBatch, refreshKey }: {
  timeZone: string
  canIngest: boolean
  onOpenBatch: (id: string) => void
  refreshKey: number
}) {
  const [options, setOptions] = useState<IngestionOptions | null>(null)
  const [history, setHistory] = useState<Page<BatchSummary> | null>(null)
  const [historyPage, setHistoryPage] = useState(1)
  const [samples, setSamples] = useState<SampleDataset[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [changes, setChanges] = useState(0)

  useEffect(() => {
    api.ingestionOptions().then(setOptions, (e: Error) => setError(e.message))
  }, [])
  useEffect(() => {
    api.samples().then(setSamples, (e: Error) => setError(e.message))
  }, [changes, refreshKey])
  useEffect(() => {
    api.batches(historyPage, HISTORY_PAGE).then(setHistory, (e: Error) => setError(e.message))
  }, [historyPage, changes, refreshKey])

  const changed = useCallback(() => setChanges((c) => c + 1), [])

  return (
    <div className="space-y-4">
      {error && <Callout tone="error">{error}</Callout>}
      <Callout tone="info">
        Only upload synthetic logs or logs from an authorized lab environment. Files are parsed and stored as data; nothing in them
        is executed. Each record is validated, normalized to a common schema and kept with its original raw text.
      </Callout>
      {canIngest && options && (
        <div className="grid gap-4 xl:grid-cols-2">
          <UploadCard options={options} timeZone={timeZone} onDone={changed} onOpenBatch={onOpenBatch} />
          <GeneratorCard options={options} onDone={changed} onOpenBatch={onOpenBatch} />
        </div>
      )}
      {!canIngest && <Callout tone="warning">Your role can view ingested data but cannot ingest logs.</Callout>}

      <Card title="Synthetic sample datasets" description="Curated lab datasets in each supported log format. Each includes a few deliberately malformed records so you can see how the pipeline reports rejections." bodyClassName="p-0">
        {!samples ? null : (
          <ul className="divide-y divide-line">
            {samples.map((s) => <SampleRow key={s.key} sample={s} canIngest={canIngest} onDone={changed} onOpenBatch={onOpenBatch} />)}
          </ul>
        )}
      </Card>

      <Card title="Ingestion history" description="Every upload, sample load and generator run, including failed attempts." bodyClassName="p-0">
        {history && history.items.length === 0 ? (
          <EmptyState icon={FileUp} title="No ingestion yet">Uploaded files, loaded samples and generator runs will be listed here.</EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
                  <th className="px-4 py-2 font-medium">Batch</th>
                  <th className="px-2 py-2 font-medium">File</th>
                  <th className="px-2 py-2 font-medium">Source</th>
                  <th className="px-2 py-2 font-medium">Origin</th>
                  <th className="px-2 py-2 text-right font-medium">Accepted</th>
                  <th className="px-2 py-2 text-right font-medium">Rejected</th>
                  <th className="px-2 py-2 font-medium">Status</th>
                  <th className="px-4 py-2 font-medium">Ingested</th>
                </tr>
              </thead>
              <tbody>
                {history?.items.map((b) => (
                  <tr key={b.public_id} className="cursor-pointer border-b border-line/60 last:border-0 hover:bg-surface-2"
                    tabIndex={0} onClick={() => onOpenBatch(b.public_id)} onKeyDown={(e) => e.key === 'Enter' && onOpenBatch(b.public_id)}>
                    <td className="px-4 py-1.5 font-mono text-xs text-accent">{b.public_id}</td>
                    <td className="max-w-56 truncate px-2 py-1.5 font-mono text-xs" title={b.filename}>{b.filename}</td>
                    <td className="whitespace-nowrap px-2 py-1.5 text-xs text-fg-muted">{CATEGORY_LABEL[b.category]}</td>
                    <td className="px-2 py-1.5"><OriginBadge origin={b.origin} /></td>
                    <td className="px-2 py-1.5 text-right tabular-nums">{formatNumber(b.accepted_records)}</td>
                    <td className={`px-2 py-1.5 text-right tabular-nums ${b.rejected_records ? 'text-rose-300' : 'text-fg-subtle'}`}>{formatNumber(b.rejected_records)}</td>
                    <td className="px-2 py-1.5"><BatchStatusText status={b.status} /></td>
                    <td className="whitespace-nowrap px-4 py-1.5 text-xs text-fg-muted">
                      {formatTimestamp(b.started_at, timeZone)} · {b.uploaded_by_name ?? '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {history && history.total > HISTORY_PAGE && (
          <div className="border-t border-line px-4 py-2">
            <Pagination page={historyPage} pageSize={HISTORY_PAGE} total={history.total} onPage={setHistoryPage} />
          </div>
        )}
      </Card>
    </div>
  )
}

function ResultCallout({ batch, onOpenBatch }: { batch: BatchSummary; onOpenBatch: (id: string) => void }) {
  return (
    <Callout tone={batch.rejected_records ? 'warning' : 'success'} title={`${batch.public_id}: ${batch.filename}`}>
      <p>
        {formatNumber(batch.total_records)} records read · {formatNumber(batch.accepted_records)} accepted ·{' '}
        {formatNumber(batch.rejected_records)} rejected · {formatNumber(batch.warning_records)} with warnings ·{' '}
        {formatNumber(batch.alerts_created)} alert(s) raised
      </p>
      <p className="mt-1 flex flex-wrap gap-3">
        <Link to={`/logs?batch=${batch.public_id}`} className="underline">View events</Link>
        <button type="button" className="underline" onClick={() => onOpenBatch(batch.public_id)}>
          {batch.rejected_records ? 'View rejected records' : 'Batch details'}
        </button>
      </p>
    </Callout>
  )
}

function UploadCard({ options, timeZone, onDone, onOpenBatch }: {
  options: IngestionOptions
  timeZone: string
  onDone: () => void
  onOpenBatch: (id: string) => void
}) {
  const fileInput = useRef<HTMLInputElement>(null)
  const [file, setFile] = useState<File | null>(null)
  const [category, setCategory] = useState<LogCategory | ''>('')
  const [format, setFormat] = useState('')
  const [tz, setTz] = useState(timeZone)
  const [host, setHost] = useState('')
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<BatchSummary | null>(null)
  const [error, setError] = useState<{ message: string; batchId?: string } | null>(null)
  const [duplicate, setDuplicate] = useState<string | null>(null)

  const submit = async (e: FormEvent, allowDuplicate = false) => {
    e.preventDefault()
    setError(null)
    setResult(null)
    if (!file || !category) {
      setError({ message: 'Choose a file and the log source it came from.' })
      return
    }
    if (file.size > options.max_upload_bytes) {
      setError({ message: `The file is ${formatBytes(file.size)}; the limit is ${formatBytes(options.max_upload_bytes)}.` })
      return
    }
    const form = new FormData()
    form.append('file', file)
    form.append('category', category)
    if (format) form.append('file_format', format)
    form.append('default_timezone', tz)
    if (host.trim()) form.append('default_hostname', host.trim())
    if (allowDuplicate) form.append('allow_duplicate', 'true')
    setBusy(true)
    try {
      const batch = await api.upload(form)
      setResult(batch)
      setDuplicate(null)
      setFile(null)
      if (fileInput.current) fileInput.current.value = ''
      onDone()
    } catch (err) {
      if (err instanceof ApiError && err.code === 'duplicate_file') setDuplicate(err.message)
      else if (err instanceof ApiError) {
        setError({ message: err.message, batchId: typeof err.extra.batch_id === 'string' ? err.extra.batch_id : undefined })
        if (err.code === 'ingestion_failed') onDone()
      } else setError({ message: 'Upload failed.' })
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title="Upload log file" description={`JSON / JSON Lines, CSV or plain text (${options.accepted_extensions.join(' ')}), up to ${formatBytes(options.max_upload_bytes)} and ${formatNumber(options.max_records_per_upload)} records.`}>
      <form className="space-y-3" onSubmit={(e) => void submit(e)}>
        <Field label="File" htmlFor="upload-file">
          <input id="upload-file" ref={fileInput} type="file" accept={options.accepted_extensions.join(',')}
            onChange={(e) => { setFile(e.target.files?.[0] ?? null); setDuplicate(null); setResult(null); setError(null) }}
            className="block w-full text-sm text-fg-muted file:mr-3 file:rounded-md file:border file:border-line-strong file:bg-surface-2 file:px-3 file:py-1.5 file:text-sm file:text-fg" />
        </Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Log source" htmlFor="upload-category">
            <Select id="upload-category" value={category} onChange={(e) => setCategory(e.target.value as LogCategory)} required>
              <option value="">Select…</option>
              {options.categories.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
            </Select>
          </Field>
          <Field label="Format" htmlFor="upload-format" hint="Auto-detected from the file extension.">
            <Select id="upload-format" value={format} onChange={(e) => setFormat(e.target.value)}>
              <option value="">Auto-detect</option>
              {options.formats.map((f) => <option key={f} value={f}>{f === 'text' ? 'Plain text' : f.toUpperCase()}</option>)}
            </Select>
          </Field>
          <Field label="Timezone for timestamps without offset" htmlFor="upload-tz" hint="Used only when a record has no UTC offset (e.g. syslog).">
            <TimezoneSelect id="upload-tz" value={tz} onChange={setTz} />
          </Field>
          <Field label="Default hostname (optional)" htmlFor="upload-host" hint="Applied when records do not name a host (e.g. web access logs).">
            <Input id="upload-host" value={host} onChange={(e) => setHost(e.target.value)} maxLength={255} placeholder="WEB-01" />
          </Field>
        </div>
        {duplicate ? (
          <Callout tone="warning" title="Duplicate file">
            <p>{duplicate}</p>
            <div className="mt-2 flex gap-2">
              <Button size="sm" variant="secondary" loading={busy} onClick={(e) => void submit(e, true)}>Ingest anyway</Button>
              <Button size="sm" variant="ghost" onClick={() => setDuplicate(null)}>Cancel</Button>
            </div>
          </Callout>
        ) : (
          <Button type="submit" loading={busy} disabled={!file || !category}>
            <FileUp className="size-4" aria-hidden /> Upload and parse
          </Button>
        )}
        {error && (
          <Callout tone="error">
            {error.message}
            {error.batchId && (
              <button type="button" className="ml-1 underline" onClick={() => onOpenBatch(error.batchId!)}>View rejected records</button>
            )}
          </Callout>
        )}
        {result && <ResultCallout batch={result} onOpenBatch={onOpenBatch} />}
      </form>
    </Card>
  )
}

function GeneratorCard({ options, onDone, onOpenBatch }: { options: IngestionOptions; onDone: () => void; onOpenBatch: (id: string) => void }) {
  const [hours, setHours] = useState(24)
  const [intensity, setIntensity] = useState<'low' | 'normal' | 'high'>('normal')
  const [cats, setCats] = useState<LogCategory[]>(CATEGORIES)
  const [seed, setSeed] = useState('')
  const [activity, setActivity] = useState(0)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<{ batches: BatchSummary[]; total_accepted: number; simulated_activity: number; alerts_created: number } | null>(null)

  const estimate = Math.floor(cats.reduce((s, c) => s + options.generator_intensity[intensity] * (options.generator_category_share[c] ?? 0), 0) * hours)
  const tooMany = estimate > options.max_generated_events
  const seedValid = seed === '' || /^\d{1,9}$/.test(seed)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    setResult(null)
    try {
      const r = await api.generate({ hours, intensity, categories: cats, simulated_activity: activity, ...(seed ? { seed: Number(seed) } : {}) })
      setResult(r)
      onDone()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Generation failed.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title="Generate lab traffic" description="Creates realistic background activity for the fictional organization, in each source's native log format, and runs it through the same parser. Only documentation-range (RFC 5737) external IPs are used.">
      <form className="space-y-3" onSubmit={(e) => void submit(e)}>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Time window (hours back)" htmlFor="gen-hours">
            <Input id="gen-hours" type="number" min={1} max={72} value={hours}
              onChange={(e) => setHours(Math.min(72, Math.max(1, Number(e.target.value) || 1)))} />
          </Field>
          <Field label="Intensity" htmlFor="gen-intensity">
            <Select id="gen-intensity" value={intensity} onChange={(e) => setIntensity(e.target.value as typeof intensity)}>
              {(Object.keys(options.generator_intensity) as (keyof IngestionOptions['generator_intensity'])[]).map((k) => (
                <option key={k} value={k}>{k[0]!.toUpperCase() + k.slice(1)} · {formatNumber(options.generator_intensity[k])}/h</option>
              ))}
            </Select>
          </Field>
          <Field label="Seed (optional)" htmlFor="gen-seed" hint="Same seed → same data." error={seedValid ? null : 'Digits only.'}>
            <Input id="gen-seed" inputMode="numeric" value={seed} onChange={(e) => setSeed(e.target.value.trim())} placeholder="random" />
          </Field>
        </div>
        <Field label="Simulated security activity" htmlFor="gen-activity"
          hint="Mixes undisclosed security-relevant activity into the traffic: some malicious, some benign. Nothing tells you which; that is what triage is for.">
          <Select id="gen-activity" value={activity} onChange={(e) => setActivity(Number(e.target.value))}>
            <option value={0}>None (background traffic only)</option>
            {[1, 2, 3, 4, 5, 6].map((n) => <option key={n} value={n}>{n} unlabelled activit{n === 1 ? 'y' : 'ies'}</option>)}
          </Select>
        </Field>
        <fieldset>
          <legend className="mb-1.5 text-xs font-medium text-fg-muted">Log sources</legend>
          <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
            {CATEGORIES.map((c) => (
              <label key={c} className="flex items-center gap-2 text-xs text-fg">
                <input type="checkbox" checked={cats.includes(c)} className="accent-sky-500"
                  onChange={() => setCats((v) => (v.includes(c) ? v.filter((x) => x !== c) : [...v, c]))} />
                {CATEGORY_LABEL[c]}
              </label>
            ))}
          </div>
        </fieldset>
        <p className={`text-xs ${tooMany ? 'text-rose-300' : 'text-fg-subtle'}`}>
          About {formatNumber(estimate)} events, ending about 15 minutes ago.
          {tooMany && ` The limit is ${formatNumber(options.max_generated_events)}; shorten the window or lower the intensity.`}
        </p>
        <Button type="submit" loading={busy} disabled={cats.length === 0 || tooMany || !seedValid}>
          <FlaskConical className="size-4" aria-hidden /> Generate
        </Button>
        {error && <Callout tone="error">{error}</Callout>}
        {result && (
          <Callout tone="success" title={`${formatNumber(result.total_accepted)} events generated`}>
            <ul className="space-y-0.5 text-xs">
              {result.batches.map((b) => (
                <li key={b.public_id}>
                  <button type="button" className="font-mono underline" onClick={() => onOpenBatch(b.public_id)}>{b.public_id}</button>{' '}
                  {CATEGORY_LABEL[b.category]}: {formatNumber(b.accepted_records)} events
                </li>
              ))}
            </ul>
            <p className="mt-1 text-xs">
              Detection rules ran on the new data and raised {formatNumber(result.alerts_created)} alert(s).
            </p>
            <div className="mt-1 flex gap-3 text-xs">
              <Link to="/logs?origin=generated" className="underline">View generated events</Link>
              {result.alerts_created > 0 && <Link to="/alerts" className="underline">Open alert queue</Link>}
            </div>
          </Callout>
        )}
      </form>
    </Card>
  )
}

function SampleRow({ sample, canIngest, onDone, onOpenBatch }: {
  sample: SampleDataset
  canIngest: boolean
  onDone: () => void
  onOpenBatch: (id: string) => void
}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<BatchSummary | null>(null)
  const loaded = sample.loaded_batches.length > 0

  const load = async () => {
    setBusy(true)
    setError(null)
    try {
      setResult(await api.loadSample(sample.key))
      onDone()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Load failed.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <li className="px-5 py-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 max-w-3xl">
          <p className="text-sm font-medium">{sample.title}</p>
          <p className="mt-0.5 text-xs text-fg-muted">{sample.description}</p>
          <p className="mt-1 font-mono text-[11px] text-fg-subtle">
            {sample.filename} · {sample.file_format.toUpperCase()} · {formatBytes(sample.size_bytes)} · {CATEGORY_LABEL[sample.category]}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <a href={api.sampleDownloadUrl(sample.key)} download className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line-strong px-3 text-xs text-fg-muted hover:text-fg">
            <Download className="size-3.5" aria-hidden /> Download
          </a>
          {loaded ? (
            <button type="button" className="font-mono text-xs text-accent hover:underline" onClick={() => onOpenBatch(sample.loaded_batches[0]!)}>
              Loaded as {sample.loaded_batches[0]}
            </button>
          ) : (
            canIngest && (
              <Button size="sm" variant="secondary" loading={busy} onClick={() => void load()}>
                <PlayCircle className="size-3.5" aria-hidden /> Load into platform
              </Button>
            )
          )}
        </div>
      </div>
      {error && <Callout tone="error" className="mt-2">{error}</Callout>}
      {result && <div className="mt-2"><ResultCallout batch={result} onOpenBatch={onOpenBatch} /></div>}
    </li>
  )
}

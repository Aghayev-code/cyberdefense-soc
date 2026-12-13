import { FileCheck2, Upload } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { CATEGORY_LABEL } from '../../config/soc'
import { api } from '../../lib/api'
import { formatNumber, formatTimestamp } from '../../lib/format'
import type { RulePreview } from '../../lib/types'
import { SeverityBadge } from '../soc/badges'
import { Button } from '../ui/Button'
import { Callout } from '../ui/Callout'
import { Card } from '../ui/Card'

const EXAMPLE = `title: Failed Logons To A Disabled Account
id: 6b0f2a7e-5d2c-4b9a-9f3e-2a1c0d4e8b71
status: experimental
description: Repeated failed logons for an account that is disabled (sub status 0xC0000072).
author: Your name
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
    SubStatus: '0xC0000072'
  timeframe: 15m
  condition: selection | count() by TargetUserName >= 3
falsepositives:
  - Former employees' devices still configured with their account
level: medium
tags:
  - attack.initial_access
  - attack.t1078
`

export function SigmaImport({ canManage, timeZone }: { canManage: boolean; timeZone: string }) {
  const [text, setText] = useState('')
  const [preview, setPreview] = useState<RulePreview | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [enable, setEnable] = useState(false)
  const [imported, setImported] = useState<string | null>(null)

  const validate = async () => {
    setBusy(true)
    setError(null)
    setPreview(null)
    setImported(null)
    try {
      setPreview(await api.validateRule(text))
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Validation failed.')
    } finally {
      setBusy(false)
    }
  }
  const doImport = async () => {
    setBusy(true)
    setError(null)
    try {
      const r = await api.importRule(text, enable)
      setImported(r.rule_id)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Import failed.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="Sigma-compatible rule" description="Paste one rule in YAML. The platform supports a practical subset of Sigma: selections with field modifiers, boolean conditions and count/sum aggregations with a timeframe.">
        <textarea
          aria-label="Rule YAML"
          value={text}
          onChange={(e) => { setText(e.target.value); setPreview(null); setImported(null) }}
          spellCheck={false}
          className="h-96 w-full resize-y rounded-md border border-line-strong bg-canvas p-3 font-mono text-xs text-fg focus:border-accent focus:outline-none"
          placeholder="title: …"
        />
        <div className="mt-3 flex flex-wrap gap-2">
          <Button onClick={() => void validate()} loading={busy} disabled={text.trim().length < 10}>
            <FileCheck2 className="size-4" aria-hidden /> Validate and preview
          </Button>
          <Button variant="ghost" onClick={() => { setText(EXAMPLE); setPreview(null); setImported(null) }}>Insert example</Button>
        </div>
        <details className="mt-4 text-xs text-fg-muted">
          <summary className="cursor-pointer text-fg">Supported syntax</summary>
          <ul className="mt-2 list-disc space-y-1 pl-4">
            <li>Required: <code>title</code>, <code>logsource</code>, <code>detection</code> (with <code>condition</code>), <code>level</code>. Optional: <code>id</code> (UUID), <code>status</code>, <code>description</code>, <code>tags</code>, <code>falsepositives</code>.</li>
            <li>Log sources: <code>product: windows</code>, <code>category: process_creation</code> (implies 4688), <code>product: linux</code>, <code>category: firewall</code>, <code>category: webserver</code>, <code>category: network_connection</code>, <code>category: application</code>.</li>
            <li>Field modifiers: <code>contains</code>, <code>startswith</code>, <code>endswith</code>, <code>re</code>, <code>all</code>, <code>cidr</code>, <code>gt/gte/lt/lte</code>; wildcards <code>*</code>. Sigma field names (EventID, TargetUserName, IpAddress, Image, CommandLine…) map to the normalized schema; unknown names match source-specific fields.</li>
            <li>Conditions: <code>and</code>, <code>or</code>, <code>not</code>, parentheses, <code>1 of sel*</code>, <code>all of them</code>.</li>
            <li>Aggregation: <code>selection | count() by TargetUserName {'>='} 5</code>, <code>count(field)</code> = distinct values, <code>sum(bytes_out)</code>; requires <code>timeframe</code>.</li>
          </ul>
        </details>
      </Card>
      <div className="space-y-4">
        {error && <Callout tone="error" title="The rule is not valid">{error}</Callout>}
        {!preview && !error && (
          <Callout tone="info">Validation never creates anything. It parses the rule and runs it read-only against the events already stored, so you can see what it would match before it is deployed.</Callout>
        )}
        {preview && (
          <Card title={preview.title} description={`${CATEGORY_LABEL[preview.category]} · ${preview.logic}`}>
            <div className="grid grid-cols-3 gap-3 text-center">
              <Stat label="Events in scope" value={preview.events_in_scope} />
              <Stat label="Events matched" value={preview.events_matched} />
              <Stat label="Alerts it would raise" value={preview.alerts_would_be_created} />
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
              <SeverityBadge severity={preview.level} />
              <span className="text-fg-subtle">status {preview.status}</span>
              {preview.mitre.map((m) => <span key={m.id} className="rounded border border-line-strong px-1 font-mono text-[10.5px] text-fg-muted" title={m.name}>{m.id}</span>)}
            </div>
            {preview.sample_matches.length > 0 && (
              <div className="mt-3">
                <h4 className="mb-1 text-[11px] uppercase tracking-wider text-fg-subtle">Sample matches</h4>
                <ul className="max-h-48 space-y-1 overflow-y-auto text-xs">
                  {preview.sample_matches.map((m) => (
                    <li key={m.public_id} className="truncate">
                      <Link to={`/logs?event=${m.public_id}`} className="font-mono text-accent hover:underline">{formatTimestamp(m.timestamp, timeZone)}</Link>{' '}
                      <span className="text-fg-muted">{m.message}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <details className="mt-3 text-xs">
              <summary className="cursor-pointer text-fg-muted">Normalized definition</summary>
              <pre className="mt-2 max-h-64 overflow-auto rounded-md border border-line bg-canvas p-3 font-mono text-[11px] text-fg-muted">{preview.normalized_yaml}</pre>
            </details>
            <div className="mt-4 border-t border-line pt-3">
              {canManage ? (
                <div className="flex flex-wrap items-center gap-3">
                  <label className="flex items-center gap-2 text-xs">
                    <input type="checkbox" className="accent-sky-500" checked={enable} onChange={(e) => setEnable(e.target.checked)} />
                    Enable immediately
                  </label>
                  <Button onClick={() => void doImport()} loading={busy} disabled={imported !== null}>
                    <Upload className="size-4" aria-hidden /> Import rule
                  </Button>
                </div>
              ) : (
                <p className="text-xs text-fg-subtle">Deploying a rule requires the Senior SOC Analyst role. Share the validated rule with your shift lead.</p>
              )}
              {imported && (
                <Callout tone="success" className="mt-3">
                  Imported as <Link to={`/detection-rules/${imported}`} className="font-mono underline">{imported}</Link>
                  {enable ? ' and enabled. It runs on the next ingestion.' : ' (disabled). Enable it from the rule page when ready.'}
                </Callout>
              )}
            </div>
          </Card>
        )}
      </div>
    </div>
  )
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-md border border-line px-2 py-2">
      <div className="text-lg font-semibold tabular-nums">{formatNumber(value)}</div>
      <div className="text-[11px] text-fg-subtle">{label}</div>
    </div>
  )
}

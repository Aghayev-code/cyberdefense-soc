import { ArrowLeft, Download, Play, Trash2 } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { EnabledText, SourceBadge } from '../components/rules/RuleBadges'
import { CONFIDENCE_LABEL } from '../config/rules'
import { SeverityBadge } from '../components/soc/badges'
import { TechniqueCard } from '../components/soc/TechniqueCard'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Card } from '../components/ui/Card'
import { Field, Input, Select } from '../components/ui/Field'
import { Spinner } from '../components/ui/Spinner'
import { CATEGORY_LABEL, SEVERITIES, SEVERITY_LABEL } from '../config/soc'
import { api } from '../lib/api'
import { formatDateTime, humanize, timeAgo } from '../lib/format'
import type { RuleDetail, RuleUpdate, Severity } from '../lib/types'

const UNITS: { label: string; seconds: number }[] = [
  { label: 'minutes', seconds: 60 },
  { label: 'hours', seconds: 3600 },
]

function splitTimeframe(s: number): { value: number; unit: number } {
  return s % 3600 === 0 ? { value: s / 3600, unit: 3600 } : { value: Math.round(s / 60), unit: 60 }
}

export function RuleDetailPage() {
  const { ruleId = '' } = useParams()
  const { user } = useAuth()
  const navigate = useNavigate()
  const [rule, setRule] = useState<RuleDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [running, setRunning] = useState(false)

  const load = useCallback(() => {
    api.rule(ruleId).then(setRule, (e: Error) => setError(e.message))
  }, [ruleId])
  useEffect(load, [load])

  if (!user) return null
  const canManage = user.permissions.includes('rules:manage')
  if (error && !rule) {
    return (
      <div className="mx-auto max-w-[1400px] px-6 py-6">
        <Callout tone="error" title="Rule unavailable">{error}</Callout>
      </div>
    )
  }
  if (!rule) return <div className="flex justify-center p-16"><Spinner /></div>

  const runNow = async () => {
    setRunning(true)
    setNotice(null)
    setError(null)
    try {
      const r = await api.runDetection([rule.rule_id])
      setNotice(`${r.public_id}: ${r.events_examined} unalerted events examined, ${r.alerts_created} new alert(s).`)
      load()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Run failed.')
    } finally {
      setRunning(false)
    }
  }
  const remove = async () => {
    if (!window.confirm(`Delete imported rule ${rule.rule_id}? This cannot be undone.`)) return
    try {
      await api.deleteRule(rule.rule_id)
      navigate('/detection-rules')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Delete failed.')
    }
  }

  const selections = Object.entries(rule.detection)

  return (
    <div className="mx-auto max-w-[1400px] space-y-4 px-6 py-6">
      <Link to="/detection-rules" className="inline-flex items-center gap-1 text-xs text-fg-muted hover:text-fg">
        <ArrowLeft className="size-3.5" aria-hidden /> Detection rules
      </Link>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm text-fg-subtle">{rule.rule_id}</span>
            <SourceBadge source={rule.source} />
            <SeverityBadge severity={rule.level} />
            <EnabledText enabled={rule.enabled} />
            <span className="text-xs text-fg-subtle">v{rule.version} · {rule.status}</span>
          </div>
          <h2 className="mt-1 text-xl font-semibold">{rule.title}</h2>
          <p className="mt-1 max-w-3xl text-sm text-fg-muted">{rule.description}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <a href={api.ruleExportUrl(rule.rule_id)} className="inline-flex h-9 items-center gap-1.5 rounded-md border border-line-strong px-3 text-sm text-fg-muted hover:bg-surface-2 hover:text-fg">
            <Download className="size-4" aria-hidden /> Export YAML
          </a>
          {canManage && (
            <Button onClick={() => void runNow()} loading={running} disabled={!rule.enabled} title={rule.enabled ? undefined : 'Enable the rule to run it'}>
              <Play className="size-4" aria-hidden /> Run rule now
            </Button>
          )}
          {canManage && rule.source === 'sigma' && rule.alert_count === 0 && (
            <Button variant="danger" onClick={() => void remove()}>
              <Trash2 className="size-4" aria-hidden /> Delete
            </Button>
          )}
        </div>
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {notice && <Callout tone="success">{notice}</Callout>}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="space-y-4">
          <Card title="Detection logic" description={rule.logic}>
            <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
              <Row k="Log source">{CATEGORY_LABEL[rule.category]} ({Object.entries(rule.logsource).map(([k, v]) => `${k}: ${v}`).join(', ')})</Row>
              <Row k="Condition"><code className="font-mono text-xs">{rule.condition}</code></Row>
              <Row k="Aggregation">
                {rule.aggregation.func}({rule.aggregation.field ?? ''}){rule.aggregation.group_by.length ? ` by ${rule.aggregation.group_by.join(', ')}` : ''} {rule.aggregation.op} {rule.threshold}
              </Row>
              <Row k="Time window">{rule.timeframe}</Row>
              <Row k="Confidence">{CONFIDENCE_LABEL[rule.confidence]}</Row>
              <Row k="Author">{rule.author || 'n/a'}</Row>
              <Row k="Last evaluated">{rule.last_run_at ? timeAgo(rule.last_run_at) : 'never'}</Row>
              <Row k="Last match">{rule.last_match_at ? timeAgo(rule.last_match_at) : 'never'}</Row>
              <Row k="Updated">{formatDateTime(rule.updated_at, user.timezone)}{rule.updated_by ? ` by ${rule.updated_by}` : ''}</Row>
            </dl>
            <h4 className="mb-1 mt-4 text-[11px] uppercase tracking-wider text-fg-subtle">Selections</h4>
            <div className="overflow-x-auto rounded-md border border-line">
              <table className="w-full text-xs">
                <tbody>
                  {selections.map(([name, body]) => (
                    <tr key={name} className="border-b border-line/60 last:border-0 align-top">
                      <td className="w-40 px-3 py-2 font-mono text-accent">{name}</td>
                      <td className="px-3 py-2 font-mono text-fg-muted">
                        <SelectionBody body={body} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {rule.falsepositives.length > 0 && (
              <>
                <h4 className="mb-1 mt-4 text-[11px] uppercase tracking-wider text-fg-subtle">Known false positives</h4>
                <ul className="list-disc space-y-0.5 pl-5 text-sm text-fg-muted">
                  {rule.falsepositives.map((f) => <li key={f}>{f}</li>)}
                </ul>
              </>
            )}
          </Card>

          {rule.techniques.length > 0 && (
            <Card title="MITRE ATT&CK mapping" description="Classification reference: how the technique shows up in logs and what to verify.">
              <div className="space-y-3">
                {rule.techniques.map((t) => <TechniqueCard key={t.id} t={t} language={user.explanation_language} />)}
              </div>
            </Card>
          )}

          <Card title="Rule definition (YAML)">
            <pre className="max-h-[420px] overflow-auto rounded-md border border-line bg-canvas p-3 font-mono text-[11px] leading-relaxed text-fg-muted">{rule.yaml}</pre>
          </Card>
        </div>

        <div className="space-y-4">
          {canManage ? (
            <TuningForm rule={rule} onSaved={(r) => { setRule(r); setNotice(`Saved. Rule is now version ${r.version}.`) }} />
          ) : (
            <Card title="Tuning">
              <p className="text-sm text-fg-muted">Threshold, window and severity changes require the Senior SOC Analyst role. If this rule is noisy, document the false positive pattern in your investigation notes and raise it at handover.</p>
            </Card>
          )}
          <Card title="Recent alerts" description={`${rule.alert_count} total, ${rule.open_alert_count} open`}>
            {rule.recent_alerts.length === 0 ? (
              <p className="text-sm text-fg-subtle">This rule has not raised any alerts.</p>
            ) : (
              <ul className="space-y-2 text-sm">
                {rule.recent_alerts.map((a) => (
                  <li key={a.public_id} className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <Link to={`/alerts/${a.public_id}`} className="font-mono text-xs text-accent hover:underline">{a.public_id}</Link>
                      <p className="truncate text-xs text-fg-muted">{a.title}</p>
                    </div>
                    <div className="shrink-0 text-right text-[11px] text-fg-subtle">
                      <SeverityBadge severity={a.severity} />
                      <div className="mt-0.5">{humanize(a.status)} · {timeAgo(a.created_at)}</div>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>
      </div>
    </div>
  )
}

function fmt(v: unknown): string {
  return v === null ? 'null (field absent)' : typeof v === 'string' ? v : JSON.stringify(v)
}

/** Renders a Sigma selection (a map of field|modifier -> value(s), or a list of such maps). */
function SelectionBody({ body }: { body: unknown }) {
  const maps = Array.isArray(body) ? body : [body]
  return (
    <div className="space-y-2">
      {maps.map((m, i) => (
        <div key={i}>
          {i > 0 && <div className="mb-1 text-[10px] uppercase tracking-wider text-fg-subtle">or</div>}
          {m && typeof m === 'object' ? (
            <dl className="space-y-1">
              {Object.entries(m as Record<string, unknown>).map(([k, v]) => (
                <div key={k} className="flex flex-wrap gap-x-2">
                  <dt className="text-fg">{k}:</dt>
                  <dd className="flex flex-wrap gap-1">
                    {(Array.isArray(v) ? v : [v]).map((x, j) => (
                      <span key={j} className="rounded bg-surface-3 px-1.5">{fmt(x)}</span>
                    ))}
                  </dd>
                </div>
              ))}
            </dl>
          ) : (
            <span>{fmt(m)}</span>
          )}
        </div>
      ))}
    </div>
  )
}

function Row({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="text-[11px] uppercase tracking-wider text-fg-subtle">{k}</dt>
      <dd className="text-fg">{children}</dd>
    </div>
  )
}

function TuningForm({ rule, onSaved }: { rule: RuleDetail; onSaved: (r: RuleDetail) => void }) {
  const tf = splitTimeframe(rule.timeframe_seconds)
  const [enabled, setEnabled] = useState(rule.enabled)
  const [level, setLevel] = useState<Severity>(rule.level)
  const [confidence, setConfidence] = useState(rule.confidence)
  const [threshold, setThreshold] = useState(String(rule.threshold))
  const [tfValue, setTfValue] = useState(String(tf.value))
  const [tfUnit, setTfUnit] = useState(tf.unit)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    const body: RuleUpdate = { reason: reason.trim() }
    if (enabled !== rule.enabled) body.enabled = enabled
    if (level !== rule.level) body.level = level
    if (confidence !== rule.confidence) body.confidence = confidence
    const th = Number(threshold)
    if (!Number.isFinite(th) || th <= 0) return setError('Threshold must be a positive number.')
    if (th !== rule.threshold) body.threshold = th
    const secs = Math.round(Number(tfValue) * tfUnit)
    if (!Number.isFinite(secs) || secs < 60) return setError('Time window must be at least one minute.')
    if (secs !== rule.timeframe_seconds) body.timeframe_seconds = secs
    if (Object.keys(body).length === 1) return setError('Nothing has changed.')
    if (body.reason.length < 5) return setError('Explain why the rule is being changed (at least 5 characters).')
    setBusy(true)
    try {
      const r = await api.updateRule(rule.rule_id, body)
      setReason('')
      onSaved(r)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Update failed.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title="Tuning" description="Changes are versioned and written to the audit log with your reason.">
      <form onSubmit={(e) => void submit(e)} className="space-y-3">
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" className="accent-sky-500" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          Rule enabled
        </label>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Severity" htmlFor="t-level">
            <Select id="t-level" value={level} onChange={(e) => setLevel(e.target.value as Severity)}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
            </Select>
          </Field>
          <Field label="Confidence" htmlFor="t-conf">
            <Select id="t-conf" value={confidence} onChange={(e) => setConfidence(e.target.value as RuleDetail['confidence'])}>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
            </Select>
          </Field>
          <Field label={`Threshold (${rule.aggregation.func})`} htmlFor="t-th">
            <Input id="t-th" type="number" min={1} step="any" value={threshold} onChange={(e) => setThreshold(e.target.value)} />
          </Field>
          <Field label="Time window" htmlFor="t-tf">
            <div className="flex gap-1">
              <Input id="t-tf" type="number" min={1} value={tfValue} onChange={(e) => setTfValue(e.target.value)} />
              <Select aria-label="Time window unit" value={tfUnit} onChange={(e) => setTfUnit(Number(e.target.value))}>
                {UNITS.map((u) => <option key={u.seconds} value={u.seconds}>{u.label}</option>)}
              </Select>
            </div>
          </Field>
        </div>
        <Field label="Reason for change" htmlFor="t-reason" hint="Required. Recorded in the audit log.">
          <Input id="t-reason" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} placeholder="e.g. svc_backup lockouts during patch window are expected" />
        </Field>
        {error && <Callout tone="error">{error}</Callout>}
        <Button type="submit" loading={busy}>Save changes</Button>
      </form>
    </Card>
  )
}

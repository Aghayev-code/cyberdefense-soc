import { FlaskConical } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { Badge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Card } from '../components/ui/Card'
import { EmptyState } from '../components/ui/EmptyState'
import { Field, Input, Select } from '../components/ui/Field'
import { MentorNote } from '../components/ui/MentorNote'
import { Spinner } from '../components/ui/Spinner'
import { Tabs } from '../components/ui/Tabs'
import { api } from '../lib/api'
import { formatBytes, formatDateTime, formatNumber } from '../lib/format'
import type { LabDataset, LabEvent, LabResult, LabRule } from '../lib/types'

type SampleTab = 'tp' | 'fp' | 'fn' | 'tn'

const CLASS_BADGE = {
  true_positive: { tone: 'danger', label: 'Malicious only' },
  false_positive: { tone: 'warning', label: 'Benign only (FP)' },
  mixed: { tone: 'accent', label: 'Mixed' },
} as const

function pct(v: number | null): string {
  return v === null ? 'n/a' : `${(v * 100).toFixed(1)}%`
}

function Metric({ label, value, hint }: { label: string; value: string; hint: string }) {
  return (
    <div className="rounded-md border border-line bg-surface-2 px-4 py-3">
      <div className="text-[11px] font-semibold uppercase tracking-wider text-fg-subtle">{label}</div>
      <div className="mt-1 font-mono text-2xl tabular-nums text-fg">{value}</div>
      <div className="mt-0.5 text-[11px] text-fg-subtle">{hint}</div>
    </div>
  )
}

function Cell({ label, value, note, tone }: { label: string; value: number; note: string; tone: string }) {
  return (
    <div className={`rounded-md border px-4 py-3 ${tone}`}>
      <div className="text-[11px] font-semibold uppercase tracking-wider">{label}</div>
      <div className="mt-1 font-mono text-xl tabular-nums">{formatNumber(value)}</div>
      <div className="mt-0.5 text-[11px] opacity-80">{note}</div>
    </div>
  )
}

function summarize(e: LabEvent): string {
  const parts = [
    e.event_code && `EID ${e.event_code}`,
    e.action,
    e.status,
    e.username && `user=${e.username}`,
    e.hostname && `host=${e.hostname}`,
    e.source_ip && `src=${e.source_ip}`,
    e.destination_ip && `dst=${e.destination_ip}${e.destination_port ? `:${e.destination_port}` : ''}`,
    e.process_name && `proc=${e.process_name.split('\\').pop()}`,
    e.url && `${e.url}${e.http_status ? ` → ${e.http_status}` : ''}`,
    e.bytes_out ? `out=${formatBytes(e.bytes_out)}` : null,
  ].filter(Boolean)
  return parts.join(' · ') || e.message || '—'
}

export function DetectionLabPage() {
  const { user } = useAuth()
  const [sp, setSp] = useSearchParams()
  const [meta, setMeta] = useState<{ datasets: LabDataset[]; rules: LabRule[] } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [ruleId, setRuleId] = useState(sp.get('rule') ?? '')
  const [dataset, setDataset] = useState('LAB-DS-01')
  const [threshold, setThreshold] = useState('')
  const [windowMin, setWindowMin] = useState('')
  const [result, setResult] = useState<LabResult | null>(null)
  const [running, setRunning] = useState(false)
  const [sample, setSample] = useState<SampleTab>('fp')

  useEffect(() => {
    api.labMeta().then((m) => {
      setMeta(m)
      setRuleId((r) => r || m.rules[0]?.rule_id || '')
    }, (e: Error) => setError(e.message))
  }, [])

  if (!user) return null
  const rule = meta?.rules.find((r) => r.rule_id === ruleId)
  const isCount = rule ? !(rule.aggregation.func === 'count' && !rule.aggregation.field && rule.threshold === 1) : false

  const run = async () => {
    if (!rule) return
    setRunning(true)
    setError(null)
    try {
      const t = threshold.trim() ? Number(threshold) : null
      const w = windowMin.trim() ? Math.round(Number(windowMin) * 60) : null
      if ((t !== null && !(t >= 1)) || (w !== null && !(w >= 60 && w <= 86400))) {
        setError('The threshold must be at least 1 and the window between 1 and 1440 minutes.')
        return
      }
      const r = await api.labRun({ rule_id: rule.rule_id, dataset, threshold: t, timeframe_seconds: w })
      setResult(r)
      setSample(r.confusion.fp ? 'fp' : r.confusion.fn ? 'fn' : 'tp')
      setSp({ rule: rule.rule_id })
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setRunning(false)
    }
  }

  const c = result?.confusion
  const samples = result ? result.samples[sample] : []
  return (
    <div className="mx-auto max-w-[1400px] space-y-4 px-6 py-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-xs text-fg-subtle"><Link to="/detection-rules" className="hover:text-fg">Detection Rules</Link> / Testing Lab</p>
          <h2 className="text-xl font-semibold">Detection Rule Testing Lab</h2>
          <p className="mt-1 max-w-3xl text-sm text-fg-muted">
            Run a rule against a labeled synthetic dataset and see exactly which events it catches and misses. Datasets are generated
            in memory from lab traffic plus every simulated activity pattern; nothing is stored, executed or sent anywhere.
          </p>
        </div>
      </div>
      {error && <Callout tone="error">{error}</Callout>}
      {!meta ? <div className="flex justify-center p-10"><Spinner /></div> : (
        <div className="grid gap-4 lg:grid-cols-[340px_1fr]">
          <div className="space-y-4">
            <Card title="Test setup">
              <div className="space-y-3">
                <Field label="Rule" htmlFor="lab-rule">
                  <Select id="lab-rule" value={ruleId} onChange={(e) => { setRuleId(e.target.value); setThreshold(''); setWindowMin(''); setResult(null) }} className="w-full">
                    {meta.rules.map((r) => <option key={r.rule_id} value={r.rule_id}>{r.rule_id} · {r.title}{r.enabled ? '' : ' (disabled)'}</option>)}
                  </Select>
                </Field>
                {rule && <p className="text-xs text-fg-muted">{rule.logic}</p>}
                <Field label="Dataset" htmlFor="lab-dataset" hint={meta.datasets.find((d) => d.key === dataset)?.description}>
                  <Select id="lab-dataset" value={dataset} onChange={(e) => setDataset(e.target.value)} className="w-full">
                    {meta.datasets.map((d) => <option key={d.key} value={d.key}>{d.key} · {d.name}</option>)}
                  </Select>
                </Field>
                <div className="grid grid-cols-2 gap-3">
                  <Field label="Threshold override" htmlFor="lab-threshold" hint={rule ? `Stored: ${formatNumber(rule.threshold)}` : undefined}>
                    <Input id="lab-threshold" inputMode="decimal" value={threshold} disabled={!isCount} placeholder={isCount ? 'unchanged' : 'n/a'}
                      onChange={(e) => setThreshold(e.target.value)} />
                  </Field>
                  <Field label="Window (minutes)" htmlFor="lab-window" hint={rule ? `Stored: ${rule.timeframe_seconds / 60}` : undefined}>
                    <Input id="lab-window" inputMode="numeric" value={windowMin} placeholder="unchanged" onChange={(e) => setWindowMin(e.target.value)} />
                  </Field>
                </div>
                <p className="text-[11px] text-fg-subtle">Overrides apply to this test only. The stored rule is not changed.</p>
                <Button onClick={run} loading={running} disabled={!rule} className="w-full"><FlaskConical className="size-4" aria-hidden /> Run test</Button>
              </div>
            </Card>
            <Card title="How events are labeled">
              <ul className="list-disc space-y-1.5 pl-4 text-xs text-fg-muted">
                <li><b className="text-fg">TP</b>: malicious event the rule alerted on.</li>
                <li><b className="text-fg">FP</b>: benign event (background traffic or a legitimate look-alike) the rule alerted on.</li>
                <li><b className="text-fg">FN</b>: target event missed. Targets are malicious events from activity this rule is designed for that match its selection.</li>
                <li><b className="text-fg">TN</b>: benign event the rule did not alert on.</li>
                <li>Malicious activity the rule is not designed for is reported separately as out of scope.</li>
              </ul>
            </Card>
          </div>

          <div className="space-y-4">
            {!result ? (
              <Card><EmptyState icon={FlaskConical} title="No test run yet">Choose a rule and a dataset, then run the test.</EmptyState></Card>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
                  <Metric label="Precision" value={pct(result.precision)} hint="TP / (TP + FP): alerts that were real" />
                  <Metric label="Recall" value={pct(result.recall)} hint="TP / (TP + FN): target activity caught" />
                  <Metric label="F1 score" value={result.f1 === null ? 'n/a' : result.f1.toFixed(2)} hint="Balance of precision and recall" />
                  <Metric label="Events examined" value={formatNumber(result.events_examined)} hint={`${formatNumber(result.events_matching_selection)} matched the selection`} />
                </div>
                {result.tuned && (
                  <Callout tone="info">Tuned test: threshold {formatNumber(result.threshold)} (stored {formatNumber(result.rule.stored_threshold)}), window {result.timeframe_seconds / 60} min (stored {result.rule.stored_timeframe_seconds / 60}).</Callout>
                )}
                <Card title="Confusion matrix" description={`${result.rule.rule_id} on ${result.dataset} · ${formatNumber(result.out_of_scope_malicious)} out-of-scope malicious event(s) excluded`}>
                  <div className="grid max-w-xl grid-cols-[auto_1fr_1fr] gap-2 text-sm" role="table" aria-label="Confusion matrix">
                    <div role="row" className="contents">
                      <div />
                      <div role="columnheader" className="text-center text-[11px] uppercase tracking-wider text-fg-subtle">Alerted</div>
                      <div role="columnheader" className="text-center text-[11px] uppercase tracking-wider text-fg-subtle">Not alerted</div>
                    </div>
                    <div role="row" className="contents">
                      <div role="rowheader" className="self-center pr-2 text-[11px] uppercase tracking-wider text-fg-subtle">Malicious</div>
                      <Cell label="True positive" value={c!.tp} note="Caught" tone="border-emerald-900 bg-emerald-950/40 text-emerald-200" />
                      <Cell label="False negative" value={c!.fn} note="Missed" tone="border-rose-900 bg-rose-950/40 text-rose-200" />
                    </div>
                    <div role="row" className="contents">
                      <div role="rowheader" className="self-center pr-2 text-[11px] uppercase tracking-wider text-fg-subtle">Benign</div>
                      <Cell label="False positive" value={c!.fp} note="Noise" tone="border-amber-900 bg-amber-950/40 text-amber-200" />
                      <Cell label="True negative" value={c!.tn} note="Correctly quiet" tone="border-line bg-surface-2 text-fg-muted" />
                    </div>
                  </div>
                </Card>
                <Card title={`Alerts the rule would raise (${result.alerts.length})`} bodyClassName="p-0">
                  {result.alerts.length === 0 ? <EmptyState title="No alert would be raised on this dataset." /> : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-sm">
                        <thead className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
                          <tr><th className="px-4 py-2 font-medium">Grouped by</th><th className="px-4 py-2 font-medium">Events</th><th className="px-4 py-2 font-medium">Value</th><th className="px-4 py-2 font-medium">First seen (UTC)</th><th className="px-4 py-2 font-medium">Contents</th><th className="px-4 py-2 font-medium">Source activity</th></tr>
                        </thead>
                        <tbody className="divide-y divide-line">
                          {result.alerts.map((a, i) => (
                            <tr key={i}>
                              <td className="px-4 py-2 font-mono text-xs">{a.group.join(', ') || '—'}</td>
                              <td className="px-4 py-2 tabular-nums">{a.events}</td>
                              <td className="px-4 py-2 tabular-nums">{formatNumber(a.value)}</td>
                              <td className="px-4 py-2 text-xs">{formatDateTime(a.first_seen, 'UTC')}</td>
                              <td className="px-4 py-2"><Badge tone={CLASS_BADGE[a.classification].tone}>{CLASS_BADGE[a.classification].label}</Badge></td>
                              <td className="px-4 py-2 text-xs text-fg-muted">{[...a.patterns.map((p) => p.replaceAll('_', ' ')), a.background_events ? `${a.background_events} background event(s)` : ''].filter(Boolean).join(' · ')}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </Card>
                <Card title="Matched and unmatched events" description="Up to 25 events per class. True negatives listed are near misses: they matched the selection but not the threshold." bodyClassName="p-0">
                  <div className="px-4 pt-3">
                    <Tabs label="Event class" value={sample} onChange={setSample} tabs={[
                      { value: 'tp', label: 'True positives', count: c!.tp },
                      { value: 'fp', label: 'False positives', count: c!.fp },
                      { value: 'fn', label: 'False negatives', count: c!.fn },
                      { value: 'tn', label: 'Near misses', count: result.samples.tn.length },
                    ]} />
                  </div>
                  {samples.length === 0 ? <EmptyState title="No events in this class." /> : (
                    <ul className="divide-y divide-line">
                      {samples.map((e) => (
                        <li key={e.public_id} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-4 py-2 text-xs">
                          <span className="font-mono text-fg-subtle">{formatDateTime(e.timestamp, 'UTC')}</span>
                          <Badge tone={e.label === 'malicious' ? 'danger' : 'neutral'}>{e.label}</Badge>
                          <span className="min-w-0 flex-1 break-all font-mono text-fg-muted">{summarize(e)}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </Card>
                <MentorNote defaultLanguage={user.explanation_language}
                  az="Precision aşağıdırsa, qayda çox səs-küy yaradır – FP-lərə bax və onları zərərli fəaliyyətdən ayıran sahəni tap (məs. caller host, təsdiqlənmiş təyinat). Recall aşağıdırsa, hədd və ya pəncərə hücumu tutmaq üçün çox sərtdir. Həddi dəyişib nəticəni müqayisə et, amma unutma: bir datasetdə yaxşı görünən tuning başqasında səhv ola bilər – hər üç dataseti yoxla."
                  en="If precision is low the rule is noisy: study the false positives and find the field that separates them from malicious activity (e.g. caller host, approved destination). If recall is low the threshold or window is too strict to catch the activity. Change the threshold and compare, but remember that tuning that looks good on one dataset can be wrong on another: check all three." />
              </>
            )}
          </div>
        </div>
      )}
    </div>
  )
}

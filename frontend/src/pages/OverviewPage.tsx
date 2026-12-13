import { Activity, BellOff, Database, RefreshCw, ScrollText, Table2 } from 'lucide-react'
import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { BarList } from '../components/charts/BarList'
import { TimeBarChart, TimeTable, type SeriesDef } from '../components/charts/TimeBarChart'
import { OriginBadge, SeverityBadge } from '../components/soc/badges'
import { Button } from '../components/ui/Button'
import { Callout } from '../components/ui/Callout'
import { Card } from '../components/ui/Card'
import { EmptyState } from '../components/ui/EmptyState'
import { InfoTip } from '../components/ui/InfoTip'
import { MentorNote } from '../components/ui/MentorNote'
import { Segmented } from '../components/ui/Tabs'
import { AUDIT_ACTION_LABEL, CATEGORY_LABEL, ORIGIN_LABEL, SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL } from '../config/soc'
import { api } from '../lib/api'
import { formatDuration, formatEps, formatNumber, formatTimestamp, humanize, timeAgo } from '../lib/format'
import type { DashboardData, DashboardRange, DataOrigin } from '../lib/types'

const RANGES: { value: DashboardRange; label: string }[] = [
  { value: '24h', label: '24 hours' },
  { value: '7d', label: '7 days' },
  { value: '30d', label: '30 days' },
  { value: 'all', label: 'All time' },
]
const REFRESH_MS = 60_000

export function OverviewPage() {
  const { user } = useAuth()
  const [range, setRange] = useState<DashboardRange>('all')
  const [data, setData] = useState<DashboardData | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      setData(await api.dashboard(range))
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard.')
    } finally {
      setLoading(false)
    }
  }, [range])

  useEffect(() => {
    void load()
    const t = window.setInterval(() => void load(), REFRESH_MS)
    return () => window.clearInterval(t)
  }, [load])

  if (!user) return null
  const tz = user.timezone
  const m = data?.metrics
  const rangeText = range === 'all' ? 'all stored data' : `the last ${RANGES.find((r) => r.value === range)!.label}`
  const noData = data !== null && data.data_coverage.events_in_database === 0

  return (
    <div className="mx-auto max-w-[1400px] space-y-4 px-6 py-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">SOC Overview</h2>
          <p className="mt-1 text-xs text-fg-subtle">
            {data ? (
              <>
                {formatNumber(data.data_coverage.events_in_database)} events stored · last event{' '}
                {formatTimestamp(data.data_coverage.last_event_at, tz)} · last ingestion {timeAgo(data.data_coverage.last_ingestion_at)} ·
                updated {formatTimestamp(data.generated_at, tz).slice(11)}
              </>
            ) : (
              'Loading…'
            )}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Segmented label="Time range" options={RANGES} value={range} onChange={setRange} />
          <Button variant="secondary" size="sm" onClick={() => void load()} loading={loading} aria-label="Refresh dashboard">
            <RefreshCw className="size-3.5" aria-hidden /> Refresh
          </Button>
        </div>
      </div>

      {error && <Callout tone="error">{error}</Callout>}

      {noData && (
        <Card>
          <EmptyState icon={Database} title="No security events in the platform yet">
            The dashboard only shows values calculated from stored data. Open the{' '}
            <Link to="/logs?tab=ingestion" className="text-accent hover:underline">
              Log Explorer → Ingestion
            </Link>{' '}
            to upload a log file, load a synthetic sample dataset, or generate lab traffic.
          </EmptyState>
        </Card>
      )}

      {m && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
          <Kpi label="Total events" value={formatNumber(m.total_events)} sub={`Events with a timestamp in ${rangeText}`}
            help="Count of normalized events whose own event time falls in the selected range. Rejected records are not counted." />
          <Kpi label="Total alerts" value={formatNumber(m.total_alerts)}
            sub={m.total_alerts ? `Created in ${rangeText}` : 'Raised when detection rules match events'}
            help="Count of alerts created in the selected range, regardless of status." />
          <Kpi label="Critical alerts" value={formatNumber(m.critical_alerts)} severity="critical"
            sub={`Critical severity, ${rangeText}`} help="Alerts with severity Critical created in the selected range." />
          <Kpi label="High severity alerts" value={formatNumber(m.high_alerts)} severity="high"
            sub={`High severity, ${rangeText}`} help="Alerts with severity High created in the selected range." />
          <Kpi label="Open investigations" value={formatNumber(m.open_investigations)} sub="Current state (not time-filtered)"
            help="Investigations with status Open right now, regardless of the selected range." />
          <Kpi label="Active incidents" value={formatNumber(m.active_incidents)} sub="Active or contained, current state"
            help="Incidents whose status is Active or Contained right now." />
          <Kpi label="Resolved incidents" value={formatNumber(m.resolved_incidents)} sub={`Resolved in ${rangeText}`}
            help="Incidents with a resolution time inside the selected range." />
          <Kpi label="Avg MTTD" value={formatDuration(m.mttd_seconds)}
            sub={m.mttd_seconds === null ? 'No alerts to measure yet' : `Across ${m.mttd_sample_size} alert(s)`}
            help="Mean Time To Detect: average of (alert created − earliest triggering event time) for alerts created in the range." />
          <Kpi label="Avg MTTR" value={formatDuration(m.mttr_seconds)}
            sub={m.mttr_seconds === null ? 'No resolved incidents yet' : `Across ${m.mttr_sample_size} incident(s)`}
            help="Mean Time To Respond/Resolve: average of (incident resolved − first detection) for incidents resolved in the range." />
          <Kpi label="Events per second" value={formatEps(m.avg_eps)}
            sub={m.peak_eps ? `Peak ${formatNumber(m.peak_eps)} EPS in a single second` : 'No events in range'}
            help={`Average EPS = events in range ÷ ${range === 'all' ? 'seconds between the first and last event' : 'seconds in the range'} (${formatNumber(Math.round(m.eps_window_seconds))} s). Peak = most events sharing one second of event time.`} />
        </div>
      )}

      {data && !noData && (
        <>
          <div className="grid gap-4 xl:grid-cols-3 [&>*]:min-w-0">
            <ChartCard
              className="xl:col-span-2"
              title="Event volume"
              description={`Events per ${data.bucket} by event time (${tz}).`}
              table={<TimeTable data={data.event_trend.map((b) => ({ bucket: b.bucket, values: { count: b.count } }))}
                series={[{ key: 'count', label: 'Events', color: 'var(--color-series)' }]} unit={data.bucket} timeZone={tz} />}
            >
              {m!.total_events === 0 ? (
                <EmptyState icon={Activity} title="No events in this range">Choose a longer range or ingest more data.</EmptyState>
              ) : (
                <TimeBarChart
                  ariaLabel="Event volume over time"
                  data={data.event_trend.map((b) => ({ bucket: b.bucket, values: { count: b.count } }))}
                  series={[{ key: 'count', label: 'Events', color: 'var(--color-series)' }]}
                  unit={data.bucket}
                  timeZone={tz}
                />
              )}
            </ChartCard>
            <SeverityCard data={data} />
          </div>

          <div className="grid gap-4 xl:grid-cols-3 [&>*]:min-w-0">
            <ChartCard
              className="xl:col-span-2"
              title="Alert trend"
              description={`Alerts created per ${data.bucket}, stacked by severity.`}
              table={data.alert_trend.length ? <TimeTable data={alertBuckets(data)} series={ALERT_SERIES} unit={data.bucket} timeZone={tz} /> : undefined}
            >
              {data.alert_trend.length === 0 ? (
                <EmptyState icon={BellOff} title="No alerts in this range">
                  Alerts are raised when detection rules match ingested events. Ingest or generate lab data to populate this chart.
                </EmptyState>
              ) : (
                <TimeBarChart ariaLabel="Alerts over time by severity" data={alertBuckets(data)} series={ALERT_SERIES}
                  unit={data.bucket} timeZone={tz} valueLabel="alerts" />
              )}
            </ChartCard>
            <Card title="Events by log source" description="Share of events in range per log category.">
              <SourceBreakdown data={data} />
            </Card>
          </div>

          <div className="grid gap-4 xl:grid-cols-3 [&>*]:min-w-0">
            <Card
              className="xl:col-span-2"
              title="Recent security events"
              description="Latest events with severity Low or higher in range. Informational events are in the Log Explorer."
              bodyClassName="p-0"
            >
              <RecentEvents data={data} tz={tz} />
            </Card>
            <div className="space-y-4">
              <Card title="Recent alerts" bodyClassName="p-0">
                {data.recent_alerts.length === 0 ? (
                  <EmptyState title="No alerts yet">Alerts appear here once detection rules match ingested events.</EmptyState>
                ) : (
                  <ul className="divide-y divide-line">
                    {data.recent_alerts.map((a) => (
                      <li key={a.public_id} className="flex items-center justify-between gap-3 px-5 py-2.5 text-sm">
                        <div className="min-w-0">
                          <Link to={`/alerts/${a.public_id}`} className="block truncate hover:underline">{a.title}</Link>
                          <p className="font-mono text-[11px] text-fg-subtle">{a.public_id} · {formatTimestamp(a.created_at, tz)}</p>
                        </div>
                        <SeverityBadge severity={a.severity} />
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
              <Card title="Analyst activity" description="Recent SOC work actions recorded in the audit trail." bodyClassName="p-0">
                {data.analyst_activity.length === 0 ? (
                  <EmptyState title="No analyst activity in range" />
                ) : (
                  <ul className="divide-y divide-line">
                    {data.analyst_activity.map((a) => (
                      <li key={a.public_id} className="px-5 py-2.5 text-xs">
                        <p className="text-fg">
                          <span className="font-medium">{a.actor ?? 'Unknown'}</span>{' '}
                          <span className="text-fg-muted">{AUDIT_ACTION_LABEL[a.action] ?? humanize(a.action)}</span>
                          {a.outcome === 'failure' && <span className="ml-1 text-rose-300">(failed)</span>}
                        </p>
                        <p className="mt-0.5 text-fg-subtle">
                          {activityDetail(a.details)} · <span className="font-mono">{a.target_id}</span> · {timeAgo(a.occurred_at)}
                        </p>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
            </div>
          </div>

          <MentorNote
            defaultLanguage={user.explanation_language}
            title="Michael Carter · How to read this dashboard"
            en={
              <>
                <p>
                  Start with volume and sources: a sudden drop in events is as important as a spike, because it can mean a
                  log source stopped sending. Then look at severity. Most events are informational, and that is normal.
                </p>
                <p>
                  <b>MTTD</b> (Mean Time To Detect) measures how long activity happened before we raised an alert.{' '}
                  <b>MTTR</b> (Mean Time To Respond) measures how long it took to resolve an incident once detected.{' '}
                  <b>EPS</b> (events per second) tells us how much data the SIEM is handling. These numbers describe how the
                  SOC performs, not how many attacks there were.
                </p>
              </>
            }
            az={
              <>
                <p>
                  Əvvəlcə həcmə və mənbələrə bax: event sayının qəfil azalması artım qədər vacibdir, çünki bu, hansısa log
                  mənbəyinin göndərməyi dayandırdığını göstərə bilər. Sonra severity-yə bax. Event-lərin çoxu informational-dır
                  və bu normaldır.
                </p>
                <p>
                  <b>MTTD</b> (Mean Time To Detect) fəaliyyət başladıqdan alert yaranana qədər keçən orta vaxtdır.{' '}
                  <b>MTTR</b> (Mean Time To Respond) incident aşkar ediləndən həll olunana qədər keçən orta vaxtdır.{' '}
                  <b>EPS</b> (events per second) SIEM-in nə qədər data emal etdiyini göstərir. Bu rəqəmlər hücumların sayını
                  yox, SOC-un necə işlədiyini ölçür.
                </p>
              </>
            }
          />
        </>
      )}
    </div>
  )
}

const ALERT_SERIES: SeriesDef[] = SEVERITIES.map((s) => ({ key: s, label: SEVERITY_LABEL[s], color: SEVERITY_COLOR[s] }))

function alertBuckets(data: DashboardData) {
  return data.alert_trend.map(({ bucket, ...rest }) => ({ bucket, values: rest as Record<string, number> }))
}

function activityDetail(details: Record<string, unknown> | null): string {
  if (!details) return ''
  if (typeof details.filename === 'string') {
    const parts = [details.filename as string]
    if (typeof details.accepted === 'number') parts.push(`${formatNumber(details.accepted)} accepted`)
    if (typeof details.rejected === 'number' && details.rejected) parts.push(`${formatNumber(details.rejected as number)} rejected`)
    return parts.join(' · ')
  }
  return ''
}

function Kpi({ label, value, sub, help, severity }: { label: string; value: string; sub: string; help: string; severity?: 'critical' | 'high' }) {
  return (
    <div className="rounded-lg border border-line bg-surface px-4 py-3">
      <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
        {severity && <span className="size-2 rounded-sm" style={{ background: SEVERITY_COLOR[severity] }} aria-hidden />}
        {label}
        <InfoTip label={label}>{help}</InfoTip>
      </div>
      <div className="mt-1.5 text-2xl font-semibold tabular-nums text-fg">{value}</div>
      <div className="mt-0.5 line-clamp-2 text-[11px] leading-snug text-fg-subtle">{sub}</div>
    </div>
  )
}

function ChartCard({ title, description, children, table, className }: {
  title: string
  description: string
  children: ReactNode
  table?: ReactNode
  className?: string
}) {
  const [asTable, setAsTable] = useState(false)
  return (
    <Card
      className={className}
      title={title}
      description={description}
      actions={
        table ? (
          <Button size="sm" variant="ghost" onClick={() => setAsTable((v) => !v)} aria-pressed={asTable}>
            <Table2 className="size-3.5" aria-hidden /> {asTable ? 'Chart' : 'Table'}
          </Button>
        ) : undefined
      }
    >
      {asTable && table ? table : children}
    </Card>
  )
}

function SeverityCard({ data }: { data: DashboardData }) {
  const [mode, setMode] = useState<'alerts' | 'events'>(data.metrics.total_alerts > 0 ? 'alerts' : 'events')
  const navigate = useNavigate()
  const rows = mode === 'alerts' ? data.alert_severity : data.event_severity
  const total = rows.reduce((s, r) => s + r.count, 0)
  return (
    <Card
      title="Severity distribution"
      description={mode === 'alerts' ? 'Alerts created in range by severity.' : 'Events in range by normalized severity.'}
      actions={<Segmented label="Severity source" value={mode} onChange={setMode} options={[{ value: 'alerts', label: 'Alerts' }, { value: 'events', label: 'Events' }]} />}
    >
      {total === 0 ? (
        <EmptyState title={mode === 'alerts' ? 'No alerts in this range' : 'No events in this range'}>
          {mode === 'alerts' ? 'Alert severities appear once detection rules raise alerts.' : undefined}
        </EmptyState>
      ) : (
        <BarList
          ariaLabel={`${mode} by severity`}
          items={rows.map((r) => ({
            key: r.severity,
            label: SEVERITY_LABEL[r.severity],
            value: r.count,
            color: SEVERITY_COLOR[r.severity],
            onClick: mode === 'events' ? () => navigate(`/logs?severity=${r.severity}`) : undefined,
          }))}
        />
      )}
    </Card>
  )
}

function SourceBreakdown({ data }: { data: DashboardData }) {
  const navigate = useNavigate()
  if (data.events_by_category.length === 0) return <EmptyState title="No events in this range" />
  const origins = Object.entries(data.events_by_origin) as [DataOrigin, number][]
  return (
    <>
      <BarList
        ariaLabel="Events by log source"
        items={data.events_by_category.map((c) => ({
          key: c.category,
          label: CATEGORY_LABEL[c.category],
          value: c.count,
          onClick: () => navigate(`/logs?category=${c.category}`),
        }))}
      />
      <div className="mt-4 border-t border-line pt-3">
        <p className="mb-2 text-[11px] uppercase tracking-wider text-fg-subtle">Data origin</p>
        <ul className="space-y-1.5">
          {origins.map(([o, n]) => (
            <li key={o} className="flex items-center justify-between text-xs">
              <OriginBadge origin={o} />
              <span className="tabular-nums text-fg-muted">
                {formatNumber(n)} <span className="sr-only">{ORIGIN_LABEL[o]} events</span>
              </span>
            </li>
          ))}
        </ul>
      </div>
    </>
  )
}

function RecentEvents({ data, tz }: { data: DashboardData; tz: string }) {
  if (data.recent_events.length === 0)
    return <EmptyState icon={ScrollText} title="No events of Low severity or higher in this range" />
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-fg-subtle">
            <th className="px-5 py-2 font-medium">Time</th>
            <th className="px-2 py-2 font-medium">Severity</th>
            <th className="px-2 py-2 font-medium">Source</th>
            <th className="px-2 py-2 font-medium">Host / User</th>
            <th className="px-5 py-2 font-medium">Summary</th>
          </tr>
        </thead>
        <tbody>
          {data.recent_events.map((e) => (
            <tr key={e.public_id} className="border-b border-line/60 last:border-0 hover:bg-surface-2">
              <td className="whitespace-nowrap px-5 py-2 font-mono text-xs text-fg-muted">
                <Link to={`/logs?event=${e.public_id}`} className="hover:text-accent">{formatTimestamp(e.timestamp, tz)}</Link>
              </td>
              <td className="px-2 py-2"><SeverityBadge severity={e.severity} /></td>
              <td className="whitespace-nowrap px-2 py-2 text-xs text-fg-muted">{CATEGORY_LABEL[e.category]}</td>
              <td className="max-w-40 truncate px-2 py-2 font-mono text-xs text-fg-muted">{e.hostname ?? e.source_ip ?? '—'}{e.username ? ` · ${e.username}` : ''}</td>
              <td className="max-w-md truncate px-5 py-2 text-xs" title={e.message}>{e.message}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

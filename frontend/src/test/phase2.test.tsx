import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { batch, EMPTY_FACETS, emptyDashboard, eventPage, populatedDashboard } from './fixtures'
import { makeUser, mockFetch, ORG, renderApp } from './utils'

function base(url: string) {
  if (url.endsWith('/auth/me')) return { status: 200, body: makeUser() }
  if (url.endsWith('/organization')) return { status: 200, body: ORG }
  return null
}

describe('SOC dashboard', () => {
  it('shows an explained empty state instead of invented metrics when no data exists', async () => {
    mockFetch((url) => base(url) ?? (url.includes('/dashboard') ? { status: 200, body: emptyDashboard() } : { status: 404, body: {} }))
    renderApp('/')
    expect(await screen.findByText(/no security events in the platform yet/i)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /log explorer → ingestion/i })).toHaveAttribute('href', '/logs?tab=ingestion')
    // MTTD/MTTR are shown as unavailable rather than as zero
    expect(screen.getByText('No alerts to measure yet')).toBeInTheDocument()
    expect(screen.getByText('No resolved incidents yet')).toBeInTheDocument()
    expect(screen.queryByRole('img', { name: /event volume/i })).not.toBeInTheDocument()
  })

  it('renders metrics, charts and activity from the API response', async () => {
    mockFetch((url) => base(url) ?? (url.includes('/dashboard') ? { status: 200, body: populatedDashboard() } : { status: 404, body: {} }))
    renderApp('/')
    expect(await screen.findByText('1,234', { selector: 'div' })).toBeInTheDocument()
    expect(screen.getByRole('img', { name: /event volume over time/i })).toBeInTheDocument()
    expect(screen.getByText(/no alerts in this range/i)).toBeInTheDocument()
    expect(screen.getByText('An account failed to log on (4625)')).toBeInTheDocument()
    expect(screen.getByText(/loaded a synthetic sample dataset/i)).toBeInTheDocument()
    // severity card falls back to events when there are no alerts
    const sev = screen.getByRole('list', { name: /events by severity/i })
    expect(within(sev).getByText('High')).toBeInTheDocument()
  })

  it('requests the selected time range and offers a table view of the trend', async () => {
    const fetchMock = mockFetch((url) => base(url) ?? (url.includes('/dashboard') ? { status: 200, body: populatedDashboard() } : { status: 404, body: {} }))
    renderApp('/')
    const user = userEvent.setup()
    await screen.findByRole('img', { name: /event volume over time/i })
    await user.click(screen.getByRole('button', { name: '7 days' }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/dashboard?range=7d'))).toBe(true))
    await user.click(screen.getAllByRole('button', { name: /table/i })[0]!)
    await waitFor(() => expect(screen.queryByRole('img', { name: /event volume over time/i })).not.toBeInTheDocument())
    expect(screen.getAllByRole('table').some((t) => t.textContent?.includes('1,000'))).toBe(true)
  })
})

describe('Log Explorer', () => {
  it('maps URL filters to the events query and opens the event detail', async () => {
    const fetchMock = mockFetch((url) => {
      const b = base(url)
      if (b) return b
      if (url.includes('/events/facets')) return { status: 200, body: EMPTY_FACETS }
      if (url.includes('/events/EVT-')) return {
        status: 200,
        body: {
          ...eventPage([{}]).items[0], record_number: 7, protocol: null, process_name: null, command_line: null, http_method: null,
          url: null, http_status: null, user_agent: null, bytes_out: null, bytes_in: null,
          raw_message: '{"EventID": 4625, "TargetUserName": "j.smith"}', parse_warnings: null, extra: { LogonType: '3' },
          batch: { public_id: 'ING-0000000001', filename: 'win.json', origin: 'imported', file_format: 'json' }, related_alert_ids: [],
        },
      }
      if (url.includes('/events?')) return { status: 200, body: eventPage([{}]) }
      return { status: 404, body: {} }
    })
    renderApp('/logs?severity=medium&username=j.smith')
    const row = await screen.findByText('An account failed to log on')
    const call = fetchMock.mock.calls.map(([u]) => String(u)).find((u) => u.includes('/events?'))!
    const params = new URL(call, 'http://x').searchParams
    expect(params.getAll('severity')).toEqual(['medium'])
    expect(params.get('username')).toBe('j.smith')
    expect(screen.getByRole('button', { name: /medium/i, pressed: true })).toBeInTheDocument()

    await userEvent.setup().click(row)
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText(/"EventID": 4625/)).toBeInTheDocument()
    expect(within(dialog).getByText('LogonType')).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: /IP 203\.0\.113\.7/ })).toBeInTheDocument()
  })

  it('uploads a file and reports accepted and rejected records', async () => {
    const fetchMock = mockFetch((url, init) => {
      const b = base(url)
      if (b) return b
      if (url.endsWith('/ingestion/options')) return {
        status: 200,
        body: {
          categories: [{ value: 'web', label: 'Web Server' }], formats: ['json', 'csv', 'text'],
          accepted_extensions: ['.log'], max_upload_bytes: 10485760, max_records_per_upload: 50000, max_generated_events: 50000,
          generator_intensity: { low: 120, normal: 400, high: 1200 },
          generator_category_share: { windows: 0.35, network: 0.2, firewall: 0.15, web: 0.15, linux_auth: 0.08, application: 0.07 },
        },
      }
      if (url.endsWith('/ingestion/samples')) return { status: 200, body: [] }
      if (url.includes('/ingestion/batches?')) return { status: 200, body: { total: 0, page: 1, page_size: 15, items: [] } }
      if (url.endsWith('/ingestion/upload') && init?.method === 'POST') return { status: 201, body: batch() }
      return { status: 404, body: {} }
    })
    renderApp('/logs?tab=ingestion')
    const user = userEvent.setup()
    const file = new File(['198.51.100.4 - - [12/Dec/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 5\n'], 'access.log', { type: 'text/plain' })
    await user.upload(await screen.findByLabelText('File'), file)
    await user.selectOptions(screen.getByLabelText('Log source'), 'web')
    await user.click(screen.getByRole('button', { name: /upload and parse/i }))
    expect(await screen.findByText(/3 records read · 2 accepted · 1 rejected/)).toBeInTheDocument()
    const call = fetchMock.mock.calls.find(([u]) => String(u).endsWith('/ingestion/upload'))!
    const form = call[1]!.body as FormData
    expect(form.get('category')).toBe('web')
    expect((form.get('file') as File).name).toBe('access.log')
    expect((call[1]!.headers as Record<string, string>)['Content-Type']).toBeUndefined()
    expect(screen.getByRole('link', { name: 'View events' })).toHaveAttribute('href', '/logs?batch=ING-0000000009')
  })

  it('shows the Windows Event ID reference with its context disclaimer', async () => {
    mockFetch((url) => base(url) ?? (url.endsWith('/reference/windows-events')
      ? {
          status: 200,
          body: {
            disclaimer: { en: 'A single event ID is not proof of an attack.', az: 'Tək bir event ID hücum sübutu deyil.' },
            events: [{
              event_id: 4625, name: 'An account failed to log on', meaning: 'A logon attempt failed.',
              why_care: 'Repeated failures can indicate password guessing.', investigation_context: ['Check Logon Type'],
              mitre: [{ id: 'T1110', name: 'Brute Force' }], az: 'Uğursuz giriş cəhdi.', observed_count: 12,
            }],
          },
        }
      : { status: 404, body: {} }))
    renderApp('/logs?tab=reference')
    expect(await screen.findByText('A single event ID is not proof of an attack.')).toBeInTheDocument()
    expect(screen.getByText(/T1110 · Brute Force/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /12 events/ })).toHaveAttribute('href', '/logs?event_code=4625&category=windows')
    expect(screen.getByText('Uğursuz giriş cəhdi.')).toBeInTheDocument()
  })
})

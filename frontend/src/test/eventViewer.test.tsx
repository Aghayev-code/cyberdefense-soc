import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { EventViewer } from '../components/tracks/EventViewer'
import {
  applyFilter, emptyFilter, eventXml, localToUtcMs, parseIds, powershell, queryList, showTime,
} from '../components/tracks/eventViewerEngine'
import type { WinEventRecord, WinEventSet } from '../lib/types'

const ev = (rid: number, time: string, channel: string, eid: number, level: number, extra: Partial<WinEventRecord> = {}): WinEventRecord => ({
  rid, time, channel, provider: channel === 'Security' ? 'Microsoft-Windows-Security-Auditing' : 'Service Control Manager', eid, level,
  task: channel === 'Security' ? 'Logon' : 'None', task_num: 12544, opcode: 'Info', keywords: channel === 'Security' ? 'Audit Failure' : 'Classic',
  user: 'N/A', sid: '', pid: 812, tid: 1544, version: 0, message: `event ${eid}`, data: [], ...extra,
})

const SET: WinEventSet = {
  computer: 'WS-FIN-07.cdslab.example', utc_offset: 240, tz_name: '(UTC+04:00) Baku', note: '',
  logs: [
    { name: 'Security', group: 'Windows Logs', kind: 'Administrative', path: '%SystemRoot%\\System32\\Winevt\\Logs\\Security.evtx', max_kb: 20480, size_kb: 20480, retention: 'overwrite', enabled: true, oldest: '2026-11-16T17:04:12Z', records: 41862 },
    { name: 'System', group: 'Windows Logs', kind: 'Administrative', path: '%SystemRoot%\\System32\\Winevt\\Logs\\System.evtx', max_kb: 20480, size_kb: 9348, retention: 'overwrite', enabled: true, oldest: '', records: 3 },
    { name: 'Microsoft-Windows-TaskScheduler/Operational', group: 'Applications and Services Logs', kind: 'Operational', path: 'x', max_kb: 10240, size_kb: 68, retention: 'overwrite', enabled: false, oldest: '', records: 0 },
  ],
  events: [
    ev(1, '2026-11-18T08:37:40.402Z', 'Security', 4625, 0, { data: [['TargetUserName', 'a.karimova'], ['LogonType', '2']] }),
    ev(2, '2026-11-18T08:38:05.630Z', 'Security', 4624, 0, { keywords: 'Audit Success', data: [['TargetUserName', 'a.karimova'], ['IpAddress', '127.0.0.1']] }),
    ev(3, '2026-11-18T08:51:02.148Z', 'Security', 4688, 0, { keywords: 'Audit Success', data: [['SubjectUserName', 'a.karimova'], ['CommandLine', '']] }),
    ev(4, '2026-11-18T08:52:00.000Z', 'Security', 4625, 0, { data: [['TargetUserName', 'r.aliyev']] }),
    ev(10, '2026-11-18T08:31:12.330Z', 'System', 7000, 2),
    ev(11, '2026-11-18T08:31:44.719Z', 'System', 1014, 3, { provider: 'Microsoft-Windows-DNS-Client' }),
    ev(12, '2026-11-18T08:46:20.440Z', 'System', 7036, 4),
  ],
}

describe('Event Viewer engine', () => {
  it('parses the Event IDs box like Event Viewer', () => {
    expect(parseIds('4624, 4625,4670-4672,-4634')).toEqual({ include: [[4624, 4624], [4625, 4625], [4670, 4672]], exclude: [4634] })
    expect(parseIds('')).toEqual({ include: [], exclude: [] })
    expect(parseIds('4624;4625')).toBeNull()
    expect(parseIds('4700-4600')).toBeNull()
  })

  it('filters by channel, ids, level (Information covers Level 0), user, time and text; newest first', () => {
    const f = emptyFilter('Security')
    expect(applyFilter(SET, f).events.map((e) => e.rid)).toEqual([4, 3, 2, 1])
    expect(applyFilter(SET, { ...f, ids: '4625' }).events.map((e) => e.rid)).toEqual([4, 1])
    expect(applyFilter(SET, { ...f, ids: '4620-4630,-4625' }).events.map((e) => e.rid)).toEqual([2])
    expect(applyFilter(SET, { ...f, levels: [4] }).events).toHaveLength(4)            // Security events are Level 0
    expect(applyFilter(SET, { ...f, levels: [2] }).events).toHaveLength(0)
    expect(applyFilter(SET, { ...f, user: 'A.Karimova' }).events.map((e) => e.rid)).toEqual([3, 2, 1])
    // From/To are host-local (UTC+4): 12:40 local = 08:40 UTC
    expect(applyFilter(SET, { ...f, from: '2026-11-18T12:40' }).events.map((e) => e.rid)).toEqual([4, 3])
    expect(applyFilter(SET, { ...f, find: '127.0.0.1' }).events.map((e) => e.rid)).toEqual([2])
    expect(applyFilter(SET, { ...emptyFilter('System'), levels: [2] }).events.map((e) => e.eid)).toEqual([7000])
    expect(applyFilter(SET, { ...f, ids: 'abc' }).error).toMatch(/Event IDs/)
  })

  it('shows local time by default and UTC on request', () => {
    expect(showTime('2026-11-18T08:51:02.148Z', 240)).toBe('18.11.2026 12:51:02')
    expect(showTime('2026-11-18T08:51:02.148Z', 240, true)).toBe('18.11.2026 08:51:02')
    expect(localToUtcMs('2026-11-18T12:51', 240)).toBe(Date.parse('2026-11-18T08:51:00Z'))
  })

  it('renders the event XML with a UTC SystemTime and escaped data', () => {
    const x = eventXml(ev(3, '2026-11-18T08:51:02.148Z', 'Security', 4688, 0, { keywords: 'Audit Success', data: [['CommandLine', ''], ['P', 'a<b&"c"']] }), SET.computer)
    expect(x).toContain('<TimeCreated SystemTime="2026-11-18T08:51:02.1480000Z" />')
    expect(x).toContain('<Keywords>0x8020000000000000</Keywords>')
    expect(x).toContain('<Data Name="CommandLine" />')
    expect(x).toContain('<Data Name="P">a&lt;b&amp;&quot;c&quot;</Data>')
    expect(x).toContain('<Computer>WS-FIN-07.cdslab.example</Computer>')
  })

  it('builds the equivalent Get-WinEvent and XPath queries', () => {
    const f = { ...emptyFilter('Security'), ids: '4625', levels: [4] }
    expect(powershell(f, 240)).toBe("Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; Level=0,4}")
    expect(powershell({ ...f, levels: [], user: 'a.karimova', from: '2026-11-18T12:40' }, 240))
      .toBe("Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=[datetime]'2026-11-18 12:40'; Data='a.karimova'}")
    expect(powershell({ ...f, levels: [], ids: '4670-4672' }, 240)).toContain('-FilterXPath "*[System[(EventID >= 4670 and EventID <= 4672)]]"')
    expect(powershell({ ...f, find: 'powershell' }, 240)).toContain("Where-Object { $_.Message -like '*powershell*' }")
    const ql = queryList({ ...f, ids: '4624,4625,-4634', from: '2026-11-18T12:40' }, 240)
    expect(ql).toContain("<Select Path=\"Security\">*[System[(EventID=4624 or EventID=4625) and (Level=0 or Level=4) and TimeCreated[@SystemTime&gt;='2026-11-18T08:40:00.000Z']]]</Select>")
    expect(ql).toContain('<Suppress Path="Security">*[System[(EventID=4634)]]</Suppress>')
    expect(powershell({ ...f, ids: '4624,-4634' }, 240)).toContain('Get-WinEvent -FilterXml $q')
  })
})

describe('Event Viewer component', () => {
  it('filters, shows details, XML and log properties', async () => {
    const user = userEvent.setup()
    render(<EventViewer set={SET} />)
    const sim = screen.getByRole('region', { name: 'Event Viewer simulator' })
    expect(within(sim).getByText(/Number of events: 4/)).toBeInTheDocument()
    await user.type(screen.getByLabelText('Event IDs'), '4625')
    expect(screen.getByText(/Filtered: showing 2 of 4/)).toBeInTheDocument()
    expect(screen.getByLabelText('PowerShell query')).toHaveTextContent("Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625}")
    await user.click(screen.getByText('18.11.2026 12:37:40'))
    await user.click(screen.getByRole('tab', { name: 'XML View' }))
    expect(screen.getByLabelText('Event XML')).toHaveTextContent('SystemTime="2026-11-18T08:37:40.4020000Z"')
    await user.click(screen.getByLabelText('Show times in UTC'))
    expect(screen.getByText('18.11.2026 08:37:40')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /Properties/ }))
    const props = screen.getByRole('region', { name: 'Log properties: Security' })
    expect(within(props).getAllByText('20,480 KB', { selector: 'dd' })).toHaveLength(2)   // size = maximum: the log is full
    expect(within(props).getByLabelText(/Overwrite events as needed/)).toBeChecked()
  })

  it('says when a log is disabled and reports a bad Event IDs filter', async () => {
    const user = userEvent.setup()
    render(<EventViewer set={SET} />)
    await user.selectOptions(screen.getByLabelText('Log'), 'Microsoft-Windows-TaskScheduler/Operational')
    expect(screen.getByText(/Bu log söndürülüb/)).toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Log'), 'Security')
    await user.type(screen.getByLabelText('Event IDs'), '46x')
    expect(screen.getByRole('alert')).toHaveTextContent(/Event IDs/)
  })
})

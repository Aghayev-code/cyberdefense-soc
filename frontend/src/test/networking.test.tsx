import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { compileFilter, subnet } from '../components/networking/netlib'
import { initialState, run } from '../components/networking/terminalEngine'
import type { NetModuleDetail, NetPacket } from '../lib/types'
import { makeUser, mockFetch, renderApp } from './utils'

const JUNIOR = makeUser({ permissions: ['events:read', 'alerts:read', 'training:access', 'profile:manage_own'] })

function routes(extra: (url: string, init?: RequestInit) => { status: number; body: unknown } | null) {
  return mockFetch((url, init) => {
    const hit = extra(url, init)
    if (hit) return hit
    if (url.endsWith('/auth/me')) return { status: 200, body: JUNIOR }
    return { status: 404, body: {} }
  })
}

const out = (cmd: string, s = initialState()) => {
  const [o, next] = run(cmd, s)
  return [o === 'clear' ? [] : o, next] as const
}

describe('network lab engine', () => {
  it('answers ipconfig, ping, arp and tracert from the synthetic lab', () => {
    expect(out('ipconfig')[0].join('\n')).toMatch(/Default Gateway[ .]*: 192\.168\.10\.1/)
    expect(out('ipconfig /all')[0].join('\n')).toMatch(/DHCP Server[ .]*: 192\.168\.10\.5/)
    const [ping, s1] = out('ping 192.168.20.80')
    expect(ping.join('\n')).toMatch(/TTL=63/)
    expect(out('arp -a', s1)[0].join('\n')).toMatch(/192\.168\.10\.1\s+00-0c-29-aa-10-01/)
    expect(out('tracert www.example.com')[0].join('\n')).toMatch(/198\.51\.100\.1/)
    expect(out('nslookup intranet.netlab.local')[0].join('\n')).toMatch(/192\.168\.20\.80/)
    expect(out('nslookup nope.netlab.local')[0].join('\n')).toMatch(/Non-existent domain/i)
  })

  it('refuses to scan anything outside the lab network', () => {
    expect(out('nmap 8.8.8.8')[0].join('\n')).toMatch(/yalnız lab şəbəkəsi/)
    expect(out('nmap 192.168.20.25')[0].join('\n')).toMatch(/25\/tcp\s+open\s+smtp/)
    expect(out('foo')[0].join('\n')).toMatch(/not recognized/)
  })

  it('filters packets like a small Wireshark display filter', () => {
    const P = (no: number, src: string, dst: string, proto: string, info: string, layers: NetPacket['layers'] = []): NetPacket =>
      ({ no, time: '0.0', src, dst, proto, length: 60, info, layers })
    const pk = [
      P(1, '192.168.10.25', 'ff:ff:ff:ff:ff:ff', 'ARP', 'Who has 192.168.10.1?'),
      P(2, '192.168.10.25', '192.168.10.53', 'DNS', 'Standard query A intranet', [{ name: 'User Datagram Protocol', lines: ['Source Port: 50000', 'Destination Port: 53'] }]),
      P(3, '192.168.20.21', '192.168.10.25', 'FTP', 'Request: PASS secret'),
    ]
    const hit = (f: string) => pk.filter(compileFilter(f)).map((p) => p.no)
    expect(hit('')).toEqual([1, 2, 3])
    expect(hit('arp')).toEqual([1])
    expect(hit('ip.addr == 192.168.10.53')).toEqual([2])
    expect(hit('udp.port == 53')).toEqual([2])
    expect(hit('dns || ftp')).toEqual([2, 3])
    expect(hit('ip.src == 192.168.10.25 && !arp')).toEqual([2])
    expect(hit('frame contains "PASS"')).toEqual([3])
    expect(() => compileFilter('ip.addr === ??')).toThrow()
  })

  it('calculates subnets with real IPv4 arithmetic', () => {
    expect(subnet('192.168.10.77/26')).toMatchObject({ network: '192.168.10.64', broadcast: '192.168.10.127', first: '192.168.10.65', last: '192.168.10.126', usable: 62, mask: '255.255.255.192', wildcard: '0.0.0.63' })
    expect(subnet('10.0.0.5 255.255.255.240')).toMatchObject({ prefix: 28, usable: 14 })
    expect(subnet('10.0.0.1/32')).toMatchObject({ usable: 1 })
    expect(subnet('300.1.1.1/24')).toBeNull()
    expect(subnet('10.0.0.1 255.0.255.0')).toBeNull()
  })
})

const MOD: NetModuleDetail = {
  key: 'foundations', num: 1, title: 'Network Foundations', title_az: 'Şəbəkənin əsasları', icon: '🌐', summary: 'IP, MAC, port',
  lessons: [{ key: 'net', title: 'Şəbəkə nədir' }, { key: 'addr', title: 'Ünvanlar' }], questions: 2, tasks: 2,
  theory_passed: false, practice_passed: false, practice_best: null, nav: { previous: null, next: 'switching' },
  theory: {
    lessons: [
      { key: 'net', title: 'Şəbəkə nədir', sections: [{ heading: 'LAN', body: 'Yerli şəbəkə', simple: 'Bir binadakı cihazlar', example: 'Ev Wi-Fi-ı' }] },
      { key: 'addr', title: 'Ünvanlar', sections: [{ heading: 'IP və MAC', body: 'IP məntiqi, MAC fizikidir', simple: 'IP — küçə ünvanı', example: 'Poçt' }] },
    ],
    questions: [{ id: 'q1', text: 'MAC neçə bitdir?', options: ['32', '48'] }, { id: 'q2', text: 'Gateway nədir?', options: ['Çıxış qapısı', 'Printer'] }],
    pass_mark: 2,
  },
  practice: null, history: [],
}
const PRACTICE: NonNullable<NetModuleDetail['practice']> = {
  tasks: [
    { id: 't1', tool: 'terminal', kind: 'text', prompt: 'Default gateway nədir?', hint: 'ipconfig', evidence: '', options: [] },
    { id: 't2', tool: 'evidence', kind: 'choice', prompt: 'Səbəb nədir?', hint: '', evidence: 'Event ID 4199 — address conflict', options: ['Kabel', 'IP konflikti'] },
  ],
  packet_tracer: ['2 PC və switch qoyun'], real_tools: [{ tool: 'CMD', command: 'ipconfig /all', shows: 'IP konfiqurasiyası' }],
  capture: [], platform: [{ label: 'Log Explorer', path: '/logs' }],
}

describe('Networking track pages', () => {
  it('shows the Networking row in the Learning Center', async () => {
    routes((url) => {
      if (url.endsWith('/learning/topics')) return { status: 200, body: { pass_ratio: 0.8, xp_per_topic: 20, items: [] } }
      if (url.endsWith('/scenarios')) return { status: 200, body: { items: [] } }
      if (url.endsWith('/learning/tracks')) return { status: 200, body: { items: [{ key: 'networking', title: 'Networking', modules: 9, completed: 2 }] } }
      return null
    })
    renderApp('/learning')
    const nav = await screen.findByRole('navigation', { name: 'Learning tracks' })
    const link = within(nav).getByRole('link', { name: /Networking/ })
    expect(link).toHaveAttribute('href', '/learning/networking')
    expect(link).toHaveTextContent('2/9 modules')
  })

  it('walks theory lessons, locks practice until the theory check passes, then grades the practice on the server', async () => {
    let passed = false
    let practiceBody: unknown = null
    routes((url, init) => {
      if (url.endsWith('/networking/foundations/theory') && init?.method === 'POST') {
        passed = true
        return { status: 200, body: { correct: 2, total: 2, passed: true, results: [
          { id: 'q1', chosen: 1, correct_option: 1, is_correct: true, explanation: 'MAC 48 bitdir.' },
          { id: 'q2', chosen: 0, correct_option: 0, is_correct: true, explanation: 'Gateway çıxış qapısıdır.' }] } }
      }
      if (url.endsWith('/networking/foundations/practice') && init?.method === 'POST') {
        practiceBody = JSON.parse(String(init.body))
        return { status: 200, body: { correct: 1, total: 2, passed: false, results: [
          { id: 't1', given: '192.168.10.1', is_correct: true, expected: '192.168.10.1', correct_option: null, explanation: 'ipconfig göstərir.' },
          { id: 't2', given: 0, is_correct: false, expected: 'IP konflikti', correct_option: 1, explanation: '4199 IP konfliktidir.' }] } }
      }
      if (url.endsWith('/learning/tracks/networking/foundations')) {
        return { status: 200, body: passed ? { ...MOD, theory_passed: true, practice: PRACTICE } : MOD }
      }
      return null
    })
    renderApp('/learning/networking/foundations')
    const user = userEvent.setup()
    expect(await screen.findByText('Bir binadakı cihazlar')).toBeInTheDocument()
    expect(screen.queryByText('IP — küçə ünvanı')).not.toBeInTheDocument()
    await user.click(screen.getByRole('tab', { name: /Practice \(locked\)/ }))
    expect(screen.getByText(/nəzəri sualları keçdikdən sonra/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Go to theory' }))
    await user.click(screen.getByRole('button', { name: /Next lesson/ }))
    expect(screen.getByText('IP — küçə ünvanı')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /Go to the theory check/ }))
    const submit = screen.getByRole('button', { name: 'Submit answers' })
    expect(submit).toBeDisabled()
    await user.click(screen.getByRole('radio', { name: '48' }))
    await user.click(screen.getByRole('radio', { name: 'Çıxış qapısı' }))
    await user.click(submit)
    expect(await screen.findByText('MAC 48 bitdir.')).toBeInTheDocument()
    await user.click(await screen.findByRole('link', { name: /Open the practice/ }))

    expect(await screen.findByRole('log')).toBeInTheDocument()
    expect(screen.getByText('Event ID 4199 — address conflict')).toBeInTheDocument()
    expect(screen.getByText('2 PC və switch qoyun')).toBeInTheDocument()
    expect(screen.queryByText(/Düzgün cavab:/)).not.toBeInTheDocument()
    const cmd = screen.getByLabelText('Terminal command')
    await user.type(cmd, 'ipconfig{Enter}')
    expect(within(screen.getByRole('log')).getByText(/Default Gateway.*192\.168\.10\.1/)).toBeInTheDocument()
    await user.type(screen.getByLabelText('Answer to task 1'), ' 192.168.10.1 ')
    await user.click(screen.getByRole('radio', { name: 'Kabel' }))
    await user.click(screen.getByRole('button', { name: 'Submit practice' }))
    expect(await screen.findByText(/Düzgün cavab: IP konflikti/)).toBeInTheDocument()
    expect(practiceBody).toEqual({ answers: { t1: '192.168.10.1', t2: 0 } })
    expect(screen.getByText('1 of 2 correct')).toBeInTheDocument()
  })

  it('offers the lab tools page with the simulator and real-tool guides', async () => {
    routes(() => null)
    renderApp('/learning/networking/tools')
    expect(await screen.findByRole('heading', { name: 'Network lab tools' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Cisco Packet Tracer' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Wireshark' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Nmap' })).toBeInTheDocument()
    const user = userEvent.setup()
    const input = screen.getByLabelText(/IP \/ prefix/)
    await user.clear(input)
    await user.type(input, '10.0.0.5/28')
    expect(screen.getByText('10.0.0.15')).toBeInTheDocument()
  })
})

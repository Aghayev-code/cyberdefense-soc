import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { compileFilter, subnet } from '../components/networking/netlib'
import { initialCli, runCli } from '../components/networking/cliEngine'
import { initialRouter, runRouter } from '../components/networking/routerEngine'
import { initialState, run } from '../components/networking/terminalEngine'
import type { NetLesson, NetModuleDetail, NetPacket } from '../lib/types'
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

  it('understands TCP flags, HTTP/TLS fields, contains, comparisons and parentheses', () => {
    const P = (no: number, proto: string, length: number, info: string, lines: string[]): NetPacket =>
      ({ no, time: '0.0', src: '192.168.10.31', dst: '203.0.113.66', proto, length, info, layers: [{ name: proto, lines }] })
    const pk = [
      P(1, 'TCP', 66, '50001 → 443 [SYN]', ['Source port: 50001', 'Destination port: 443', 'Flags: 0x002 (SYN)']),
      P(2, 'TCP', 66, '443 → 50001 [SYN, ACK]', ['Source port: 443', 'Destination port: 50001', 'Flags: 0x012 (SYN, ACK)']),
      P(3, 'TLS', 517, 'Client Hello (SNI=cdn.example.net)', ['Handshake Type: Client Hello (1)', 'Server Name: cdn.example.net']),
      P(4, 'HTTP', 412, 'POST /api/v2/sync HTTP/1.1', ['Request Method: POST', 'Request URI: /api/v2/sync', 'Host: 203.0.113.66', 'User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; SyncAgent)']),
      P(5, 'HTTP', 180, 'HTTP/1.1 200 OK', ['Status Code: 200']),
      P(6, 'TCP', 1514, '[TCP Retransmission] 50001 → 443', ['Source port: 50001', 'Destination port: 443', 'Flags: 0x018 (PSH, ACK)']),
    ]
    const hit = (f: string) => pk.filter(compileFilter(f)).map((p) => p.no)
    expect(hit('tcp.flags.syn == 1 && tcp.flags.ack == 0')).toEqual([1])
    expect(hit('tcp.flags.syn==1')).toEqual([1, 2])
    expect(hit('http.request')).toEqual([4])
    expect(hit('http.request.method == "POST"')).toEqual([4])
    expect(hit('http.user_agent contains "syncagent"')).toEqual([4])
    expect(hit('http.response.code == 200')).toEqual([5])
    expect(hit('tls.handshake.extensions_server_name == "cdn.example.net"')).toEqual([3])
    expect(hit('frame.len > 1000')).toEqual([6])
    expect(hit('tcp.analysis.retransmission')).toEqual([6])
    expect(hit('(http || tls) && !(http.response)')).toEqual([3, 4])
    expect(hit('not tcp')).toEqual([3, 4, 5])
    expect(hit('tcp.dstport == 443 and tcp.flags.push == 1')).toEqual([6])
    expect(() => compileFilter('frame.len > abc')).toThrow()
  })

  it('calculates subnets with real IPv4 arithmetic', () => {
    expect(subnet('192.168.10.77/26')).toMatchObject({ network: '192.168.10.64', broadcast: '192.168.10.127', first: '192.168.10.65', last: '192.168.10.126', usable: 62, mask: '255.255.255.192', wildcard: '0.0.0.63' })
    expect(subnet('10.0.0.5 255.255.255.240')).toMatchObject({ prefix: 28, usable: 14 })
    expect(subnet('10.0.0.1/32')).toMatchObject({ usable: 1 })
    expect(subnet('300.1.1.1/24')).toBeNull()
    expect(subnet('10.0.0.1 255.0.255.0')).toBeNull()
  })
})

describe('lab simulators answer every lab task (answer key mirrors the backend)', () => {
  const term = (cmds: string[]) => {
    let s = initialState()
    const all: string[] = []
    for (const c of cmds) { const [o, n] = run(c, s); s = n; if (o !== 'clear') all.push(...o) }
    return all.join('\n')
  }
  const cli = (cmds: string[]) => {
    let s = initialCli()
    const all: string[] = []
    for (const c of cmds) { const [o, n] = runCli(c, s); s = n; all.push(...o) }
    return { text: all.join('\n'), last: runCli(cmds[cmds.length - 1]!, s)[0].join('\n') }
  }
  // [commands, text that must be in the output] for terminal tasks of modules 1, 2, 5, 8 and the draft modules
  const TERMINAL: [string[], RegExp][] = [
    [['ipconfig'], /IPv4 Address[ .]*: 192\.168\.10\.25/], [['ipconfig'], /Default Gateway[ .]*: 192\.168\.10\.1/],
    [['ipconfig /all'], /Physical Address[ .]*: 00-1A-2B-3C-4D-25/i], [['ipconfig /all'], /DNS Servers[ .]*: 192\.168\.10\.53/],
    [['ipconfig /all'], /DHCP Server[ .]*: 192\.168\.10\.5/], [['ipconfig'], /Subnet Mask[ .]*: 255\.255\.255\.0/],
    [['nslookup intranet.netlab.local'], /192\.168\.20\.80/], [['ping 192.168.20.80'], /TTL=63/], [['ping 192.168.20.25'], /TTL=63/],
    [['ping 192.168.10.1', 'arp -a'], /192\.168\.10\.1\s+00-0c-29-aa-10-01/], [['tracert 192.168.20.80'], /^\s*1\s.*192\.168\.10\.1/m],
    [['tracert www.example.com'], /^\s*4\s/m], [['tracert 203.0.113.10'], /198\.51\.100\.1/],
    [['netstat -ano'], /0\.0\.0\.0:4444\s+0\.0\.0\.0:0\s+LISTENING\s+6120/], [['netstat'], /203\.0\.113\.10/],
    [['nmap -sn 192.168.20.0/24'], /4 hosts up/], [['nmap 192.168.20.25'], /143\/tcp\s+open/],
    [['nslookup -type=mx netlab.local'], /mail\.netlab\.local/],
    [['ipconfig'], /Link-local IPv6 Address[ .]*: fe80::21a:2bff:fe3c:4d25%12/], [['ipconfig'], /^\s+fe80::250:56ff:fe9a:7711%12$/m],
    [['ipconfig /all'], /DNS Servers[ .]*: 192\.168\.10\.53\n\s+fe80::250:56ff:fe9a:7711%12/], [['ipconfig'], /Default Gateway[ .]*: 192\.168\.10\.1$/m],
  ]
  it.each(TERMINAL)('terminal %j', (cmds, re) => { expect(term(cmds)).toMatch(re) })

  it('SW1 CLI shows what the module 3 and 4 lab tasks ask for', () => {
    expect(cli(['show interfaces fa0/10']).text).toMatch(/Half-duplex, 10Mb\/s[\s\S]*37 late collision/)
    expect(cli(['show interfaces fa0/10']).text).toMatch(/112 CRC/)
    const st = cli(['show interfaces status']).text
    expect(st).toMatch(/^Gi0\/1 .*connected\s+trunk\s+a-full\s+a-1000/m)
    expect(st).toMatch(/^Fa0\/7 .*notconnect/m)
    expect(st).toMatch(/^Fa0\/5 .*err-disabled/m)
    const mac = cli(['sh mac address-table']).text
    expect(mac).toMatch(/001a\.2b3c\.4d25\s+DYNAMIC\s+Fa0\/1$/m)
    expect(mac).toMatch(/b827\.eb12\.3456\s+DYNAMIC\s+Fa0\/22$/m)
    expect(cli(['show mac address-table address 000c.29aa.1001']).text).toMatch(/Gi0\/1/)
    expect(cli(['show port-security interface fa0/5']).text).toMatch(/Last Source Address:Vlan\s+: 00e0\.f7a1\.33c2:10/)
    expect(cli(['show ip interface brief']).text).toMatch(/FastEthernet0\/8\s+unassigned\s+YES unset\s+administratively down/)
    expect(cli(['conf t', 'int fa0/8', 'no shut', 'end', 'sh ip int br']).last).toMatch(/FastEthernet0\/8\s+unassigned\s+YES unset\s+up\s+up/)
  })

  it('SW1 CLI shows VLANs, trunks, snooping and the log the module 9, 15, 18 and 19 tasks ask for', () => {
    const vb = cli(['show vlan brief']).text
    expect(vb).toMatch(/^30\s+GUEST\s+active\s+Fa0\/12$/m)
    expect(vb).toMatch(/^40\s+PRINTERS\s+active\s+Fa0\/3$/m)
    expect(vb).not.toMatch(/Gi0\/1|Fa0\/17/)
    const tr = cli(['show interfaces trunk']).text
    expect(tr).toMatch(/^Gi0\/1\s+on\s+802\.1q\s+trunking\s+99$/m)
    expect(tr).toMatch(/^Fa0\/17\s+desirable\s+802\.1q\s+trunking\s+1$/m)
    expect(tr).toMatch(/^Gi0\/1\s+10,30,40,99$/m)
    expect(cli(['show interfaces status']).text).toMatch(/^Fa0\/12\s+PC-FIN-07\s+connected\s+30\s/m)
    expect(cli(['show interfaces fa0/17 switchport']).text).toMatch(/Administrative Mode: dynamic desirable[\s\S]*Negotiation of Trunking: On/)
    expect(cli(['show ip dhcp snooping']).text).toMatch(/^GigabitEthernet0\/1\s+yes/m)
    expect(cli(['show logging']).text).toMatch(/%DTP-5-TRUNKPORTON: Port Fa0\/17 has become dot1q trunk/)
    expect(cli(['show logging']).text).toMatch(/Login failed \[user: admin\] \[Source: 192\.168\.10\.77\]/)
    // fixes: the finance PC back to USERS, the conference jack locked down
    expect(cli(['conf t', 'int fa0/12', 'switchport access vlan 10', 'end', 'show vlan brief']).last).toMatch(/^30\s+GUEST\s+active$/m)
    const fixed = cli(['conf t', 'int fa0/17', 'switchport mode access', 'switchport nonegotiate', 'end', 'show interfaces trunk']).last
    expect(fixed).not.toMatch(/Fa0\/17/)
    expect(cli(['conf t', 'vlan 50', 'name LAB', 'exit', 'int g0/1', 'switchport trunk allowed vlan add 50', 'end', 'show interfaces trunk']).last).toMatch(/^Gi0\/1\s+10,30,40,50,99$/m)
    expect(cli(['conf t', 'vlan 50', 'name LAB', 'end', 'show vlan brief']).last).toMatch(/^50\s+LAB\s+active$/m)
    expect(cli(['conf t', 'int fa0/17', 'switchport nonegotiate']).text).toMatch(/Conflict/)
  })

  const r1 = (cmds: string[]) => {
    let s = initialRouter()
    const all: string[] = []
    let last: string[] = []
    for (const c of cmds) { const [o, n] = runRouter(c, s); s = n; all.push(...o); last = o }
    return { text: all.join('\n'), last: last.join('\n') }
  }

  it('R1 CLI shows the routing, OSPF, management, ACL and IPv6 facts the module 16-19 tasks ask for', () => {
    const rt = r1(['show ip route']).text
    expect(rt).toMatch(/Gateway of last resort is 198\.51\.100\.1 to network 0\.0\.0\.0/)
    expect(rt).toMatch(/^O\s+192\.168\.50\.0\/24 \[110\/65\] via 10\.0\.0\.2, 00:14:32, Serial0\/0\/1$/m)
    expect(rt).toMatch(/^O\s+192\.168\.20\.40\/32 \[110\/2\] via 192\.168\.30\.66/m)
    expect(rt).toMatch(/^C\s+192\.168\.20\.0\/24 is directly connected, GigabitEthernet0\/1$/m)
    expect(rt).not.toMatch(/\[200\/0\]/)
    expect(r1(['show running-config | include ip route']).text).toMatch(/ip route 192\.168\.50\.0 255\.255\.255\.0 10\.0\.0\.6 200/)
    expect(r1(['show ip route 192.168.20.40']).text).toMatch(/Routing entry for 192\.168\.20\.40\/32[\s\S]*\* 192\.168\.30\.66, via GigabitEthernet0\/0\.30/)
    expect(r1(['traceroute 192.168.20.40']).text).toMatch(/^\s+1 192\.168\.30\.66 /m)
    expect(r1(['show ip ospf neighbor']).text).toMatch(/^192\.168\.30\.66\s+1\s+FULL\/DR\s+\S+\s+192\.168\.30\.66\s+GigabitEthernet0\/0\.30$/m)
    // floating static takes over when the primary link goes down
    const fl = r1(['conf t', 'int s0/0/1', 'shutdown', 'end', 'show ip route 192.168.50.10']).last
    expect(fl).toMatch(/Known via "static", distance 200[\s\S]*\* 10\.0\.0\.6/)
    expect(r1(['conf t', 'int s0/0/1', 'shutdown', 'end', 'ping 192.168.50.10']).last).toMatch(/Success rate is 100 percent/)
    // the fix: passive-interface on the guest sub-interface drops the rogue neighbour and its /32
    const fixed = r1(['conf t', 'router ospf 1', 'passive-interface gi0/0.30', 'end', 'show ip route 192.168.20.40'])
    expect(fixed.text).toMatch(/Nbr 192\.168\.30\.66 .* FULL to DOWN/)
    expect(fixed.last).toMatch(/Routing entry for 192\.168\.20\.0\/24[\s\S]*directly connected/)
    expect(r1(['conf t', 'ip route 192.168.60.0 255.255.255.0 10.0.0.2', 'end', 'show ip route static']).last).toMatch(/^S\s+192\.168\.60\.0\/24 \[1\/0\] via 10\.0\.0\.2$/m)
    expect(r1(['ping 192.168.99.9']).text).toMatch(/\.\.\.\.\.\nSuccess rate is 0 percent/)
    expect(r1(['conf t', 'no ip route 0.0.0.0 0.0.0.0 198.51.100.1', 'end', 'ping 192.168.99.9']).last).toMatch(/U\.U\.U/)
    // management and security findings
    expect(r1(['show running-config | section line vty']).text).toMatch(/transport input telnet ssh/)
    expect(r1(['show running-config | include username']).text).toMatch(/username cisco privilege 15 password 7/)
    expect(r1(['show users']).text).toMatch(/vty 1\s+cisco\s+idle\s+\S+ 192\.168\.30\.66/)
    expect(r1(['show logging']).text).toMatch(/LOGIN_SUCCESS: Login Success \[user: cisco\] \[Source: 192\.168\.30\.66\] \[localport: 23\]/)
    expect(r1(['show ntp status']).text).toMatch(/Clock is synchronized, stratum 3, reference is 10\.99\.0\.10/)
    expect(r1(['show snmp community']).text).toMatch(/Community name: public/)
    expect(r1(['show running-config | include logging host']).text).toMatch(/logging host 10\.99\.0\.50/)
    expect(r1(['show access-lists']).text).toMatch(/10 deny ip 192\.168\.30\.0 0\.0\.0\.255 192\.168\.10\.0 0\.0\.0\.255 \(1532 matches\)/)
    const hard = r1(['conf t', 'no username cisco', 'no snmp-server community public', 'line vty 0 4', 'transport input ssh', 'access-class VTY-MGMT in', 'end', 'show running-config | section line vty'])
    expect(hard.last).toMatch(/access-class VTY-MGMT in[\s\S]*transport input ssh/)
    expect(r1(['conf t', 'no username cisco', 'end', 'show users']).last).not.toMatch(/cisco/)
    expect(r1(['show ipv6 interface brief']).text).toMatch(/2001:DB8:ACAD:10::1/)
    expect(r1(['show ipv6 route']).text).toMatch(/S\s+::\/0 \[1\/0\]\n\s+via 2001:DB8:FFFF::1/)
    const nb = r1(['show ipv6 neighbors']).text
    expect(nb).toMatch(/2001:DB8:ACAD:10:21A:2BFF:FE3C:4D25\s+0 001a\.2b3c\.4d25/)
    expect(nb.match(/001a\.2b3c\.4d25/g)).toHaveLength(3)
    expect(nb).toMatch(/FE80::250:56FF:FE9A:7711\s+1 0050\.569a\.7711\s+REACH Gi0\/0\.10/)
    expect(r1(['show ipv6 interface brief']).text).toMatch(/2001:DB8:ACAD:20::1/)
    expect(r1(['sh ip ro', 'conf t', 'do sh ip int br']).text).not.toMatch(/Invalid/)
    expect(r1(['ip route 1.1.1.0 255.255.255.0 10.0.0.2']).text).toMatch(/Invalid/)
  })

  it('SW1 CLI follows IOS modes, abbreviations and the err-disabled recovery', () => {
    expect(cli(['conf t', 'int fa0/5', 'no shut']).text).toMatch(/err-disabled/)
    expect(cli(['conf t', 'int fa0/5', 'shut', 'no shut', 'do show interfaces status']).last).toMatch(/^Fa0\/5 .*connected/m)
    expect(cli(['conf t', 'int g0/1', 'end', 'show interfaces fa0/10']).text).not.toMatch(/Invalid/)
    expect(cli(['conf t', 'int fa0/10', 'duplex auto', 'speed auto', 'end', 'show interfaces fa0/10']).last).toMatch(/Full-duplex, 100Mb\/s/)
    expect(cli(['show']).text).toMatch(/Incomplete command/)
    expect(cli(['shutdown']).text).toMatch(/Invalid input/)
    expect(cli(['show interfaces fa0/99']).text).toMatch(/Invalid input/)
    expect(cli(['clear mac address-table dynamic', 'show mac address-table']).last).not.toMatch(/b827\.eb12\.3456/)
  })
})

const LESSON = (key: string, title: string, extra: Partial<NetLesson> = {}): NetLesson => ({
  key, title, short: `${title} qısa`, pass_mark: 1, pt: [],
  sections: [{ heading: `${title} başlıq`, body: `${title} mətn\n• bənd bir`, simple: `${title} sadə`, example: '', table: [], code: '', note: '', note_kind: 'tip' }],
  questions: [{ id: 'q1', text: `${title} sual?`, options: ['Bəli', 'Xeyr'] }], ...extra,
})
const STATUS = {
  lessons_passed: false, lesson_status: { net: false, addr: false }, lab_open: false, lab_passed: false, lab_best: null, soc_open: false,
  soc_passed: false, soc_best: null, completed: false, pt_done: [] as string[], xp_earned: 0, xp_possible: 110,
}
const MOD: NetModuleDetail = {
  key: 'foundations', num: 1, category: 'basics', title: 'Network Foundations', title_az: 'Şəbəkə əsasları', icon: '🌐', summary: 'IP, MAC, port',
  status: 'ready', lessons: [{ key: 'net', title: 'Şəbəkə nədir' }, { key: 'addr', title: 'Ünvanlar' }], questions: 2, pt_tasks: 1, lab_tasks: 2, soc_tasks: 1,
  ...STATUS, nav: { previous: null, next: 'osi-tcpip' }, faq: [{ q: 'LAN nədir?', a: 'Yerli şəbəkə.' }],
  theory: [
    LESSON('net', 'Şəbəkə nədir', { pt: [{ id: 't1-a', title: 'İlk şəbəkə', mode: 'ok', note: '', expected: 'Ping uğurlu olur', steps: [{ kind: 'do', text: '2 PC və switch qoyun' }, { kind: 'cmd', text: 'ping 192.168.1.11' }] }] }),
    LESSON('addr', 'Ünvanlar', { sections: [{ heading: 'IP və MAC', body: 'IP məntiqi', simple: 'IP — küçə ünvanı', example: 'Poçt', table: [['Ünvan', 'Qat'], ['MAC', '2']], code: 'ipconfig /all', note: 'Diqqətli olun', note_kind: 'warn' }] }),
  ],
  lab: null, soc: null, history: [],
}
const LAB: NonNullable<NetModuleDetail['lab']> = {
  tasks: [
    { id: 'l1', tool: 'terminal', kind: 'text', prompt: 'Default gateway nədir?', hint: 'ipconfig', evidence: '', options: [] },
    { id: 'l2', tool: 'cli', kind: 'text', prompt: 'Fa0/7 statusu?', hint: 'show interfaces status', evidence: '', options: [] },
  ],
  pass_mark: 2, real_tools: [{ tool: 'CMD', command: 'ipconfig /all', shows: 'IP konfiqurasiyası' }], capture: [], cli: 'sw1',
  platform: [{ label: 'Log Explorer', path: '/logs' }],
}
const SOC: NonNullable<NetModuleDetail['soc']> = {
  title: 'Incident #1', brief: 'Səhər PC-A işləmir.', evidence: [{ label: 'System log', text: 'Event ID 4199 — address conflict' }],
  tasks: [{ id: 's1', tool: 'evidence', kind: 'choice', prompt: 'Səbəb nədir?', hint: '', evidence: '', options: ['Kabel', 'IP konflikti'] }],
  pass_mark: 1, conclusion: 'Qısa nəticə yazın.',
}

describe('Networking track pages', () => {
  it('shows the Networking row in the Learning Center', async () => {
    routes((url) => {
      if (url.endsWith('/learning/topics')) return { status: 200, body: { pass_ratio: 0.8, xp_per_topic: 20, items: [] } }
      if (url.endsWith('/scenarios')) return { status: 200, body: { items: [] } }
      if (url.endsWith('/learning/tracks')) return { status: 200, body: { items: [{ key: 'networking', title: 'Networking', modules: 23, available: 13, completed: 2 }] } }
      return null
    })
    renderApp('/learning')
    const nav = await screen.findByRole('navigation', { name: 'Learning tracks' })
    const link = within(nav).getByRole('link', { name: /Networking/ })
    expect(link).toHaveAttribute('href', '/learning/networking')
    expect(link).toHaveTextContent('2/13 modules')
  })

  it('groups the roadmap by category and keeps planned modules unclickable', async () => {
    const summary = (key: string, num: number, category: string, status: 'ready' | 'planned') => ({
      ...MOD, key, num, category, status, title: `Module ${num}`, lessons: status === 'planned' ? [] : MOD.lessons,
    })
    routes((url) => url.endsWith('/learning/tracks/networking') ? { status: 200, body: {
      key: 'networking', title: 'Networking', categories: [{ key: 'basics', title: 'I. Əsaslar' }, { key: 'ip', title: 'II. IP və Routing' }],
      modules: [summary('foundations', 1, 'basics', 'ready'), summary('subnetting', 6, 'ip', 'planned')] } } : null)
    renderApp('/learning/networking')
    expect(await screen.findByRole('heading', { name: 'I. Əsaslar' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Module 1/ })).toHaveAttribute('href', '/learning/networking/foundations')
    expect(screen.queryByRole('link', { name: /Module 6/ })).not.toBeInTheDocument()
    expect(screen.getByText('Hazırlanır')).toBeInTheDocument()
  })

  it('walks lessons, checks each lesson on the server, unlocks the lab and then the SOC scenario', async () => {
    let state: NetModuleDetail = MOD
    const calls: { url: string; body: unknown }[] = []
    routes((url, init) => {
      const body = init?.body ? JSON.parse(String(init.body)) : null
      if (init?.method === 'POST' || init?.method === 'PUT') calls.push({ url, body })
      if (url.endsWith('/pt/t1-a') && init?.method === 'PUT') { state = { ...state, pt_done: body.done ? ['t1-a'] : [] }; return { status: 200, body: { id: 't1-a', done: body.done } } }
      const m = /lessons\/(\w+)\/check$/.exec(url)
      if (m && init?.method === 'POST') {
        const ls = { ...state.lesson_status, [m[1]!]: true }
        const all = Object.values(ls).every(Boolean)
        state = { ...state, lesson_status: ls, lessons_passed: all, lab_open: all, lab: all ? LAB : null }
        return { status: 200, body: { correct: 1, total: 1, passed: true, results: [{ id: 'q1', chosen: 0, correct_option: 0, is_correct: true, explanation: `${m[1]} izah` }] } }
      }
      if (url.endsWith('/foundations/lab') && init?.method === 'POST') {
        state = { ...state, lab_passed: true, soc_open: true, soc: SOC, xp_earned: 50 }
        return { status: 200, body: { correct: 2, total: 2, passed: true, results: [
          { id: 'l1', given: '192.168.10.1', is_correct: true, expected: '192.168.10.1', correct_option: null, explanation: 'ipconfig göstərir.' },
          { id: 'l2', given: 'notconnect', is_correct: true, expected: 'notconnect', correct_option: null, explanation: 'Kabel yoxdur.' }] } }
      }
      if (url.endsWith('/foundations/soc') && init?.method === 'POST') {
        state = { ...state, soc_passed: true, completed: true, xp_earned: 110 }
        return { status: 200, body: { correct: 0, total: 1, passed: true, model_answer: 'Mentor: IP konflikti.', key_points: ['DHCP rezervasiyası'],
          results: [{ id: 's1', given: 0, is_correct: false, expected: 'IP konflikti', correct_option: 1, explanation: '4199 IP konfliktidir.' }] } }
      }
      if (url.endsWith('/learning/tracks/networking/foundations')) return { status: 200, body: state }
      return null
    })
    renderApp('/learning/networking/foundations')
    const user = userEvent.setup()
    expect(await screen.findByText('Şəbəkə nədir sadə')).toBeInTheDocument()
    expect(screen.getByText('bənd bir').tagName).toBe('LI')
    await user.click(screen.getByRole('button', { name: 'I did this in Packet Tracer' }))
    expect(await screen.findByText('Done (self-reported)')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /Next lesson/ }))
    expect(screen.getByText('IP — küçə ünvanı')).toBeInTheDocument()
    expect(screen.getByRole('cell', { name: 'MAC' })).toBeInTheDocument()
    expect(screen.getByText('Diqqət')).toBeInTheDocument()

    await user.click(screen.getByRole('tab', { name: /Practical lab \(locked\)/ }))
    expect(screen.getByText(/bilik yoxlamaları keçildikdən sonra/)).toBeInTheDocument()
    await user.click(screen.getByRole('tab', { name: /Knowledge check 0\/2/ }))
    for (const name of ['Şəbəkə nədir', 'Ünvanlar']) {
      await user.click(screen.getByRole('button', { name: new RegExp(name) }))
      await user.click(screen.getByRole('radio', { name: 'Bəli' }))
      await user.click(screen.getByRole('button', { name: 'Submit answers' }))
      expect(await screen.findByText('1 of 1 correct')).toBeInTheDocument()
    }
    await user.click(await screen.findByRole('button', { name: /Open the lab/ }))

    expect(screen.queryByText(/Düzgün cavab:/)).not.toBeInTheDocument()
    await user.type(screen.getByLabelText('Terminal command'), 'ipconfig{Enter}')
    await user.click(screen.getAllByRole('button', { name: 'Cisco CLI' })[0]!)
    await user.type(screen.getByLabelText('CLI command'), 'sh int status{Enter}')
    expect(screen.getByText(/^Fa0\/7 .*notconnect/)).toBeInTheDocument()
    await user.type(screen.getByLabelText('Answer to task 1'), ' 192.168.10.1 ')
    await user.type(screen.getByLabelText('Answer to task 2'), 'notconnect')
    await user.click(screen.getByRole('button', { name: 'Submit lab' }))
    expect(await screen.findByText('2 of 2 correct')).toBeInTheDocument()
    expect(calls.find((c) => c.url.endsWith('/lab'))?.body).toEqual({ answers: { l1: '192.168.10.1', l2: 'notconnect' } })
    await user.click(await screen.findByRole('button', { name: /Open the SOC scenario/ }))

    expect(screen.getByText('Event ID 4199 — address conflict')).toBeInTheDocument()
    expect(screen.queryByText('Mentor: IP konflikti.')).not.toBeInTheDocument()
    await user.click(screen.getByRole('radio', { name: 'Kabel' }))
    const submit = screen.getByRole('button', { name: 'Submit investigation' })
    expect(submit).toBeDisabled()
    await user.type(screen.getByLabelText(/Nəticəniz/), 'Kabel problemi ola bilər, yoxlanılmalıdır.')
    await user.click(submit)
    expect(await screen.findByText('Mentor: IP konflikti.')).toBeInTheDocument()
    expect(screen.getByText(/Düzgün cavab: IP konflikti/)).toBeInTheDocument()
    expect(calls.find((c) => c.url.endsWith('/soc'))?.body).toEqual({ answers: { s1: 0 }, conclusion: 'Kabel problemi ola bilər, yoxlanılmalıdır.' })

    await user.click(screen.getByRole('tab', { name: /Completion/ }))
    expect(await screen.findByText('Module complete')).toBeInTheDocument()
    expect(screen.getByText(/XP earned in this module/)).toHaveTextContent('110 / 110')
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

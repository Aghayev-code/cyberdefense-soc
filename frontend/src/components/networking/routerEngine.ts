/**
 * Cisco IOS-style CLI simulator of the synthetic lab router R1 (ISR 2911 + HWIC-2T). Pure functions: runRouter(line, state) -> [output, next state].
 * Nothing is sent to a real device. The Networking modules 16-19 lab tasks are answered from these outputs; keep them in step with the backend.
 *
 * Built-in findings the lab tasks ask about (all synthetic): an OSPF neighbour 192.168.30.66 on the GUEST sub-interface (no passive-interface)
 * that injects a /32 route for the payroll server 192.168.20.40, the default account "cisco" with a type 7 password, Telnet allowed on the VTY
 * lines without an access-class, and the SNMP community "public".
 */

export type RMode = 'user' | 'priv' | 'config' | 'if' | 'router' | 'line'

interface Iface { name: string; long: string; ip: string; len: number; admin: boolean; link: boolean; desc: string; v6: string[] }
interface Static { net: string; len: number; via: string; ad: number }

export interface RouterState {
  mode: RMode
  iface: string | null
  ifaces: Iface[]
  statics: Static[]
  passive: string[]            // OSPF passive interfaces
  users: string[]              // local accounts
  vtyTransport: string         // "telnet ssh" | "ssh"
  vtyAcl: string               // access-class on the VTY lines ('' = none)
  snmpPublic: boolean
}

const H = 'R1'

function iface(name: string, long: string, ip: string, len: number, desc: string, v6: string[] = [], partial: Partial<Iface> = {}): Iface {
  return { name, long, ip, len, admin: true, link: true, desc, v6, ...partial }
}

export function initialRouter(): RouterState {
  return {
    mode: 'priv', iface: null,
    ifaces: [
      iface('Gi0/0', 'GigabitEthernet0/0', '', 0, 'TRUNK-SW1'),
      iface('Gi0/0.10', 'GigabitEthernet0/0.10', '192.168.10.1', 24, 'VLAN10-USERS', ['2001:DB8:ACAD:10::1/64']),
      iface('Gi0/0.30', 'GigabitEthernet0/0.30', '192.168.30.1', 24, 'VLAN30-GUEST'),
      iface('Gi0/0.40', 'GigabitEthernet0/0.40', '192.168.40.1', 24, 'VLAN40-PRINTERS'),
      iface('Gi0/1', 'GigabitEthernet0/1', '192.168.20.1', 24, 'SERVERS', ['2001:DB8:ACAD:20::1/64']),
      iface('Gi0/2', 'GigabitEthernet0/2', '10.99.0.1', 24, 'MGMT'),
      iface('Se0/0/0', 'Serial0/0/0', '198.51.100.2', 30, 'WAN-ISP', ['2001:DB8:FFFF::2/64']),
      iface('Se0/0/1', 'Serial0/0/1', '10.0.0.1', 30, 'R2-BRANCH-PRIMARY'),
      iface('Se0/1/0', 'Serial0/1/0', '10.0.0.5', 30, 'R2-BRANCH-BACKUP'),
    ],
    statics: [{ net: '0.0.0.0', len: 0, via: '198.51.100.1', ad: 1 }, { net: '192.168.50.0', len: 24, via: '10.0.0.6', ad: 200 }],
    passive: ['Gi0/0.10', 'Gi0/0.40', 'Gi0/1', 'Gi0/2'],
    users: ['netadmin', 'cisco'], vtyTransport: 'telnet ssh', vtyAcl: '', snmpPublic: true,
  }
}

// ---------------------------------------------------------------- addressing helpers

const toInt = (ip: string) => ip.split('.').reduce((a, o) => a * 256 + Number(o), 0)
const toIp = (n: number) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.')
const maskOf = (len: number) => (len === 0 ? 0 : (2 ** 32 - 2 ** (32 - len)))
const netOf = (ip: string, len: number) => toIp(Math.floor(toInt(ip) / 2 ** (32 - len)) * 2 ** (32 - len))
const inNet = (ip: string, net: string, len: number) => netOf(ip, len) === netOf(net, len)
const isIp = (s: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s) && s.split('.').every((o) => Number(o) <= 255)
function lenOfMask(m: string): number | null {
  if (!isIp(m)) return null
  const n = toInt(m)
  for (let l = 0; l <= 32; l++) if (maskOf(l) === n) return l
  return null
}
const maskStr = (len: number) => toIp(maskOf(len))
const up = (i: Iface) => i.admin && i.link
const pad = (s: string, n: number) => (s.length >= n ? s + ' ' : s + ' '.repeat(n - s.length))

// ---------------------------------------------------------------- routing table

interface Route { code: string; net: string; len: number; ad: number; metric: number; via: string; out: string }

function parentUp(s: RouterState, i: Iface): boolean {
  if (!i.name.includes('.')) return up(i)
  const p = s.ifaces.find((x) => x.name === i.name.split('.')[0])
  return !!p && up(p) && up(i)
}

function connected(s: RouterState): Route[] {
  return s.ifaces.filter((i) => i.ip && parentUp(s, i)).flatMap((i) => [
    { code: 'C', net: netOf(i.ip, i.len), len: i.len, ad: 0, metric: 0, via: '', out: i.long },
    { code: 'L', net: i.ip, len: 32, ad: 0, metric: 0, via: '', out: i.long },
  ])
}

/** The rogue OSPF neighbour exists while the GUEST sub-interface is up and not passive. */
export function rogueNeighbour(s: RouterState): boolean {
  const g = s.ifaces.find((x) => x.name === 'Gi0/0.30')!
  return parentUp(s, g) && !s.passive.includes('Gi0/0.30')
}
const primaryUp = (s: RouterState) => parentUp(s, s.ifaces.find((x) => x.name === 'Se0/0/1')!)

function ospf(s: RouterState): Route[] {
  const r: Route[] = []
  if (primaryUp(s)) {
    r.push({ code: 'O', net: '192.168.50.0', len: 24, ad: 110, metric: 65, via: '10.0.0.2', out: 'Serial0/0/1' })
    r.push({ code: 'O', net: '2.2.2.2', len: 32, ad: 110, metric: 65, via: '10.0.0.2', out: 'Serial0/0/1' })
  }
  if (rogueNeighbour(s)) r.push({ code: 'O', net: '192.168.20.40', len: 32, ad: 110, metric: 2, via: '192.168.30.66', out: 'GigabitEthernet0/0.30' })
  return r
}

export function routes(s: RouterState): Route[] {
  const conn = connected(s)
  const dyn = ospf(s)
  const table: Route[] = [...conn]
  const has = (net: string, len: number) => table.find((r) => r.net === net && r.len === len)
  // static routes: installed when the next hop is on a connected network; a higher AD loses to an existing route for the same prefix
  const candidates: Route[] = [...dyn]
  for (const st of s.statics) {
    const outIf = conn.find((c) => c.code === 'C' && inNet(st.via, c.net, c.len))
    if (outIf) candidates.push({ code: st.len === 0 ? 'S*' : 'S', net: st.net, len: st.len, ad: st.ad, metric: 0, via: st.via, out: '' })
  }
  candidates.sort((a, b) => a.ad - b.ad)
  for (const c of candidates) if (!has(c.net, c.len)) table.push(c)
  return table
}

function lookup(s: RouterState, ip: string): Route | undefined {
  return routes(s).filter((r) => r.code !== 'L' || r.net === ip).filter((r) => inNet(ip, r.net, r.len)).sort((a, b) => b.len - a.len)[0]
}

function showRoute(s: RouterState, filter?: string): string[] {
  const head = ['Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP',
    '       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area',
    '       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2',
    '       E1 - OSPF external type 1, E2 - OSPF external type 2', '       i - IS-IS, * - candidate default, U - per-user static route', '',
    'Gateway of last resort is ' + (routes(s).some((r) => r.code === 'S*') ? '198.51.100.1 to network 0.0.0.0' : 'not set'), '']
  const rs = routes(s).filter((r) => !filter || (filter === 'static' ? r.code.startsWith('S') : filter === 'ospf' ? r.code === 'O' : filter === 'connected' ? r.code === 'C' || r.code === 'L' : true))
    .sort((a, b) => toInt(a.net) - toInt(b.net) || a.len - b.len)
  const lines = rs.map((r) => {
    const pfx = `${r.net}/${r.len}`
    if (r.code === 'C' || r.code === 'L') return `${pad(r.code, 9)}${pfx} is directly connected, ${r.out}`
    const out = r.out ? `, 00:${r.code === 'O' ? '14:32' : '41:07'}, ${r.out}` : ''
    return `${pad(r.code, 9)}${pfx} [${r.ad}/${r.metric}] via ${r.via}${out}`
  })
  return filter ? lines : [...head, ...lines]
}

function routeEntry(s: RouterState, ip: string): string[] {
  const r = lookup(s, ip)
  if (!r) return ['% Network not in table']
  const src = r.code === 'O' ? 'ospf 1' : r.code.startsWith('S') ? 'static' : 'connected'
  return [`Routing entry for ${r.net}/${r.len}`, `  Known via "${src}", distance ${r.ad}, metric ${r.metric}${r.code === 'O' ? ', type intra area' : ''}`,
    ...(r.code === 'O' ? [`  Last update from ${r.via} on ${r.out}, 00:14:32 ago`] : []),
    '  Routing Descriptor Blocks:', `  * ${r.via || 'directly connected'}${r.out ? `, via ${r.out}` : ''}`, `      Route metric is ${r.metric}, traffic share count is 1`]
}

// ---------------------------------------------------------------- ping / traceroute

const HOSTS = new Set(['192.168.10.2', '192.168.10.5', '192.168.10.25', '192.168.10.53', '192.168.20.21', '192.168.20.25', '192.168.20.40', '192.168.20.80',
  '192.168.30.66', '192.168.40.15', '10.99.0.10', '10.99.0.21', '10.99.0.50', '198.51.100.1', '203.0.113.1', '203.0.113.10', '10.0.0.2', '10.0.0.6',
  '192.168.50.1', '192.168.50.10', '2.2.2.2'])

function reach(s: RouterState, ip: string): { ok: boolean; hops: string[] } {
  const r = lookup(s, ip)
  if (!r) return { ok: false, hops: [] }
  if (r.code === 'L') return { ok: true, hops: [ip] }
  if (r.code === 'C') return { ok: HOSTS.has(ip), hops: [HOSTS.has(ip) ? ip : '*'] }
  const nhOk = HOSTS.has(r.via)
  if (!nhOk) return { ok: false, hops: ['*'] }
  if (r.via === '198.51.100.1') return { ok: HOSTS.has(ip), hops: ['198.51.100.1', ...(ip === '203.0.113.10' ? ['203.0.113.1', ip] : HOSTS.has(ip) ? [ip] : ['*'])] }
  if (r.via === '192.168.30.66') return { ok: true, hops: ['192.168.30.66', ip] }   // MITM: an extra hop in front of a connected server
  return { ok: HOSTS.has(ip), hops: [r.via, ...(ip === r.via ? [] : [HOSTS.has(ip) ? ip : '*'])] }
}

function ping(s: RouterState, ip: string): string[] {
  if (!isIp(ip)) return ['% Unrecognized host or address, or protocol not running.']
  const r = reach(s, ip)
  const head = ['Type escape sequence to abort.', `Sending 5, 100-byte ICMP Echos to ${ip}, timeout is 2 seconds:`]
  if (r.ok) return [...head, '!!!!!', 'Success rate is 100 percent (5/5), round-trip min/avg/max = 1/2/4 ms']
  if (!lookup(s, ip)) return [...head, 'U.U.U', 'Success rate is 0 percent (0/5)']
  return [...head, '.....', 'Success rate is 0 percent (0/5)']
}

function traceroute(s: RouterState, ip: string): string[] {
  if (!isIp(ip)) return ['% Unrecognized host or address, or protocol not running.']
  const r = reach(s, ip)
  const out = ['Type escape sequence to abort.', `Tracing the route to ${ip}`, 'VRF info: (vrf in name/id, vrf out name/id)']
  if (!r.hops.length) return [...out, '  1  *  *  *', '% Destination unreachable (no route)']
  r.hops.forEach((h, i) => out.push(h === '*' ? `  ${i + 1}  *  *  *` : `  ${i + 1} ${h} ${4 + i * 3} msec ${3 + i * 3} msec ${5 + i * 3} msec`))
  return out
}

// ---------------------------------------------------------------- show commands

function showIpIntBrief(s: RouterState): string[] {
  return ['Interface                  IP-Address      OK? Method Status                Protocol',
    ...s.ifaces.map((i) => {
      const st = !i.admin ? 'administratively down' : parentUp(s, i) ? 'up' : 'down'
      return `${pad(i.long, 27)}${pad(i.ip || 'unassigned', 16)}YES ${i.ip ? 'NVRAM' : 'unset'}  ${pad(st, 22)}${parentUp(s, i) ? 'up' : 'down'}`
    })]
}

function showOspfNeighbor(s: RouterState): string[] {
  const out = ['', 'Neighbor ID     Pri   State           Dead Time   Address         Interface']
  if (primaryUp(s)) out.push('2.2.2.2           0   FULL/  -        00:00:36    10.0.0.2        Serial0/0/1')
  if (rogueNeighbour(s)) out.push('192.168.30.66     1   FULL/DR         00:00:33    192.168.30.66   GigabitEthernet0/0.30')
  return out
}

function showProtocols(s: RouterState): string[] {
  return ['*** IP Routing is NSF aware ***', '', 'Routing Protocol is "ospf 1"', '  Outgoing update filter list for all interfaces is not set',
    '  Incoming update filter list for all interfaces is not set', '  Router ID 1.1.1.1', '  Number of areas in this router is 1. 1 normal 0 stub 0 nssa',
    '  Maximum path: 4', '  Routing for Networks:', '    10.0.0.0 0.0.0.3 area 0', '    192.168.10.0 0.0.0.255 area 0', '    192.168.20.0 0.0.0.255 area 0',
    '    192.168.30.0 0.0.0.255 area 0', '    192.168.40.0 0.0.0.255 area 0', '  Passive Interface(s):', ...s.passive.map((p) => `    ${s.ifaces.find((i) => i.name === p)!.long}`),
    '  Routing Information Sources:', '    Gateway         Distance      Last Update',
    ...(primaryUp(s) ? ['    2.2.2.2              110      00:14:32'] : []), ...(rogueNeighbour(s) ? ['    192.168.30.66        110      00:14:30'] : []),
    '  Distance: (default is 110)']
}

function runningConfig(s: RouterState): string[] {
  const ifs = s.ifaces.flatMap((i) => [
    `interface ${i.long}`, ...(i.desc ? [` description ${i.desc}`] : []),
    ...(i.name.includes('.') ? [` encapsulation dot1Q ${i.name.split('.')[1]}`] : []),
    i.ip ? ` ip address ${i.ip} ${maskStr(i.len)}` : ' no ip address',
    ...(i.name === 'Gi0/0.30' ? [' ip access-group 130 in'] : []),
    ...(i.name === 'Se0/0/0' ? [' ip nat outside'] : i.name.startsWith('Gi0/0.') ? [' ip nat inside'] : []),
    ...i.v6.map((a) => ` ipv6 address ${a}`), ...(i.v6.length ? [' ipv6 address FE80::1 link-local'] : []),
    ...(!i.admin ? [' shutdown'] : []), '!'])
  return ['Building configuration...', '', 'Current configuration : 4211 bytes', '!', 'version 15.4', 'service timestamps log datetime msec localtime',
    'service password-encryption', '!', `hostname ${H}`, '!', 'logging buffered 16384 informational',
    'enable secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM', '!', 'clock timezone AZT 4 0', 'ip domain name netlab.local', 'ipv6 unicast-routing', '!',
    ...s.users.map((u) => (u === 'cisco' ? 'username cisco privilege 15 password 7 0822455D0A16'
      : `username ${u} privilege 15 secret 9 $9$C1ljdl3YhGqjbs$8Jm0E6zJcRkJcNqq7TSA2u1pbx1Kp8V4yQyqG3mVb4c`)),
    '!', 'ip ssh version 2', 'ip ssh time-out 60', '!', ...ifs,
    'router ospf 1', ' router-id 1.1.1.1', ...s.passive.map((p) => ` passive-interface ${s.ifaces.find((i) => i.name === p)!.long}`),
    ' network 10.0.0.0 0.0.0.3 area 0', ' network 192.168.10.0 0.0.0.255 area 0', ' network 192.168.20.0 0.0.0.255 area 0',
    ' network 192.168.30.0 0.0.0.255 area 0', ' network 192.168.40.0 0.0.0.255 area 0', '!',
    'ip nat inside source list 1 interface Serial0/0/0 overload',
    ...s.statics.map((st) => `ip route ${st.net} ${maskStr(st.len)} ${st.via}${st.ad !== 1 ? ` ${st.ad}` : ''}`),
    'ipv6 route ::/0 2001:DB8:FFFF::1', '!',
    'ip access-list standard VTY-MGMT', ' permit 10.99.0.0 0.0.0.255', '!',
    'access-list 1 permit 192.168.0.0 0.0.255.255',
    'access-list 130 deny   ip 192.168.30.0 0.0.0.255 192.168.10.0 0.0.0.255', 'access-list 130 permit ip any any', '!',
    'logging trap informational', 'logging source-interface GigabitEthernet0/2', 'logging host 10.99.0.50', '!',
    ...(s.snmpPublic ? ['snmp-server community public RO'] : []), 'snmp-server community N3tL4b-RO-2026 RO 1', 'snmp-server location Baku-HQ-Rack2',
    'snmp-server host 10.99.0.50 version 2c N3tL4b-RO-2026', '!', 'ntp server 10.99.0.10 prefer', '!',
    'line con 0', ' logging synchronous', ' login local', 'line vty 0 4', ...(s.vtyAcl ? [` access-class ${s.vtyAcl} in`] : []),
    ' exec-timeout 10 0', ' login local', ` transport input ${s.vtyTransport}`, '!', 'end']
}

function pipe(lines: string[], op: string, arg: string): string[] {
  const a = arg.toLowerCase()
  if ('include'.startsWith(op)) return lines.filter((l) => l.toLowerCase().includes(a))
  if ('exclude'.startsWith(op)) return lines.filter((l) => !l.toLowerCase().includes(a))
  if ('section'.startsWith(op)) {
    const out: string[] = []
    let on = false
    for (const l of lines) {
      if (!l.startsWith(' ')) on = l.toLowerCase().includes(a)
      if (on && l !== '!') out.push(l)
    }
    return out
  }
  return ['% Invalid input detected at \'^\' marker.']
}

const LOG = [
  'Syslog logging: enabled (0 messages dropped, 2 messages rate-limited, 0 flushes, 0 overruns, xml disabled, filtering disabled)',
  '    Console logging: level debugging, 212 messages logged', '    Buffer logging:  level informational, 188 messages logged',
  '    Trap logging: level informational, 191 message lines logged', '        Logging to 10.99.0.50  (udp port 514, audit disabled, link up), 191 message lines logged', '',
  'Log Buffer (16384 bytes):',
  '*Dec 14 08:00:03.112: %NTP-5-PEERSYNC: NTP synced to peer 10.99.0.10',
  '*Dec 14 09:15:20.480: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: netadmin] [Source: 10.99.0.21] [localport: 22] at 09:15:20 AZT Mon Dec 14 2026',
  '*Dec 14 09:16:02.771: %SYS-5-CONFIG_I: Configured from console by netadmin on vty0 (10.99.0.21)',
  '*Dec 15 02:09:41.008: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 192.168.30.66] [localport: 23] [Reason: Login Authentication Failed] at 02:09:41 AZT Tue Dec 15 2026',
  '*Dec 15 02:09:49.315: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: root] [Source: 192.168.30.66] [localport: 23] [Reason: Login Authentication Failed] at 02:09:49 AZT Tue Dec 15 2026',
  '*Dec 15 02:10:03.902: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: cisco] [Source: 192.168.30.66] [localport: 23] at 02:10:03 AZT Tue Dec 15 2026',
  '*Dec 15 02:11:27.540: %SYS-5-CONFIG_I: Configured from console by cisco on vty1 (192.168.30.66)',
  '*Dec 15 02:13:05.226: %OSPF-5-ADJCHG: Process 1, Nbr 192.168.30.66 on GigabitEthernet0/0.30 from LOADING to FULL, Loading Done',
  '*Dec 15 02:13:40.661: %SNMP-3-AUTHFAIL: Authentication failure for SNMP req from host 192.168.30.66',
  '*Dec 15 07:58:12.004: %LINEPROTO-5-UPDOWN: Line protocol on Interface Serial0/1/0, changed state to up',
]

function showNtp(): string[] {
  return ['Clock is synchronized, stratum 3, reference is 10.99.0.10', 'nominal freq is 250.0000 Hz, actual freq is 249.9998 Hz, precision is 2**24',
    'ntp uptime is 3542900 (1/100 of seconds), resolution is 4000', 'reference time is EB1F2A61.1A3D7C05 (10:14:09.102 AZT Tue Dec 15 2026)',
    'clock offset is 0.4120 msec, root delay is 21.30 msec', 'root dispersion is 34.85 msec, peer dispersion is 1.02 msec', 'loopfilter state is \'CTRL\' (Normal Controlled Loop), drift is 0.000000781 s/s',
    'system poll interval is 64, last update was 13 sec ago.']
}

function showUsers(s: RouterState): string[] {
  return ['    Line       User       Host(s)              Idle       Location', '*  0 con 0     netadmin   idle                 00:00:00',
    '   2 vty 0     netadmin   idle                 00:03:12 10.99.0.21',
    ...(s.users.includes('cisco') && s.vtyTransport.includes('telnet') ? ['   3 vty 1     cisco      idle                 07:41:55 192.168.30.66'] : []),
    '', '  Interface    User               Mode         Idle     Peer Address']
}

function showAcl(): string[] {
  return ['Standard IP access list 1', '    10 permit 192.168.0.0, wildcard bits 0.0.255.255 (412904 matches)',
    'Extended IP access list 130', '    10 deny ip 192.168.30.0 0.0.0.255 192.168.10.0 0.0.0.255 (1532 matches)', '    20 permit ip any any (88211 matches)',
    'Standard IP access list VTY-MGMT', '    10 permit 10.99.0.0, wildcard bits 0.0.0.255']
}

function showV6Brief(s: RouterState): string[] {
  return s.ifaces.filter((i) => i.v6.length).flatMap((i) => [`${pad(i.long, 27)}[${parentUp(s, i) ? 'up/up' : 'down/down'}]`, '    FE80::1', ...i.v6.map((a) => `    ${a.split('/')[0]}`)])
}

function showV6Route(s: RouterState): string[] {
  const out = ['IPv6 Routing Table - default - 8 entries', 'Codes: C - Connected, L - Local, S - Static, U - Per-user Static route', '       O - OSPF Intra, ND - ND Default, NDp - ND Prefix', '',
    'S   ::/0 [1/0]', '     via 2001:DB8:FFFF::1']
  for (const i of s.ifaces.filter((x) => x.v6.length && parentUp(s, x))) {
    const [addr] = i.v6[0]!.split('/')
    const pfx = addr!.split('::')[0] + '::'
    out.push(`C   ${pfx}/64 [0/0]`, `     via ${i.long}, directly connected`, `L   ${addr}/128 [0/0]`, `     via ${i.long}, receive`)
  }
  out.push('L   FF00::/8 [0/0]', '     via Null0, receive')
  return out
}

function showV6Neighbors(): string[] {
  return ['IPv6 Address                              Age Link-layer Addr State Interface',
    'FE80::21A:2BFF:FE3C:4D25                    0 001a.2b3c.4d25  REACH Gi0/0.10',
    '2001:DB8:ACAD:10:21A:2BFF:FE3C:4D25         0 001a.2b3c.4d25  REACH Gi0/0.10',
    '2001:DB8:ACAD:10:9C4E:51D2:E8A7:3B10        1 001a.2b3c.4d25  STALE Gi0/0.10',
    '2001:DB8:ACAD:10:6C1F:93B2:47A0:9D11        2 001a.2b3c.4d31  STALE Gi0/0.10',
    'FE80::250:56FF:FE9A:7711                    1 0050.569a.7711  REACH Gi0/0.10',
    '2001:DB8:ACAD:20::80                        0 0050.569a.2080  REACH Gi0/1',
    'FE80::1                                     0 00d0.bc11.0001  REACH Se0/0/0']
}

function showSnmp(s: RouterState): string[] {
  return [...(s.snmpPublic ? ['Community name: public', 'Community Index: public', 'Community SecurityName: public', 'storage-type: nonvolatile        active', ''] : []),
    'Community name: N3tL4b-RO-2026', 'Community Index: N3tL4b-RO-2026', 'Community SecurityName: N3tL4b-RO-2026', 'storage-type: nonvolatile        active access-list: 1']
}

const CDP = ['Capability Codes: R - Router, T - Trans Bridge, B - Source Route Bridge', '                  S - Switch, H - Host, I - IGMP, r - Repeater, P - Phone', '',
  'Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID', 'SW1              Gig 0/0           151             S I    WS-C2960  Gig 0/1',
  'R2-BRANCH        Ser 0/0/1         164             R B S I  ISR4321   Ser 0/1/0', 'MGMT-SW          Gig 0/2           133             S I    WS-C2960  Gig 0/24']

// ---------------------------------------------------------------- parser

type Handler = (s: RouterState, a: string[]) => [string[], RouterState]
interface Cmd { modes: RMode[]; words: string[]; run: Handler; help: string }
const INVALID = ["% Invalid input detected at '^' marker."]

function ifName(raw: string): string | null {
  const m = /^(g|gi|gig|giga|gigabit|gigabitethernet|s|se|ser|serial)\s*(0\/\d(?:\/\d)?(?:\.\d{1,4})?)$/i.exec(raw.trim())
  if (!m) return null
  return (m[1]!.toLowerCase().startsWith('g') ? 'Gi' : 'Se') + m[2]
}
const findIf = (s: RouterState, raw: string) => { const n = ifName(raw); return n ? s.ifaces.find((i) => i.name === n) : undefined }
const setIf = (s: RouterState, name: string, c: Partial<Iface>): RouterState => ({ ...s, ifaces: s.ifaces.map((i) => (i.name === name ? { ...i, ...c } : i)) })

function parseRoute(a: string[]): Static | null {
  const [net, mask, via, ad] = a
  const len = lenOfMask(mask ?? '')
  if (!net || !isIp(net) || len === null || !via || !isIp(via)) return null
  const d = ad === undefined ? 1 : Number(ad)
  if (!Number.isInteger(d) || d < 1 || d > 255) return null
  return { net: netOf(net, len), len, via, ad: d }
}

const CMDS: Cmd[] = [
  { modes: ['user'], words: ['enable'], help: 'enable', run: (s) => [[], { ...s, mode: 'priv' }] },
  { modes: ['priv'], words: ['disable'], help: 'disable', run: (s) => [[], { ...s, mode: 'user' }] },
  { modes: ['priv'], words: ['configure', 'terminal'], help: 'configure terminal', run: (s) => [['Enter configuration commands, one per line.  End with CNTL/Z.'], { ...s, mode: 'config' }] },
  { modes: ['config', 'if', 'router', 'line'], words: ['end'], help: 'end', run: (s) => [['%SYS-5-CONFIG_I: Configured from console by console'], { ...s, mode: 'priv', iface: null }] },
  { modes: ['config', 'if', 'router', 'line'], words: ['exit'], help: 'exit', run: (s) => [[], s.mode === 'config' ? { ...s, mode: 'priv' } : { ...s, mode: 'config', iface: null }] },
  { modes: ['user', 'priv'], words: ['exit'], help: 'exit', run: (s) => [['(Lab sessiyası açıq qalır.)'], s] },
  { modes: ['config', 'if', 'router', 'line'], words: ['interface', '<rest>'], help: 'interface s0/0/1',
    run: (s, [a]) => { const i = findIf(s, a!); return i ? [[], { ...s, mode: 'if', iface: i.name }] : [INVALID, s] } },
  { modes: ['if'], words: ['shutdown'], help: 'shutdown', run: (s) => {
    const i = s.ifaces.find((x) => x.name === s.iface)!
    const out = [`%LINK-5-CHANGED: Interface ${i.long}, changed state to administratively down`]
    if (i.name === 'Se0/0/1') out.push('%OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on Serial0/0/1 from FULL to DOWN, Neighbor Down: Interface down or detached')
    if (i.name === 'Gi0/0.30' && rogueNeighbour(s)) out.push('%OSPF-5-ADJCHG: Process 1, Nbr 192.168.30.66 on GigabitEthernet0/0.30 from FULL to DOWN, Neighbor Down: Interface down or detached')
    return [out, setIf(s, i.name, { admin: false })]
  } },
  { modes: ['if'], words: ['no', 'shutdown'], help: 'no shutdown', run: (s) => {
    const i = s.ifaces.find((x) => x.name === s.iface)!
    const out = [`%LINK-3-UPDOWN: Interface ${i.long}, changed state to up`, `%LINEPROTO-5-UPDOWN: Line protocol on Interface ${i.long}, changed state to up`]
    if (i.name === 'Se0/0/1' && !i.admin) out.push('%OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on Serial0/0/1 from LOADING to FULL, Loading Done')
    return [out, setIf(s, i.name, { admin: true })]
  } },
  { modes: ['if'], words: ['description', '<rest>'], help: 'description TEXT', run: (s, [a]) => [[], setIf(s, s.iface!, { desc: (a ?? '').slice(0, 40) })] },
  { modes: ['config'], words: ['ip', 'route', '<rest>'], help: 'ip route 192.168.60.0 255.255.255.0 10.0.0.2 [AD]', run: (s, [a]) => {
    const r = parseRoute((a ?? '').split(/\s+/))
    if (!r) return [INVALID, s]
    return [[], { ...s, statics: [...s.statics.filter((x) => !(x.net === r.net && x.len === r.len && x.via === r.via)), r] }]
  } },
  { modes: ['config'], words: ['no', 'ip', 'route', '<rest>'], help: 'no ip route 192.168.50.0 255.255.255.0 10.0.0.6', run: (s, [a]) => {
    const [net, mask, via] = (a ?? '').split(/\s+/)
    const len = lenOfMask(mask ?? '')
    if (!net || len === null) return [INVALID, s]
    const keep = s.statics.filter((x) => !(x.net === netOf(net, len) && x.len === len && (!via || x.via === via)))
    return keep.length === s.statics.length ? [['%No matching route to delete'], s] : [[], { ...s, statics: keep }]
  } },
  { modes: ['config'], words: ['router', 'ospf', '<word>'], help: 'router ospf 1', run: (s, [a]) => (a === '1' ? [[], { ...s, mode: 'router' }] : [['% Lab-da yalnız OSPF prosesi 1 var.'], s]) },
  { modes: ['router'], words: ['passive-interface', '<rest>'], help: 'passive-interface gi0/0.30', run: (s, [a]) => {
    const i = findIf(s, a!)
    if (!i) return [INVALID, s]
    const out = i.name === 'Gi0/0.30' && rogueNeighbour(s)
      ? ['%OSPF-5-ADJCHG: Process 1, Nbr 192.168.30.66 on GigabitEthernet0/0.30 from FULL to DOWN, Neighbor Down: Interface down or detached'] : []
    return [out, { ...s, passive: [...new Set([...s.passive, i.name])] }]
  } },
  { modes: ['router'], words: ['no', 'passive-interface', '<rest>'], help: 'no passive-interface gi0/0.10', run: (s, [a]) => {
    const i = findIf(s, a!)
    return i ? [[], { ...s, passive: s.passive.filter((p) => p !== i.name) }] : [INVALID, s]
  } },
  { modes: ['config'], words: ['no', 'username', '<word>'], help: 'no username cisco', run: (s, [a]) => {
    if (a === 'netadmin') return [['% Lab: son admin hesabını silmək olmaz (özünüzü bağlayardınız).'], s]
    return s.users.includes(a!) ? [[], { ...s, users: s.users.filter((u) => u !== a) }] : [['% User not found'], s]
  } },
  { modes: ['config'], words: ['no', 'snmp-server', 'community', '<word>'], help: 'no snmp-server community public', run: (s, [a]) => (a === 'public' ? [[], { ...s, snmpPublic: false }] : [INVALID, s]) },
  { modes: ['config'], words: ['line', 'vty', '<word>', '<word>'], help: 'line vty 0 4', run: (s, [a, b]) => (a === '0' && b === '4' ? [[], { ...s, mode: 'line' }] : [INVALID, s]) },
  { modes: ['line'], words: ['transport', 'input', '<rest>'], help: 'transport input ssh', run: (s, [a]) => {
    const v = (a ?? '').toLowerCase().split(/\s+/).sort().join(' ')
    return ['ssh', 'telnet', 'ssh telnet', 'none'].includes(v) ? [[], { ...s, vtyTransport: v === 'ssh telnet' ? 'telnet ssh' : v }] : [INVALID, s]
  } },
  { modes: ['line'], words: ['access-class', '<word>', '<word>'], help: 'access-class VTY-MGMT in', run: (s, [a, b]) => (b === 'in' && ['VTY-MGMT', '1'].includes(a!) ? [[], { ...s, vtyAcl: a! }] : [INVALID, s]) },
  { modes: ['user', 'priv'], words: ['show', 'ip', 'interface', 'brief'], help: 'show ip interface brief', run: (s) => [showIpIntBrief(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'ip', 'route', 'static'], help: 'show ip route static', run: (s) => [showRoute(s, 'static'), s] },
  { modes: ['user', 'priv'], words: ['show', 'ip', 'route', 'ospf'], help: 'show ip route ospf', run: (s) => [showRoute(s, 'ospf'), s] },
  { modes: ['user', 'priv'], words: ['show', 'ip', 'route', 'connected'], help: 'show ip route connected', run: (s) => [showRoute(s, 'connected'), s] },
  { modes: ['user', 'priv'], words: ['show', 'ip', 'route', '<word>'], help: 'show ip route 192.168.20.40', run: (s, [a]) => (isIp(a!) ? [routeEntry(s, a!), s] : [INVALID, s]) },
  { modes: ['user', 'priv'], words: ['show', 'ip', 'route'], help: 'show ip route', run: (s) => [showRoute(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'ip', 'ospf', 'neighbor'], help: 'show ip ospf neighbor', run: (s) => [showOspfNeighbor(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'ip', 'protocols'], help: 'show ip protocols', run: (s) => [showProtocols(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'ip', 'ssh'], help: 'show ip ssh', run: (s) => [['SSH Enabled - version 2.0', 'Authentication methods:publickey,keyboard-interactive,password',
    'Authentication timeout: 60 secs; Authentication retries: 3', 'Minimum expected Diffie Hellman key size : 2048 bits', 'IOS Keys in SECSH format(ssh-rsa, base64 encoded): R1.netlab.local'], s] },
  { modes: ['user', 'priv'], words: ['show', 'users'], help: 'show users', run: (s) => [showUsers(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'access-lists'], help: 'show access-lists', run: (s) => [showAcl(), s] },
  { modes: ['user', 'priv'], words: ['show', 'ntp', 'status'], help: 'show ntp status', run: (s) => [showNtp(), s] },
  { modes: ['user', 'priv'], words: ['show', 'ntp', 'associations'], help: 'show ntp associations', run: (s) => [['', '  address         ref clock       st   when   poll reach  delay  offset   disp',
    '*~10.99.0.10      192.0.2.123      2     13     64   377  21.30   0.412   1.020', ' * sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured'], s] },
  { modes: ['user', 'priv'], words: ['show', 'clock'], help: 'show clock', run: (s) => [['*10:14:22.381 AZT Tue Dec 15 2026'], s] },
  { modes: ['priv'], words: ['show', 'logging'], help: 'show logging', run: (s) => [LOG, s] },
  { modes: ['priv'], words: ['show', 'snmp', 'community'], help: 'show snmp community', run: (s) => [showSnmp(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'cdp', 'neighbors'], help: 'show cdp neighbors', run: (s) => [CDP, s] },
  { modes: ['user', 'priv'], words: ['show', 'ipv6', 'interface', 'brief'], help: 'show ipv6 interface brief', run: (s) => [showV6Brief(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'ipv6', 'route'], help: 'show ipv6 route', run: (s) => [showV6Route(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'ipv6', 'neighbors'], help: 'show ipv6 neighbors', run: (s) => [showV6Neighbors(), s] },
  { modes: ['priv'], words: ['show', 'running-config'], help: 'show running-config [| include|section TEXT]', run: (s) => [runningConfig(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'version'], help: 'show version', run: (s) => [['Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.4(3)M3 — LAB SIMULATION',
    'R1 uptime is 41 days, 2 hours, 51 minutes', 'Cisco CISCO2911/K9 (revision 1.0) with 491520K/32768K bytes of memory.', '3 Gigabit Ethernet interfaces', '4 Serial(sync/async) interfaces'], s] },
  { modes: ['user', 'priv'], words: ['ping', '<word>'], help: 'ping 192.168.50.10', run: (s, [a]) => [ping(s, a!), s] },
  { modes: ['priv'], words: ['traceroute', '<word>'], help: 'traceroute 192.168.20.40', run: (s, [a]) => [traceroute(s, a!), s] },
]

function match(cmd: Cmd, tokens: string[]): string[] | null {
  const args: string[] = []
  let i = 0
  for (const word of cmd.words) {
    const t = tokens[i]
    if (t === undefined) return null
    if (word === '<rest>') { args.push(tokens.slice(i).join(' ')); return args }
    if (word === '<word>') { args.push(t); i++; continue }
    if (!word.startsWith(t.toLowerCase())) return null
    i++
  }
  return i === tokens.length ? args : null
}

export function routerPrompt(s: RouterState): string {
  return { user: `${H}>`, priv: `${H}#`, config: `${H}(config)#`, if: `${H}(config-${s.iface?.includes('.') ? 'subif' : 'if'})#`, router: `${H}(config-router)#`, line: `${H}(config-line)#` }[s.mode]
}

export function runRouter(line: string, s: RouterState): [string[], RouterState] {
  const [main, ...pipes] = line.split('|')
  const tokens = (main ?? '').trim().split(/\s+/).filter(Boolean)
  if (!tokens.length) return [[], s]
  if (tokens[tokens.length - 1] === '?' || tokens[0] === 'help') {
    return [['Bu rejimdə mövcud əmrlər (qısaltmalar işləyir: sh ip ro, sh ip ospf nei, conf t, int s0/0/1):',
      ...[...new Set(CMDS.filter((c) => c.modes.includes(s.mode)).map((c) => `  ${c.help}`))]], s]
  }
  if (s.mode !== 'user' && s.mode !== 'priv' && tokens[0]!.toLowerCase() === 'do' && tokens.length > 1) {
    const [out] = runRouter([tokens.slice(1).join(' '), ...pipes].join('|'), { ...s, mode: 'priv' })
    return [out, s]
  }
  const holes = (c: Cmd) => c.words.filter((w) => w.startsWith('<')).length
  const hits = CMDS.filter((c) => c.modes.includes(s.mode)).map((c) => [c, match(c, tokens)] as const).filter(([, a]) => a !== null)
    .sort((a, b) => b[0].words.length - a[0].words.length || holes(a[0]) - holes(b[0]))
  if (!hits.length) {
    if (CMDS.some((c) => c.modes.includes(s.mode) && tokens.length < c.words.length && match({ ...c, words: c.words.slice(0, tokens.length) }, tokens) !== null)) return [['% Incomplete command.'], s]
    const other = CMDS.some((c) => match(c, tokens) !== null)
    return [other ? [...INVALID, `(Bu əmr bu rejimdə işləmir. Hazırkı rejim: ${routerPrompt(s)})`] : INVALID, s]
  }
  const [cmd, args] = hits[0]!
  const [first, next] = cmd.run(s, args!)
  let out = first
  for (const p of pipes) {
    const [op, ...rest] = p.trim().split(/\s+/)
    if (!op || !rest.length) return [['% Incomplete command.'], s]
    out = pipe(out, op.toLowerCase(), rest.join(' '))
  }
  return [out, next]
}

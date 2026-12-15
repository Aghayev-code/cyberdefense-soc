import { DNS, HOSTS, ME, MX, findHost, isIp, isLabIp } from './labNetwork'

/** Pure command interpreter for the simulated lab terminal. State: the ARP cache learned from pings. */
export interface TermState { arp: string[] }
export const initialState = (): TermState => ({ arp: [] })

const SIM = '(simulyasiya: bu ünvan lab şəbəkəsində yoxdur)'
const sameNet = (ip: string) => ip.startsWith('192.168.10.')

function resolve(target: string): { ip: string | null; name?: string } {
  const t = target.toLowerCase()
  if (isIp(t)) return { ip: t }
  return DNS[t] ? { ip: DNS[t], name: t } : { ip: null }
}

function learn(s: TermState, ip: string): TermState {
  const via = sameNet(ip) ? ip : ME.gw
  return s.arp.includes(via) ? s : { arp: [...s.arp, via] }
}

function ping(s: TermState, target: string): [string[], TermState] {
  const r = resolve(target)
  if (!r.ip) return [[`Ping request could not find host ${target}. Please check the name and try again.`], s]
  const h = findHost(r.ip)
  const head = `Pinging ${r.name ? `${r.name} [${r.ip}]` : r.ip} with 32 bytes of data:`
  if (!h) {
    return [[head, ...Array(4).fill('Request timed out.'), '', `Ping statistics for ${r.ip}:`, '    Packets: Sent = 4, Received = 0, Lost = 4 (100% loss),', isLabIp(r.ip) ? '' : SIM], s]
  }
  const ttl = h.ttl - h.hops
  const ms = h.hops > 3 ? 18 : h.hops ? 2 : 1
  return [[head, ...Array(4).fill(`Reply from ${r.ip}: bytes=32 time=${ms}ms TTL=${ttl}`), '', `Ping statistics for ${r.ip}:`,
    '    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),'], learn(s, r.ip)]
}

function tracert(target: string): string[] {
  const r = resolve(target)
  if (!r.ip) return [`Unable to resolve target system name ${target}.`]
  const h = findHost(r.ip)
  const path: string[] = sameNet(r.ip) ? [] : r.ip.startsWith('192.168.20.') ? [ME.gw]
    : r.ip === '198.51.100.1' ? [ME.gw] : [ME.gw, '198.51.100.1', '203.0.113.1']
  const out = [`Tracing route to ${r.name ? `${r.name} [${r.ip}]` : r.ip} over a maximum of 30 hops`, '']
  path.forEach((ip, i) => out.push(`  ${i + 1}     1 ms     1 ms     1 ms  ${ip}`))
  if (h) out.push(`  ${path.length + 1}     2 ms     2 ms     2 ms  ${r.ip}`, '', 'Trace complete.')
  else out.push(`  ${path.length + 1}     *        *        *     Request timed out.`, '', isLabIp(r.ip) ? 'Trace complete.' : SIM)
  return out
}

function nslookup(args: string[]): string[] {
  const head = ['Server:  srv-dns.netlab.local', `Address:  ${ME.dns}`, '']
  const mx = args.find((a) => a.toLowerCase() === '-type=mx')
  const name = args.find((a) => !a.startsWith('-'))?.toLowerCase()
  if (!name) return ['Usage: nslookup <name>  |  nslookup -type=mx <domain>']
  if (mx) return MX[name] ? [...head, `${name}\tMX preference = 10, mail exchanger = ${MX[name]}`] : [...head, `*** srv-dns.netlab.local can't find ${name}: Non-existent domain`]
  if (isIp(name)) { const h = findHost(name); return h ? [...head, `Name:    ${h.name}`, `Address:  ${name}`] : [...head, `*** srv-dns.netlab.local can't find ${name}: Non-existent domain`] }
  return DNS[name] ? [...head, `Name:    ${name}`, `Address:  ${DNS[name]}`] : [...head, `*** srv-dns.netlab.local can't find ${name}: Non-existent domain`]
}

/** netstat: active connections; -a adds listening sockets, -o adds the owning process id. */
function netstat(args: string[]): string[] {
  const flags = args.join('')
  const all = flags.includes('a')
  const pid = flags.includes('o')
  const rows: [string, string, string, string, string][] = [
    ['TCP', `${ME.ip}:50123`, '192.168.20.80:80', 'ESTABLISHED', '4120'],
    ['TCP', `${ME.ip}:50511`, '192.168.20.25:25', 'TIME_WAIT', '0'],
    ['TCP', `${ME.ip}:50980`, '203.0.113.10:443', 'ESTABLISHED', '4120'],
  ]
  const listen: [string, string, string, string, string][] = [
    ['TCP', '0.0.0.0:135', '0.0.0.0:0', 'LISTENING', '912'],
    ['TCP', '0.0.0.0:445', '0.0.0.0:0', 'LISTENING', '4'],
    ['TCP', '0.0.0.0:3389', '0.0.0.0:0', 'LISTENING', '1176'],
    ['TCP', '0.0.0.0:4444', '0.0.0.0:0', 'LISTENING', '6120'],
    ['UDP', '0.0.0.0:68', '*:*', '', '1288'],
  ]
  const show = all ? [...listen, ...rows] : rows
  const head = `  Proto  Local Address          Foreign Address        State${pid ? '           PID' : ''}`
  return ['Active Connections', '', head,
    ...show.map(([p, l, f, st, id]) => `  ${p.padEnd(7)}${l.padEnd(23)}${f.padEnd(23)}${st.padEnd(16)}${pid ? id : ''}`.trimEnd()),
    ...(all ? [] : ['', '(dinləyən portlar üçün: netstat -an  |  proses ID ilə: netstat -ano)'])]
}

function nmap(args: string[]): string[] {
  const target = args.find((a) => !a.startsWith('-'))
  const sweep = args.includes('-sn')
  if (!target) return ['Usage: nmap [-sn] <lab target>   (məs. nmap -sn 192.168.20.0/24, nmap 192.168.20.21)']
  const net = target.match(/^192\.168\.(10|20)\.0\/24$/)
  if (!net && !isLabIp(target)) return ['Bu simulyatorda yalnız lab şəbəkəsi (192.168.10.0/24, 192.168.20.0/24) skan oluna bilər.', 'Real Nmap-ı yalnız öz və icazəli şəbəkənizdə işlədin.']
  const out = ['Starting Nmap 7.95 ( simulated lab )']
  if (net) {
    const up = HOSTS.filter((h) => h.ip.startsWith(`192.168.${net[1]}.`))
    up.forEach((h) => out.push(`Nmap scan report for ${h.name} (${h.ip})`, 'Host is up (0.0010s latency).'))
    if (net[1] === '10') out.push(`Nmap scan report for pc-analyst.netlab.local (${ME.ip})`, 'Host is up.')
    out.push(`Nmap done: 256 IP addresses (${up.length + (net[1] === '10' ? 1 : 0)} hosts up)`)
    if (!sweep) out.push('(port skanı üçün bir host seçin: nmap 192.168.20.21)')
    return out
  }
  const h = findHost(target)
  if (!h) return [...out, 'Note: Host seems down.', 'Nmap done: 1 IP address (0 hosts up)']
  out.push(`Nmap scan report for ${h.name} (${h.ip})`, 'Host is up (0.0010s latency).')
  if (sweep) return [...out, 'Nmap done: 1 IP address (1 host up)']
  out.push('PORT      STATE  SERVICE', ...h.ports.map(([p, n]) => `${`${p}/tcp`.padEnd(9)} open   ${n}`), `Nmap done: 1 IP address (1 host up)`)
  return out
}

// IPv6 (module 17): SLAAC EUI-64 + temporary + link-local; a rogue router (fe80::250:56ff:fe9a:7711) also sent RAs and DHCPv6 DNS
const V6_GW = ['                                       fe80::250:56ff:fe9a:7711%12', '                                       fe80::1%12']
const IPCONFIG = ['Windows IP Configuration', '', 'Ethernet adapter Ethernet:', '', '   Connection-specific DNS Suffix  . : netlab.local',
  '   IPv6 Address. . . . . . . . . . . : 2001:db8:acad:10:21a:2bff:fe3c:4d25', '   Temporary IPv6 Address. . . . . . : 2001:db8:acad:10:9c4e:51d2:e8a7:3b10',
  '   Link-local IPv6 Address . . . . . : fe80::21a:2bff:fe3c:4d25%12',
  `   IPv4 Address. . . . . . . . . . . : ${ME.ip}`, `   Subnet Mask . . . . . . . . . . . : ${ME.mask}`, `   Default Gateway . . . . . . . . . : ${ME.gw}`, ...V6_GW]
const IPCONFIG_ALL = ['Windows IP Configuration', '', `   Host Name . . . . . . . . . . . . : ${ME.host}`, '', 'Ethernet adapter Ethernet:', '',
  '   Description . . . . . . . . . . . : Intel(R) Ethernet Connection', `   Physical Address. . . . . . . . . : ${ME.mac}`,
  '   DHCP Enabled. . . . . . . . . . . : Yes', '   Autoconfiguration Enabled . . . . : Yes',
  '   IPv6 Address. . . . . . . . . . . : 2001:db8:acad:10:21a:2bff:fe3c:4d25(Preferred)', '   Temporary IPv6 Address. . . . . . : 2001:db8:acad:10:9c4e:51d2:e8a7:3b10(Preferred)',
  '   Link-local IPv6 Address . . . . . : fe80::21a:2bff:fe3c:4d25%12(Preferred)',
  `   IPv4 Address. . . . . . . . . . . : ${ME.ip}(Preferred)`, `   Subnet Mask . . . . . . . . . . . : ${ME.mask}`,
  '   Lease Obtained. . . . . . . . . . : Monday, 14 December 2026 08:02:11', '   Lease Expires . . . . . . . . . . : Monday, 14 December 2026 16:02:11',
  `   Default Gateway . . . . . . . . . : ${ME.gw}`, ...V6_GW, `   DHCP Server . . . . . . . . . . . : ${ME.dhcp}`,
  '   DHCPv6 IAID . . . . . . . . . . . : 101718571', '   DHCPv6 Client DUID. . . . . . . . : 00-01-00-01-2E-3A-11-90-00-1A-2B-3C-4D-25',
  `   DNS Servers . . . . . . . . . . . : ${ME.dns}`, '                                       fe80::250:56ff:fe9a:7711%12']

export const HELP = ['Mövcud əmrlər (simulyasiya, sintetik lab şəbəkəsi):', '  ipconfig | ipconfig /all', '  ping <ip|ad>', '  arp -a', '  tracert <ip|ad>',
  '  nslookup <ad>  |  nslookup -type=mx <domen>', '  netstat | netstat -an | netstat -ano', '  nmap -sn 192.168.20.0/24  |  nmap <lab ip>', '  cls']

export function run(input: string, s: TermState): [string[] | 'clear', TermState] {
  const parts = input.trim().split(/\s+/)
  const cmd = (parts[0] ?? '').toLowerCase()
  const args = parts.slice(1)
  switch (cmd) {
    case '': return [[], s]
    case 'help': case '?': return [HELP, s]
    case 'cls': case 'clear': return ['clear', s]
    case 'ipconfig': return [args[0]?.toLowerCase() === '/all' ? IPCONFIG_ALL : IPCONFIG, s]
    case 'ping': return args[0] ? ping(s, args[0]) : [['Usage: ping <ip|ad>'], s]
    case 'tracert': case 'traceroute': return [args[0] ? tracert(args[0]) : ['Usage: tracert <ip|ad>'], s]
    case 'nslookup': return [nslookup(args), s]
    case 'nmap': return [nmap(args), s]
    case 'arp': {
      if (args[0]?.toLowerCase() !== '-a') return [['Usage: arp -a'], s]
      if (!s.arp.length) return [['No ARP Entries Found.  (əvvəl ping edin)'], s]
      return [[`Interface: ${ME.ip} --- 0x4`, '  Internet Address      Physical Address      Type',
        ...s.arp.map((ip) => `  ${ip.padEnd(22)}${(findHost(ip)?.mac ?? '').padEnd(22)}dynamic`), `  ${'192.168.10.255'.padEnd(22)}${'ff-ff-ff-ff-ff-ff'.padEnd(22)}static`], s]
    }
    case 'netstat': return [netstat(args.map((a) => a.toLowerCase())), s]
    default: return [[`'${parts[0]}' is not recognized as an internal or external command. Yazın: help`], s]
  }
}

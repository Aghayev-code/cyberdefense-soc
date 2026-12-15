import type { NetPacket } from '../../lib/types'

// ---------------------------------------------------------------- display filter (a small Wireshark-like subset)

const PROTO_ALIASES: Record<string, string[]> = {
  vlan: ['802.1q'], wlan: ['802.11'], eth: ['ethernet'], ip: ['ipv4'], dhcp: ['dhcp', 'bootp'], pop: ['pop'], imap: ['imap'],
}

function haystack(p: NetPacket): string[] {
  return [p.src, p.dst, p.info, ...p.layers.flatMap((l) => [l.name, ...l.lines])].map((s) => s.toLowerCase())
}

function hasProto(p: NetPacket, name: string): boolean {
  const names = [p.proto.toLowerCase(), ...p.layers.map((l) => l.name.toLowerCase())]
  const wanted = [name, ...(PROTO_ALIASES[name] ?? [])]
  return names.some((n) => wanted.some((w) => n === w || n.startsWith(`${w} `) || n.startsWith(w)))
}

function fieldValues(p: NetPacket, field: string): string[] {
  const lines = p.layers.flatMap((l) => l.lines.map((x) => x.toLowerCase()))
  const pick = (label: string) => lines.filter((x) => x.startsWith(label)).map((x) => x.slice(label.length).trim().split(' ')[0] ?? '')
  switch (field) {
    case 'ip.src': return [p.src.toLowerCase()]
    case 'ip.dst': return [p.dst.toLowerCase()]
    case 'ip.addr': return [p.src.toLowerCase(), p.dst.toLowerCase()]
    case 'eth.src': return [p.src.toLowerCase(), ...pick('source:')]
    case 'eth.dst': case 'eth.addr': return [p.dst.toLowerCase(), ...pick('destination:')]
    case 'tcp.port': case 'udp.port': return [...pick('source port:'), ...pick('destination port:')]
    case 'vlan.id': return pick('id:')
    case 'ftp.response.code': return pick('response code:')
    case 'dns.qry.name': return lines.filter((x) => x.startsWith('query:')).map((x) => x.split(' ')[1] ?? '')
    default: return []
  }
}

type Test = (p: NetPacket) => boolean

function atom(raw: string): Test {
  const a = raw.trim().toLowerCase()
  let m = a.match(/^([a-z0-9_.]+)\s*(==|!=)\s*"?([^"\s=!]+)"?$/)
  if (m) {
    const [, field = '', op, value = ''] = m
    return (p) => { const hit = fieldValues(p, field).includes(value); return op === '==' ? hit : !hit }
  }
  m = a.match(/^(?:frame\s+)?contains\s+"([^"]+)"$/) ?? a.match(/^frame\s+contains\s+"?([^"]+?)"?$/)
  if (m) { const v = m[1] ?? ''; return (p) => haystack(p).some((s) => s.includes(v)) }
  if (/^!?[a-z0-9.]+$/.test(a)) {
    const neg = a.startsWith('!')
    const name = neg ? a.slice(1) : a
    return (p) => hasProto(p, name) !== neg
  }
  throw new Error(raw)
}

/** Compile "a && b || c" (no parentheses). Throws on an expression it does not understand. */
export function compileFilter(expr: string): Test {
  const e = expr.trim()
  if (!e) return () => true
  const ors = e.split(/\s*(?:\|\||\bor\b)\s*/i).map((part) => part.split(/\s*(?:&&|\band\b)\s*/i).map(atom))
  return (p) => ors.some((ands) => ands.every((t) => t(p)))
}

// ---------------------------------------------------------------- subnet calculator

export interface SubnetInfo {
  ip: string; prefix: number; mask: string; wildcard: string; network: string; broadcast: string
  first: string; last: string; total: number; usable: number; binaryIp: string; binaryMask: string
}

const toInt = (ip: string) => ip.split('.').reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0
const toIp = (n: number) => [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.')
const bin = (n: number) => [24, 16, 8, 0].map((s) => ((n >>> s) & 255).toString(2).padStart(8, '0')).join('.')

function maskToPrefix(mask: string): number | null {
  const n = toInt(mask)
  const b = n.toString(2).padStart(32, '0')
  return /^1*0*$/.test(b) ? b.indexOf('0') === -1 ? 32 : b.indexOf('0') : null
}

/** Parse "192.168.10.77/26" or "192.168.10.77 255.255.255.192". Returns null for invalid input. */
export function subnet(input: string): SubnetInfo | null {
  const m = input.trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\s*(?:\/\s*(\d{1,2})|\s+(\d{1,3}(?:\.\d{1,3}){3}))$/)
  if (!m) return null
  const ip = m[1] ?? ''
  if (ip.split('.').some((o) => Number(o) > 255)) return null
  const prefix = m[2] !== undefined ? Number(m[2]) : m[3] && m[3].split('.').every((o) => Number(o) <= 255) ? maskToPrefix(m[3]) : null
  if (prefix == null || prefix > 32) return null
  const maskN = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  const net = (toInt(ip) & maskN) >>> 0
  const bc = (net | (~maskN >>> 0)) >>> 0
  const total = 2 ** (32 - prefix)
  const usable = prefix >= 31 ? (prefix === 31 ? 2 : 1) : total - 2
  return {
    ip, prefix, mask: toIp(maskN), wildcard: toIp(~maskN >>> 0), network: toIp(net), broadcast: toIp(bc),
    first: toIp(prefix >= 31 ? net : net + 1), last: toIp(prefix >= 31 ? bc : bc - 1), total, usable,
    binaryIp: bin(toInt(ip)), binaryMask: bin(maskN),
  }
}

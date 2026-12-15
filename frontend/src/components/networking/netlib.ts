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

const LABELS: Record<string, string> = {
  'tcp.srcport': 'source port:', 'udp.srcport': 'source port:', 'tcp.dstport': 'destination port:', 'udp.dstport': 'destination port:',
  'vlan.id': 'id:', 'ftp.response.code': 'response code:', 'http.request.method': 'request method:', 'http.host': 'host:',
  'http.response.code': 'status code:', 'http.user_agent': 'user-agent:', 'http.request.uri': 'request uri:',
  'tls.handshake.extensions_server_name': 'server name:', 'ip.ttl': 'time to live:', 'tcp.stream': 'stream index:',
}

const FLAGS: Record<string, string> = { syn: 'syn', ack: 'ack', reset: 'rst', fin: 'fin', push: 'psh' }

/** Bare field names that test for the presence of a field (Wireshark: "http.request"). */
const PRESENCE: Record<string, (lines: string[], p: NetPacket) => boolean> = {
  'http.request': (l) => l.some((x) => x.startsWith('request method:')),
  'http.response': (l) => l.some((x) => x.startsWith('status code:')),
  'tcp.analysis.retransmission': (_l, p) => p.info.toLowerCase().includes('retransmission'),
  'tls.handshake.type': (l) => l.some((x) => x.startsWith('handshake type:')),
}

function packetLines(p: NetPacket): string[] {
  return p.layers.flatMap((l) => l.lines.map((x) => x.toLowerCase()))
}

/** Whole text after a field's label, for "contains". */
function fieldTexts(p: NetPacket, field: string): string[] {
  const label = LABELS[field]
  if (label) return packetLines(p).filter((x) => x.startsWith(label)).map((x) => x.slice(label.length).trim())
  return fieldValues(p, field)
}

function fieldValues(p: NetPacket, field: string): string[] {
  const lines = packetLines(p)
  const pick = (label: string) => lines.filter((x) => x.startsWith(label)).map((x) => x.slice(label.length).trim().split(' ')[0] ?? '')
  const flag = field.match(/^tcp\.flags\.(syn|ack|reset|fin|push)$/)
  if (flag) {
    const f = lines.find((x) => x.startsWith('flags:'))
    if (!f) return []
    const inside = (f.match(/\(([^)]*)\)/)?.[1] ?? '').split(/[,\s]+/)
    return [inside.includes(FLAGS[flag[1] ?? ''] ?? '') ? '1' : '0']
  }
  switch (field) {
    case 'ip.src': return [p.src.toLowerCase()]
    case 'ip.dst': return [p.dst.toLowerCase()]
    case 'ip.addr': return [p.src.toLowerCase(), p.dst.toLowerCase()]
    case 'eth.src': return [p.src.toLowerCase(), ...pick('source:')]
    case 'eth.dst': case 'eth.addr': return [p.dst.toLowerCase(), ...pick('destination:')]
    case 'tcp.port': case 'udp.port': return [...pick('source port:'), ...pick('destination port:')]
    case 'dns.qry.name': return lines.filter((x) => x.startsWith('query:')).map((x) => x.split(' ')[1] ?? '')
    case 'frame.len': return [String(p.length)]
    case 'frame.number': return [String(p.no)]
    default: { const label = LABELS[field]; return label ? pick(label) : [] }
  }
}

type Test = (p: NetPacket) => boolean

const OPS: Record<string, string> = { eq: '==', ne: '!=', gt: '>', lt: '<', ge: '>=', le: '<=' }

function compare(values: string[], op: string, value: string): boolean {
  if (op === '==') return values.includes(value)
  if (op === '!=') return values.length > 0 && !values.includes(value)
  const want = Number(value)
  if (Number.isNaN(want)) throw new Error(value)
  return values.some((v) => {
    const n = Number(v)
    if (Number.isNaN(n)) return false
    return op === '>' ? n > want : op === '<' ? n < want : op === '>=' ? n >= want : n <= want
  })
}

function atom(raw: string): Test {
  let a = raw.trim().toLowerCase()
  if (a.startsWith('not ')) a = `!${a.slice(4).trim()}`
  if (a.startsWith('!(') && a.endsWith(')')) { const inner = compileFilter(a.slice(2, -1)); return (p) => !inner(p) }
  if (a.startsWith('(') && a.endsWith(')')) return compileFilter(a.slice(1, -1))
  let m = a.match(/^([a-z0-9_.]+)\s+contains\s+"([^"]+)"$/)
  if (m && m[1] !== 'frame') {
    const [, field = '', value = ''] = m
    return (p) => fieldTexts(p, field).some((t) => t.includes(value))
  }
  m = a.match(/^([a-z0-9_.]+)\s*(==|!=|>=|<=|>|<|\beq\b|\bne\b|\bgt\b|\blt\b|\bge\b|\ble\b)\s*"?([^"\s=!<>]+)"?$/)
  if (m) {
    const [, field = '', rawOp = '', value = ''] = m
    const op = OPS[rawOp] ?? rawOp
    if (op !== '==' && op !== '!=' && Number.isNaN(Number(value))) throw new Error(raw)
    return (p) => compare(fieldValues(p, field), op, value)
  }
  m = a.match(/^(?:frame\s+)?contains\s+"([^"]+)"$/) ?? a.match(/^frame\s+contains\s+"?([^"]+?)"?$/)
  if (m) { const v = m[1] ?? ''; return (p) => haystack(p).some((s) => s.includes(v)) }
  const neg = a.startsWith('!')
  const name = neg ? a.slice(1).trim() : a
  const presence = PRESENCE[name]
  if (presence) return (p) => presence(packetLines(p), p) !== neg
  const label = LABELS[name]
  if (label) return (p) => packetLines(p).some((x) => x.startsWith(label)) !== neg
  if (/^[a-z0-9.]+$/.test(name)) return (p) => hasProto(p, name) !== neg
  throw new Error(raw)
}

/** Split on a top-level operator (outside parentheses and quotes). */
function splitTop(expr: string, ops: RegExp): string[] {
  const parts: string[] = []
  let depth = 0
  let quoted = false
  let start = 0
  for (let i = 0; i < expr.length; i++) {
    const c = expr[i]
    if (c === '"') quoted = !quoted
    else if (!quoted && c === '(') depth++
    else if (!quoted && c === ')') depth--
    else if (!quoted && depth === 0) {
      const m = expr.slice(i).match(ops)
      if (m && m.index === 0) { parts.push(expr.slice(start, i)); i += m[0].length - 1; start = i + 1 }
    }
  }
  parts.push(expr.slice(start))
  return parts.map((x) => x.trim())
}

/** Compile "a && (b || c)", "not arp", "!(x)". Throws on an expression it does not understand. */
export function compileFilter(expr: string): Test {
  const e = expr.trim()
  if (!e) return () => true
  const ors = splitTop(e, /^(?:\|\||\s+or\s+)/i).map((part) => splitTop(part, /^(?:&&|\s+and\s+)/i).map(atom))
  if (ors.some((ands) => ands.length === 0)) throw new Error(expr)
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

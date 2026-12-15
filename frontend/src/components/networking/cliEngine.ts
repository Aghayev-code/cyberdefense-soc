/**
 * Cisco IOS-style CLI simulator of the synthetic lab switch SW1 (Catalyst 2960-like, 24 x Fa + 2 x Gi).
 * Pure functions: run(line, state) -> [output lines, next state]. Nothing is executed on a real device.
 * Outputs are what the Networking modules 3, 4, 9, 15, 18 and 19 lab tasks are answered from; keep them in step with the backend.
 */

export type Mode = 'user' | 'priv' | 'config' | 'if' | 'vlan'

interface Port {
  name: string            // Fa0/1
  long: string            // FastEthernet0/1
  desc: string
  admin: boolean          // false = shutdown
  link: boolean           // a cable and a device on the other end
  errDisabled: boolean
  duplex: 'auto' | 'full' | 'half'
  speed: 'auto' | '10' | '100' | '1000'
  opDuplex: 'full' | 'half'
  opSpeed: string
  mac: string             // MAC of the attached device ('' = none)
  psec: boolean
  vlan: number            // access VLAN
  swmode: 'access' | 'trunk' | 'desirable'
  native: number          // trunk native VLAN
  allowed: string         // trunk allowed VLANs ('1-4094' = all)
  nonegotiate: boolean    // DTP off
}

export interface CliState {
  mode: Mode
  iface: string | null
  ports: Port[]
  macCleared: boolean
  vlans: Record<number, string>
  vlanEdit: number | null
}

const HOST = 'SW1'

function mk(n: string, partial: Partial<Port> = {}): Port {
  const gi = n.startsWith('Gi')
  return {
    name: n, long: (gi ? 'GigabitEthernet' : 'FastEthernet') + n.slice(2), desc: '', admin: true, link: false, errDisabled: false,
    duplex: 'auto', speed: 'auto', opDuplex: 'full', opSpeed: gi ? '1000' : '100', mac: '', psec: false,
    vlan: 1, swmode: 'access', native: 1, allowed: '1-4094', nonegotiate: true, ...partial,
  }
}

export function initialCli(): CliState {
  const special: Record<string, Partial<Port>> = {
    'Fa0/1': { desc: 'PC-ANALYST', link: true, mac: '001a.2b3c.4d25', vlan: 10 },
    'Fa0/2': { desc: 'PC-HR-02', link: true, mac: '001a.2b3c.4d31', vlan: 10 },
    'Fa0/3': { desc: 'PRINTER-1', link: true, mac: '0060.5c01.0300', vlan: 40 },
    'Fa0/5': { desc: 'OTAQ-5', link: true, errDisabled: true, psec: true, mac: '00e0.f7a1.33c2', vlan: 10 },
    'Fa0/7': { vlan: 10 },
    'Fa0/8': { desc: 'OTAQ-12', link: true, admin: false, mac: '001a.2b3c.4d48', vlan: 10 },
    'Fa0/10': { desc: 'OTAQ-7 PRINTER-PC', link: true, duplex: 'half', speed: '10', opDuplex: 'half', opSpeed: '10', mac: '001a.2b3c.4d40', vlan: 10 },
    // module 15: a finance PC left in the guest VLAN after a desk move
    'Fa0/12': { desc: 'PC-FIN-07', link: true, mac: '001a.2b3c.4d77', vlan: 30 },
    // module 15 / 19: a conference-room jack left in DTP desirable mode that became a trunk at night
    'Fa0/17': { desc: 'KONFRANS-OTAQ', link: true, mac: '0242.ac11.0017', swmode: 'desirable', nonegotiate: false },
    'Fa0/22': { desc: 'OTAQ-211', link: true, mac: 'b827.eb12.3456', vlan: 10 },
    'Gi0/1': { desc: 'UPLINK-R1', link: true, mac: '000c.29aa.1001', swmode: 'trunk', native: 99, allowed: '10,30,40,99' },
  }
  const names = [...Array.from({ length: 24 }, (_, i) => `Fa0/${i + 1}`), 'Gi0/1', 'Gi0/2']
  const vlans = { 1: 'default', 10: 'USERS', 30: 'GUEST', 40: 'PRINTERS', 99: 'NATIVE', 100: 'MGMT' }
  return { mode: 'priv', iface: null, ports: names.map((n) => mk(n, special[n])), macCleared: false, vlans, vlanEdit: null }
}

const up = (p: Port) => p.admin && p.link && !p.errDisabled
/** a desirable port facing a device that speaks DTP (the conference-room jack) negotiates a trunk */
const isTrunk = (p: Port) => p.swmode === 'trunk' || (p.swmode === 'desirable' && p.name === 'Fa0/17' && up(p))
const vlanCol = (p: Port) => (isTrunk(p) ? 'trunk' : String(p.vlan))
const status = (p: Port) => (p.errDisabled ? 'err-disabled' : !p.admin ? 'disabled' : p.link ? 'connected' : 'notconnect')
const pad = (s: string, n: number) => (s.length >= n ? s + ' ' : s + ' '.repeat(n - s.length))

export function prompt(s: CliState): string {
  return s.mode === 'user' ? `${HOST}>` : s.mode === 'priv' ? `${HOST}#` : s.mode === 'config' ? `${HOST}(config)#`
    : s.mode === 'vlan' ? `${HOST}(config-vlan)#` : `${HOST}(config-if)#`
}

/** fa0/1, f0/1, fastethernet0/1, "fastethernet 0/1", gi0/1, g0/1 -> Fa0/1 / Gi0/1 */
export function portName(raw: string): string | null {
  const m = /^(f|fa|fas|fast|faste|fastet|fastethernet|g|gi|gig|giga|gigabit|gigabitethernet)\s*(0\/\d{1,2})$/i.exec(raw.trim())
  if (!m) return null
  return (m[1]!.toLowerCase().startsWith('f') ? 'Fa' : 'Gi') + m[2]
}

// ---------------------------------------------------------------- show commands

function showIntStatus(s: CliState): string[] {
  const out = ['', 'Port      Name               Status       Vlan       Duplex  Speed Type']
  for (const p of s.ports) {
    const dup = p.duplex === 'auto' ? (up(p) ? `a-${p.opDuplex}` : 'auto') : p.duplex
    const spd = p.speed === 'auto' ? (up(p) ? `a-${p.opSpeed}` : 'auto') : p.speed
    const type = p.name.startsWith('Gi') ? '10/100/1000BaseTX' : '10/100BaseTX'
    out.push(`${pad(p.name, 10)}${pad(p.desc.slice(0, 18), 19)}${pad(status(p), 13)}${pad(vlanCol(p), 11)}${pad(dup, 8)}${pad(spd, 6)}${type}`)
  }
  return out
}

function showIpIntBrief(s: CliState): string[] {
  const out = ['Interface              IP-Address      OK? Method Status                Protocol']
  for (const p of s.ports) {
    const st = !p.admin ? 'administratively down' : up(p) ? 'up' : 'down'
    out.push(`${pad(p.long, 23)}${pad('unassigned', 16)}YES unset  ${pad(st, 22)}${up(p) ? 'up' : 'down'}`)
  }
  out.push(`${pad('Vlan10', 23)}${pad('192.168.10.2', 16)}YES NVRAM  ${pad('up', 22)}up`)
  return out
}

function showInterface(s: CliState, p: Port): string[] {
  const st = !p.admin ? 'administratively down' : up(p) ? 'up' : 'down'
  const reason = p.errDisabled ? ' (err-disabled)' : !p.admin ? ' (disabled)' : !p.link ? ' (notconnect)' : ' (connected)'
  const bad = p.name === 'Fa0/10'
  const dup = p.opDuplex === 'full' ? 'Full-duplex' : 'Half-duplex'
  const spd = p.opSpeed === '1000' ? '1000Mb/s' : `${p.opSpeed}Mb/s`
  const mac = `0019.e8a4.${(0x8800 + s.ports.indexOf(p) + 1).toString(16)}`
  return [
    `${p.long} is ${st}, line protocol is ${up(p) ? 'up' : 'down'}${reason}`,
    `  Hardware is ${p.name.startsWith('Gi') ? 'Gigabit Ethernet' : 'Fast Ethernet'}, address is ${mac} (bia ${mac})`,
    ...(p.desc ? [`  Description: ${p.desc}`] : []),
    `  MTU 1500 bytes, BW ${up(p) ? Number(p.opSpeed) * 1000 : 100000} Kbit/sec, DLY 100 usec,`,
    '     reliability 255/255, txload 1/255, rxload 1/255',
    '  Encapsulation ARPA, loopback not set',
    up(p) ? `  ${dup}, ${spd}, media type is 10/100BaseTX` : '  Auto-duplex, Auto-speed, media type is 10/100BaseTX',
    '  input flow-control is off, output flow-control is unsupported',
    '  Last input 00:00:01, output 00:00:00, output hang never',
    '  Last clearing of "show interface" counters never',
    '  5 minute input rate 2000 bits/sec, 3 packets/sec',
    `     ${bad ? '48211' : up(p) ? '1290455' : '0'} packets input, ${bad ? '6170932' : up(p) ? '412355820' : '0'} bytes, 0 no buffer`,
    `     Received ${bad ? '902' : up(p) ? '3120' : '0'} broadcasts (0 multicasts)`,
    `     ${bad ? '41' : '0'} runts, 0 giants, 0 throttles`,
    `     ${bad ? '112' : '0'} input errors, ${bad ? '112' : '0'} CRC, 0 frame, 0 overrun, 0 ignored`,
    `     ${bad ? '39102' : up(p) ? '2210417' : '0'} packets output, ${bad ? '4410220' : up(p) ? '1983441002' : '0'} bytes, 0 underruns`,
    '     0 output errors, ' + `${bad ? '214' : '0'} collisions, 1 interface resets`,
    `     0 babbles, ${bad ? '37' : '0'} late collision, ${bad ? '96' : '0'} deferred`,
  ]
}

interface MacRow { mac: string; port: string; type: 'DYNAMIC' | 'STATIC'; vlan: number }

function macRows(s: CliState): MacRow[] {
  const rows: MacRow[] = []
  for (const p of s.ports) {
    if (!p.mac || !up(p)) continue
    const vlan = p.name === 'Gi0/1' ? 10 : isTrunk(p) ? p.native : p.vlan
    if (p.psec) rows.push({ mac: p.mac, port: p.name, type: 'STATIC', vlan })
    else if (!s.macCleared || p.name === 'Gi0/1' || p.name === 'Fa0/1') rows.push({ mac: p.mac, port: p.name, type: 'DYNAMIC', vlan })
  }
  // a second device behind the uplink (R1 sub-interface) and the HR printer learned through Fa0/3's mini-switch
  if (!s.macCleared) rows.push({ mac: '00d0.ba00.0b03', port: 'Gi0/1', type: 'DYNAMIC', vlan: 30 })
  return rows.sort((a, b) => a.mac.localeCompare(b.mac))
}

function showMac(rows: MacRow[]): string[] {
  return [
    '          Mac Address Table', '-------------------------------------------', '',
    'Vlan    Mac Address       Type        Ports', '----    -----------       --------    -----',
    ...rows.map((r) => `${pad(String(r.vlan).padStart(4), 8)}${r.mac}    ${pad(r.type, 12)}${r.port}`),
    `Total Mac Addresses for this criterion: ${rows.length}`,
  ]
}

function showPsec(s: CliState, p?: Port): string[] {
  const f05 = s.ports.find((x) => x.name === 'Fa0/5')!
  if (!p) {
    return ['Secure Port  MaxSecureAddr  CurrentAddr  SecurityViolation  Security Action',
      '                (Count)       (Count)          (Count)', '---------------------------------------------------------------------------',
      `      Fa0/5              1            1                  ${f05.errDisabled ? 1 : 0}         Shutdown`,
      '---------------------------------------------------------------------------',
      'Total Addresses in System (excluding one mac per port)     : 0',
      'Max Addresses limit in System (excluding one mac per port) : 4096']
  }
  if (!p.psec) return [`Port Security              : Disabled`, `Port Status                : Secure-down`]
  return [
    'Port Security              : Enabled',
    `Port Status                : ${p.errDisabled ? 'Secure-shutdown' : up(p) ? 'Secure-up' : 'Secure-down'}`,
    'Violation Mode             : Shutdown', 'Aging Time                 : 0 mins', 'Aging Type                 : Absolute',
    'SecureStatic Address Aging : Disabled', 'Maximum MAC Addresses      : 1', 'Total MAC Addresses        : 1',
    'Configured MAC Addresses   : 0', 'Sticky MAC Addresses       : 1',
    `Last Source Address:Vlan   : ${p.errDisabled ? '00e0.f7a1.33c2' : '001a.2b3c.4d50'}:${p.vlan}`,
    `Security Violation Count   : ${p.errDisabled ? 1 : 0}`,
  ]
}

function showVlan(s: CliState): string[] {
  const lines = ['', 'VLAN Name                             Status    Ports', '---- -------------------------------- --------- -------------------------------']
  for (const id of Object.keys(s.vlans).map(Number).sort((a, b) => a - b)) {
    // trunk ports are not listed under any VLAN, like on IOS
    const ports = s.ports.filter((p) => p.vlan === id && !isTrunk(p)).map((p) => p.name)
    const chunks = ports.length ? Array.from({ length: Math.ceil(ports.length / 4) }, (_, i) => ports.slice(i * 4, i * 4 + 4).join(', ')) : ['']
    chunks.forEach((c, i) => lines.push(i === 0 ? `${pad(String(id), 5)}${pad(s.vlans[id]!, 33)}${pad('active', 10)}${c}`.trimEnd() : `${' '.repeat(48)}${c}`))
  }
  lines.push('1002 fddi-default                     act/unsup', '1003 token-ring-default               act/unsup',
    '1004 fddinet-default                  act/unsup', '1005 trnet-default                    act/unsup')
  return lines
}

function showTrunk(s: CliState): string[] {
  const tr = s.ports.filter(isTrunk)
  if (!tr.length) return []
  const mode = (p: Port) => (p.swmode === 'trunk' ? 'on' : 'desirable')
  const active = (p: Port) => (p.allowed === '1-4094' ? Object.keys(s.vlans).join(',') : p.allowed)
  return ['', 'Port        Mode             Encapsulation  Status        Native vlan',
    ...tr.map((p) => `${pad(p.name, 12)}${pad(mode(p), 17)}${pad('802.1q', 15)}${pad('trunking', 14)}${p.native}`), '',
    'Port        Vlans allowed on trunk', ...tr.map((p) => `${pad(p.name, 12)}${p.allowed}`), '',
    'Port        Vlans allowed and active in management domain', ...tr.map((p) => `${pad(p.name, 12)}${active(p)}`), '',
    'Port        Vlans in spanning tree forwarding state and not pruned', ...tr.map((p) => `${pad(p.name, 12)}${active(p)}`)]
}

function showSwitchport(s: CliState, p: Port): string[] {
  const admin = p.swmode === 'trunk' ? 'trunk' : p.swmode === 'desirable' ? 'dynamic desirable' : 'static access'
  const oper = isTrunk(p) ? 'trunk' : up(p) ? 'static access' : 'down'
  return [`Name: ${p.name}`, 'Switchport: Enabled', `Administrative Mode: ${admin}`, `Operational Mode: ${oper}`,
    'Administrative Trunking Encapsulation: dot1q', ...(isTrunk(p) ? ['Operational Trunking Encapsulation: dot1q'] : []),
    `Negotiation of Trunking: ${p.nonegotiate ? 'Off' : 'On'}`,
    `Access Mode VLAN: ${p.vlan} (${p.vlan === 1 ? 'default' : (s.vlans[p.vlan] ?? `VLAN${String(p.vlan).padStart(4, '0')}`)})`,
    `Trunking Native Mode VLAN: ${p.native} (${p.native === 1 ? 'default' : p.native === 99 ? 'NATIVE' : `VLAN${String(p.native).padStart(4, '0')}`})`,
    `Trunking VLANs Enabled: ${p.allowed === '1-4094' ? 'ALL' : p.allowed}`, 'Protected: false', 'Voice VLAN: none']
}

function showSnooping(): string[] {
  return ['Switch DHCP snooping is enabled', 'DHCP snooping is configured on following VLANs:', '10,30,40',
    'DHCP snooping is operational on following VLANs:', '10,30,40', 'Insertion of option 82 is enabled',
    'Verification of hwaddr field is enabled', '',
    'Interface                  Trusted    Allow option    Rate limit (pps)', '-----------------------    -------    ------------    ----------------',
    'GigabitEthernet0/1         yes        yes             unlimited', 'FastEthernet0/1            no         no              15',
    'FastEthernet0/2            no         no              15', 'FastEthernet0/12           no         no              15',
    'FastEthernet0/22           no         no              15']
}

const LOG = [
  'Syslog logging: enabled (0 messages dropped, 0 flushes, 0 overruns)', '    Console logging: level debugging', '    Buffer logging:  level informational',
  '    Trap logging: level informational, 41 message lines logged', '        Logging to 10.99.0.50  (udp port 514, audit disabled, link up)', '',
  'Log Buffer (8192 bytes):',
  '*Dec 14 08:58:12.301: %SYS-5-CONFIG_I: Configured from console by netadmin on vty0 (10.99.0.21)',
  '*Dec 14 09:02:41.117: %PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address 00e0.f7a1.33c2 on port FastEthernet0/5.',
  '*Dec 14 09:02:41.120: %PM-4-ERR_DISABLE: psecure-violation error detected on Fa0/5, putting Fa0/5 in err-disable state',
  '*Dec 14 11:20:05.442: %SW_DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: DHCP_SNOOPING drop message on untrusted port, message type: DHCPOFFER, MAC sa: b827.eb12.3456, Fa0/22',
  '*Dec 14 14:02:10.020: %SYS-5-CONFIG_I: Configured from console by tech1 on vty0 (10.99.0.30)',
  '*Dec 14 23:10:58.901: %LINK-3-UPDOWN: Interface FastEthernet0/17, changed state to up',
  '*Dec 14 23:11:04.330: %DTP-5-TRUNKPORTON: Port Fa0/17 has become dot1q trunk',
  '*Dec 14 23:11:06.512: %CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on FastEthernet0/17 (1), with UNKNOWN FastEthernet0 (99).',
  '*Dec 14 23:14:40.008: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 192.168.10.77] [localport: 22] [Reason: Login Authentication Failed] at 23:14:40 UTC Mon Dec 14 2026',
  '*Dec 14 23:14:52.913: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: cisco] [Source: 192.168.10.77] [localport: 22] [Reason: Login Authentication Failed] at 23:14:52 UTC Mon Dec 14 2026',
]

function showStp(s: CliState): string[] {
  const out = ['VLAN0001', '  Spanning tree enabled protocol ieee',
    '  Root ID    Priority    32769', '             Address     000c.29aa.0f00', '             Cost        19',
    '             Port        25 (GigabitEthernet0/1)', '             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec', '',
    '  Bridge ID  Priority    32769  (priority 32768 sys-id-ext 1)', '             Address     0019.e8a4.8800',
    '             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec', '',
    'Interface           Role Sts Cost      Prio.Nbr Type', '------------------- ---- --- --------- -------- --------------------------------']
  s.ports.forEach((p, i) => {
    if (!up(p)) return
    const cost = p.opSpeed === '1000' ? '4' : p.opSpeed === '10' ? '100' : '19'
    out.push(`${pad(p.name, 20)}${p.name === 'Gi0/1' ? 'Root' : 'Desg'} FWD ${pad(cost, 10)}128.${pad(String(i + 1), 6)}${p.opDuplex === 'half' ? 'Shr' : 'P2p'}`)
  })
  return out
}

function runningInterface(p: Port): string[] {
  return [
    'Building configuration...', '', `Current configuration : 160 bytes`, '!', `interface ${p.long}`,
    ...(p.desc ? [` description ${p.desc}`] : []),
    ...(p.swmode === 'trunk' ? [` switchport trunk native vlan ${p.native}`, ...(p.allowed !== '1-4094' ? [` switchport trunk allowed vlan ${p.allowed}`] : []), ' switchport mode trunk']
      : p.swmode === 'desirable' ? [...(p.vlan !== 1 ? [` switchport access vlan ${p.vlan}`] : []), ' switchport mode dynamic desirable']
        : [...(p.vlan !== 1 ? [` switchport access vlan ${p.vlan}`] : []), ' switchport mode access']),
    ...(p.nonegotiate && p.swmode !== 'desirable' ? [' switchport nonegotiate'] : []),
    ...(p.psec ? [' switchport port-security', ' switchport port-security maximum 1', ' switchport port-security violation shutdown',
      ' switchport port-security mac-address sticky', ` switchport port-security mac-address sticky 001a.2b3c.4d50`] : []),
    ...(p.duplex !== 'auto' ? [` duplex ${p.duplex}`] : []),
    ...(p.speed !== 'auto' ? [` speed ${p.speed}`] : []),
    ...(!p.admin ? [' shutdown'] : []),
    'end',
  ]
}

// ---------------------------------------------------------------- parser

/** Each command: a list of keywords (prefix-matched, like IOS abbreviations) and arguments in <...>. */
type Handler = (s: CliState, args: string[]) => [string[], CliState]
interface Cmd { modes: Mode[]; words: string[]; run: Handler; help: string }

const INVALID = ["% Invalid input detected at '^' marker."]
const AMBIG = (w: string) => [`% Ambiguous command:  "${w}"`]

function withPort(raw: string, s: CliState, f: (p: Port) => [string[], CliState]): [string[], CliState] {
  const n = portName(raw)
  const p = n ? s.ports.find((x) => x.name === n) : undefined
  return p ? f(p) : [INVALID, s]
}

function setPort(s: CliState, name: string, change: Partial<Port>): CliState {
  return { ...s, ports: s.ports.map((p) => (p.name === name ? { ...p, ...change } : p)) }
}

function recompute(p: Port): Partial<Port> {
  // auto/auto negotiates full duplex and the device's speed; a forced setting stays forced
  if (p.duplex === 'auto' && p.speed === 'auto') return { opDuplex: 'full', opSpeed: p.name.startsWith('Gi') ? '1000' : '100' }
  return {}
}

const CMDS: Cmd[] = [
  { modes: ['user'], words: ['enable'], help: 'enable', run: (s) => [[], { ...s, mode: 'priv' }] },
  { modes: ['priv'], words: ['disable'], help: 'disable', run: (s) => [[], { ...s, mode: 'user' }] },
  { modes: ['priv'], words: ['configure', 'terminal'], help: 'configure terminal',
    run: (s) => [['Enter configuration commands, one per line.  End with CNTL/Z.'], { ...s, mode: 'config' }] },
  { modes: ['config', 'if', 'vlan'], words: ['interface', '<if>'], help: 'interface fa0/8',
    run: (s, [a]) => withPort(a!, s, (p) => [[], { ...s, mode: 'if', iface: p.name, vlanEdit: null }]) },
  { modes: ['config', 'if', 'vlan'], words: ['end'], help: 'end',
    run: (s) => [[`%SYS-5-CONFIG_I: Configured from console by console`], { ...s, mode: 'priv', iface: null, vlanEdit: null }] },
  { modes: ['config', 'if', 'vlan'], words: ['exit'], help: 'exit',
    run: (s) => [[], s.mode === 'config' ? { ...s, mode: 'priv' } : { ...s, mode: 'config', iface: null, vlanEdit: null }] },
  { modes: ['config', 'if', 'vlan'], words: ['vlan', '<word>'], help: 'vlan 20', run: (s, [a]) => {
    const id = vlanId(a)
    if (id === null) return [INVALID, s]
    if (id >= 1002 && id <= 1005) return [['% Default VLAN 1002-1005 may not be modified.'], s]
    return [[], { ...s, mode: 'vlan', iface: null, vlanEdit: id, vlans: { ...s.vlans, [id]: s.vlans[id] ?? `VLAN${String(id).padStart(4, '0')}` } }]
  } },
  { modes: ['vlan'], words: ['name', '<rest>'], help: 'name SALES', run: (s, [a]) => {
    if (s.vlanEdit === 1) return [['% Default VLAN 1 may not have its name changed.'], s]
    return [[], { ...s, vlans: { ...s.vlans, [s.vlanEdit!]: (a ?? '').split(' ')[0]!.slice(0, 32) } }]
  } },
  { modes: ['config'], words: ['no', 'vlan', '<word>'], help: 'no vlan 30', run: (s, [a]) => {
    const id = vlanId(a)
    if (id === null || id === 1) return [['% Default VLAN 1 may not be deleted.'], s]
    const vlans = { ...s.vlans }
    delete vlans[id]
    return [[], { ...s, vlans }]
  } },
  { modes: ['if'], words: ['switchport', 'mode', '<word>'], help: 'switchport mode access|trunk', run: (s, [a]) => {
    const v = (a ?? '').toLowerCase()
    const m = 'access'.startsWith(v) ? 'access' : 'trunk'.startsWith(v) ? 'trunk' : null
    if (!v || !m) return [INVALID, s]
    const p = s.ports.find((x) => x.name === s.iface)!
    const out = m === 'trunk' && !isTrunk(p) && up(p) ? [`%LINEPROTO-5-UPDOWN: Line protocol on Interface ${p.long}, changed state to down`,
      `%LINEPROTO-5-UPDOWN: Line protocol on Interface ${p.long}, changed state to up`] : []
    return [out, setPort(s, p.name, { swmode: m, nonegotiate: m === 'access' ? true : p.nonegotiate })]
  } },
  { modes: ['if'], words: ['switchport', 'mode', 'dynamic', '<word>'], help: 'switchport mode dynamic desirable', run: (s, [a]) => {
    const v = (a ?? '').toLowerCase()
    if (!'desirable'.startsWith(v) && !'auto'.startsWith(v)) return [INVALID, s]
    return [[], setPort(s, s.iface!, { swmode: 'desirable', nonegotiate: false })]
  } },
  { modes: ['if'], words: ['switchport', 'access', 'vlan', '<word>'], help: 'switchport access vlan 10', run: (s, [a]) => {
    const id = vlanId(a)
    if (id === null) return [INVALID, s]
    const out = s.vlans[id] ? [] : [`% Access VLAN does not exist. Creating vlan ${id}`]
    const vlans = s.vlans[id] ? s.vlans : { ...s.vlans, [id]: `VLAN${String(id).padStart(4, '0')}` }
    return [out, { ...setPort(s, s.iface!, { vlan: id }), vlans }]
  } },
  { modes: ['if'], words: ['switchport', 'trunk', 'native', 'vlan', '<word>'], help: 'switchport trunk native vlan 99', run: (s, [a]) => {
    const id = vlanId(a)
    return id === null ? [INVALID, s] : [[], setPort(s, s.iface!, { native: id })]
  } },
  { modes: ['if'], words: ['switchport', 'trunk', 'allowed', 'vlan', '<rest>'], help: 'switchport trunk allowed vlan 10,20,99', run: (s, [a]) => {
    const raw = (a ?? '').replace(/\s+/g, '')
    const p = s.ports.find((x) => x.name === s.iface)!
    const list = (t: string) => t.split(',').filter(Boolean)
    if (/^all$/i.test(raw)) return [[], setPort(s, p.name, { allowed: '1-4094' })]
    const add = /^add(.+)$/i.exec(raw), rem = /^remove(.+)$/i.exec(raw)
    const valid = (t: string) => /^\d{1,4}(-\d{1,4})?(,\d{1,4}(-\d{1,4})?)*$/.test(t)
    if (add && valid(add[1]!)) {
      const cur = p.allowed === '1-4094' ? [] : list(p.allowed)
      return [[], setPort(s, p.name, { allowed: [...new Set([...cur, ...list(add[1]!)])].sort((x, y) => parseInt(x) - parseInt(y)).join(',') })]
    }
    if (rem && valid(rem[1]!) && p.allowed !== '1-4094') {
      const drop = new Set(list(rem[1]!))
      return [[], setPort(s, p.name, { allowed: list(p.allowed).filter((x) => !drop.has(x)).join(',') || 'none' })]
    }
    return valid(raw) ? [[], setPort(s, p.name, { allowed: raw })] : [INVALID, s]
  } },
  { modes: ['if'], words: ['switchport', 'nonegotiate'], help: 'switchport nonegotiate', run: (s) => {
    const p = s.ports.find((x) => x.name === s.iface)!
    if (p.swmode === 'desirable') return [['Command rejected: Conflict between \'nonegotiate\' and \'dynamic\' status.'], s]
    return [[], setPort(s, p.name, { nonegotiate: true })]
  } },
  { modes: ['user', 'priv'], words: ['exit'], help: 'exit', run: (s) => [['(Lab sessiyası açıq qalır.)'], s] },
  { modes: ['if'], words: ['shutdown'], help: 'shutdown', run: (s) => {
    const p = s.ports.find((x) => x.name === s.iface)!
    return [[`%LINK-5-CHANGED: Interface ${p.long}, changed state to administratively down`],
      setPort(s, p.name, { admin: false, errDisabled: false })]
  } },
  { modes: ['if'], words: ['no', 'shutdown'], help: 'no shutdown', run: (s) => {
    const p = s.ports.find((x) => x.name === s.iface)!
    if (p.errDisabled) return [['% Port err-disabled vəziyyətindədir: əvvəlcə shutdown, sonra no shutdown.'], s]
    const next = setPort(s, p.name, { admin: true })
    if (!p.link) return [[`%LINK-3-UPDOWN: Interface ${p.long}, changed state to down`], next]
    const out = [`%LINK-3-UPDOWN: Interface ${p.long}, changed state to up`,
      `%LINEPROTO-5-UPDOWN: Line protocol on Interface ${p.long}, changed state to up`]
    // Fa0/5: the unauthorised device was unplugged; the sticky (authorised) PC is back
    return [out, p.psec ? setPort(next, p.name, { mac: '001a.2b3c.4d50' }) : next]
  } },
  { modes: ['if'], words: ['duplex', '<word>'], help: 'duplex auto|full|half', run: (s, [a]) => {
    const v = ['auto', 'full', 'half'].find((x) => x.startsWith((a ?? '').toLowerCase()))
    if (!v) return [INVALID, s]
    const p = { ...s.ports.find((x) => x.name === s.iface)!, duplex: v as Port['duplex'] }
    return [[], setPort(s, p.name, { duplex: p.duplex, ...(v === 'auto' ? recompute(p) : { opDuplex: v as 'full' | 'half' }) })]
  } },
  { modes: ['if'], words: ['speed', '<word>'], help: 'speed auto|10|100', run: (s, [a]) => {
    const v = ['auto', '10', '100', '1000'].find((x) => x === (a ?? '').toLowerCase())
    if (!v) return [INVALID, s]
    const p = { ...s.ports.find((x) => x.name === s.iface)!, speed: v as Port['speed'] }
    return [[], setPort(s, p.name, { speed: p.speed, ...(v === 'auto' ? recompute(p) : { opSpeed: v }) })]
  } },
  { modes: ['if'], words: ['description', '<rest>'], help: 'description TEXT',
    run: (s, [a]) => [[], setPort(s, s.iface!, { desc: (a ?? '').slice(0, 40) })] },
  { modes: ['priv'], words: ['clear', 'mac', 'address-table', 'dynamic'], help: 'clear mac address-table dynamic',
    run: (s) => [[], { ...s, macCleared: true }] },
  { modes: ['user', 'priv'], words: ['show', 'mac', 'address-table', 'address', '<mac>'], help: 'show mac address-table address 000c.29aa.1001',
    run: (s, [a]) => [showMac(macRows(s).filter((r) => r.mac === normMac(a!))), s] },
  { modes: ['user', 'priv'], words: ['show', 'mac', 'address-table', 'interface', '<if>'], help: 'show mac address-table interface fa0/1',
    run: (s, [a]) => withPort(a!, s, (p) => [showMac(macRows(s).filter((r) => r.port === p.name)), s]) },
  { modes: ['user', 'priv'], words: ['show', 'mac', 'address-table', 'count'], help: 'show mac address-table count',
    run: (s) => [['', 'Mac Entries for Vlan 1:', '---------------------------',
      `Dynamic Address Count  : ${macRows(s).filter((r) => r.type === 'DYNAMIC').length}`,
      `Static  Address Count  : ${macRows(s).filter((r) => r.type === 'STATIC').length}`,
      `Total Mac Addresses    : ${macRows(s).length}`, '', 'Total Mac Address Space Available: 7934'], s] },
  { modes: ['user', 'priv'], words: ['show', 'mac', 'address-table'], help: 'show mac address-table', run: (s) => [showMac(macRows(s)), s] },
  { modes: ['user', 'priv'], words: ['show', 'interfaces', 'status'], help: 'show interfaces status', run: (s) => [showIntStatus(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'interfaces', '<if>'], help: 'show interfaces fa0/10',
    run: (s, [a]) => withPort(a!, s, (p) => [showInterface(s, p), s]) },
  { modes: ['user', 'priv'], words: ['show', 'ip', 'interface', 'brief'], help: 'show ip interface brief', run: (s) => [showIpIntBrief(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'port-security', 'interface', '<if>'], help: 'show port-security interface fa0/5',
    run: (s, [a]) => withPort(a!, s, (p) => [showPsec(s, p), s]) },
  { modes: ['user', 'priv'], words: ['show', 'port-security'], help: 'show port-security', run: (s) => [showPsec(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'vlan', 'brief'], help: 'show vlan brief', run: (s) => [showVlan(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'interfaces', 'trunk'], help: 'show interfaces trunk', run: (s) => [showTrunk(s), s] },
  { modes: ['user', 'priv'], words: ['show', 'interfaces', '<if>', 'switchport'], help: 'show interfaces fa0/12 switchport',
    run: (s, [a]) => withPort(a!, s, (p) => [showSwitchport(s, p), s]) },
  { modes: ['user', 'priv'], words: ['show', 'ip', 'dhcp', 'snooping'], help: 'show ip dhcp snooping', run: (s) => [showSnooping(), s] },
  { modes: ['priv'], words: ['show', 'logging'], help: 'show logging', run: (s) => [LOG, s] },
  { modes: ['user', 'priv'], words: ['show', 'spanning-tree'], help: 'show spanning-tree', run: (s) => [showStp(s), s] },
  { modes: ['priv'], words: ['show', 'running-config', 'interface', '<if>'], help: 'show running-config interface fa0/5',
    run: (s, [a]) => withPort(a!, s, (p) => [runningInterface(p), s]) },
  { modes: ['user', 'priv'], words: ['show', 'arp'], help: 'show arp', run: (s) => [[
    'Protocol  Address          Age (min)  Hardware Addr   Type   Interface',
    'Internet  192.168.10.1            3   000c.29aa.1001  ARPA   Vlan1',
    'Internet  192.168.10.2            -   0019.e8a4.8840  ARPA   Vlan1',
    'Internet  192.168.10.25           1   001a.2b3c.4d25  ARPA   Vlan1'], s] },
  { modes: ['user', 'priv'], words: ['show', 'ip', 'route'], help: 'show ip route',
    run: (s) => [['Default gateway is 192.168.10.1', '', 'Host               Gateway           Last Use    Total Uses  Interface',
      'ICMP redirect cache is empty', '', '(SW1 layer 2 switch-dir: routing R1-də olur.)'], s] },
  { modes: ['user', 'priv'], words: ['show', 'version'], help: 'show version',
    run: (s) => [['Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE4 — LAB SIMULATION',
      'SW1 uptime is 41 days, 3 hours, 12 minutes', 'cisco WS-C2960-24TT-L (PowerPC405) processor with 65536K bytes of memory.',
      '24 FastEthernet interfaces', '2 Gigabit Ethernet interfaces'], s] },
]

function vlanId(raw: string | undefined): number | null {
  const n = Number(raw)
  return /^\d{1,4}$/.test(raw ?? '') && n >= 1 && n <= 4094 ? n : null
}

function normMac(raw: string): string {
  const hex = raw.toLowerCase().replace(/[^0-9a-f]/g, '')
  return hex.length === 12 ? `${hex.slice(0, 4)}.${hex.slice(4, 8)}.${hex.slice(8)}` : raw
}

/** Try to match tokens against a command; returns args, 'ambiguous' or null. */
function match(cmd: Cmd, tokens: string[]): string[] | null {
  const args: string[] = []
  let i = 0
  for (let w = 0; w < cmd.words.length; w++) {
    const word = cmd.words[w]!
    const t = tokens[i]
    if (t === undefined) return null
    if (word === '<rest>') { args.push(tokens.slice(i).join(' ')); return args }
    if (word === '<if>') {
      // "fastethernet 0/1" may come as two tokens
      if (/^[a-z]+$/i.test(t) && tokens[i + 1] && /^0\/\d+$/.test(tokens[i + 1]!)) { args.push(t + tokens[i + 1]); i += 2; continue }
      args.push(t); i++; continue
    }
    if (word === '<mac>' || word === '<word>') { args.push(t); i++; continue }
    if (!word.startsWith(t.toLowerCase())) return null
    i++
  }
  return i === tokens.length ? args : null
}

function help(s: CliState): string[] {
  const list = CMDS.filter((c) => c.modes.includes(s.mode)).map((c) => `  ${c.help}`)
  return ['Bu rejimdə mövcud əmrlər (qısaltmalar işləyir: sh ip int br, conf t, int fa0/8, no shut):', ...[...new Set(list)]]
}

export function runCli(line: string, s: CliState): [string[], CliState] {
  const tokens = line.trim().split(/\s+/).filter(Boolean)
  if (!tokens.length) return [[], s]
  if (tokens[tokens.length - 1] === '?' || tokens[0] === 'help') return [help(s), s]
  // "do show ..." from configuration modes
  if ((s.mode === 'config' || s.mode === 'if' || s.mode === 'vlan') && tokens[0]!.toLowerCase() === 'do' && tokens.length > 1) {
    const [out] = runCli(tokens.slice(1).join(' '), { ...s, mode: 'priv' })
    return [out, s]
  }
  const hits = CMDS.filter((c) => c.modes.includes(s.mode)).map((c) => [c, match(c, tokens)] as const).filter(([, a]) => a !== null)
  if (!hits.length) {
    if (CMDS.some((c) => c.modes.includes(s.mode) && tokens.length < c.words.length && match({ ...c, words: c.words.slice(0, tokens.length) }, tokens) !== null)) {
      return [['% Incomplete command.'], s]
    }
    const other = CMDS.some((c) => match(c, tokens) !== null)
    return [other ? [...INVALID, `(Bu əmr bu rejimdə işləmir. Hazırkı rejim: ${prompt(s)})`] : INVALID, s]
  }
  // more specific (longer) patterns first; an abbreviation that fits two different first words is ambiguous
  const holes = (c: Cmd) => c.words.filter((w) => w.startsWith('<')).length
  hits.sort((a, b) => b[0].words.length - a[0].words.length || holes(a[0]) - holes(b[0]))
  const firsts = new Set(hits.map(([c]) => c.words[0]))
  if (firsts.size > 1 && tokens.length === 1) return [AMBIG(tokens[0]!), s]
  const [cmd, args] = hits[0]!
  return cmd.run(s, args!)
}

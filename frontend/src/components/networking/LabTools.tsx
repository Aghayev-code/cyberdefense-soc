import { useEffect, useMemo, useRef, useState } from 'react'
import { cn } from '../../lib/cn'
import type { NetPacket } from '../../lib/types'
import { compileFilter, subnet } from './netlib'
import { initialCli, prompt as cliPrompt, runCli, type CliState } from './cliEngine'
import { initialRouter, routerPrompt, runRouter, type RouterState } from './routerEngine'
import { initialState, run, type TermState } from './terminalEngine'

const SYN = <span className="rounded border border-amber-800 bg-amber-950/40 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-amber-300">Simulyasiya · sintetik lab</span>

/** Simulated Windows command prompt over the synthetic lab network. Nothing is executed on a real system. */
export function LabTerminal({ className }: { className?: string }) {
  const [lines, setLines] = useState<string[]>(['CyberDefense Network Lab terminal. Əmrlər: help', ''])
  const [state, setState] = useState<TermState>(initialState)
  const [cmd, setCmd] = useState('')
  const [history, setHistory] = useState<string[]>([])
  const [hi, setHi] = useState(-1)
  const end = useRef<HTMLDivElement>(null)
  useEffect(() => { const el = end.current; if (el) el.scrollTop = el.scrollHeight }, [lines])

  const submit = () => {
    const [out, next] = run(cmd, state)
    setState(next)
    setLines((l) => (out === 'clear' ? [] : [...l, `C:\\Users\\analyst> ${cmd}`, ...out, '']))
    if (cmd.trim()) setHistory((h) => [cmd, ...h].slice(0, 30))
    setHi(-1)
    setCmd('')
  }
  return (
    <section aria-label="Lab terminal" className={cn('overflow-hidden rounded-lg border border-line', className)}>
      <div className="flex items-center justify-between gap-2 border-b border-line bg-surface-2 px-3 py-1.5">
        <span className="font-mono text-xs text-fg-muted">cmd.exe — PC-ANALYST (192.168.10.25)</span>{SYN}
      </div>
      <div ref={end} className="h-72 overflow-y-auto bg-[#050b14] px-3 py-2 font-mono text-[12px] leading-relaxed text-emerald-200" role="log" aria-live="polite">
        {lines.map((l, i) => <div key={i} className="whitespace-pre-wrap break-words">{l || '\u00a0'}</div>)}
      </div>
      <form className="flex items-center gap-2 border-t border-line bg-[#050b14] px-3 py-2" onSubmit={(e) => { e.preventDefault(); submit() }}>
        <span className="font-mono text-xs text-emerald-400">C:\Users\analyst&gt;</span>
        <input aria-label="Terminal command" value={cmd} onChange={(e) => setCmd(e.target.value)} spellCheck={false} autoComplete="off"
          onKeyDown={(e) => {
            if (e.key === 'ArrowUp' && history.length) { e.preventDefault(); const n = Math.min(hi + 1, history.length - 1); setHi(n); setCmd(history[n] ?? '') }
            if (e.key === 'ArrowDown') { e.preventDefault(); const n = hi - 1; setHi(n); setCmd(n >= 0 ? history[n] ?? '' : '') }
          }}
          className="min-w-0 flex-1 bg-transparent font-mono text-[12px] text-emerald-100 outline-none placeholder:text-emerald-900" placeholder="Əmr yazın, məs.: ipconfig (siyahı: help)" />
      </form>
    </section>
  )
}

type Device = 'sw1' | 'r1'
const DEVICES = {
  sw1: { title: 'Console — SW1 (Catalyst 2960, 192.168.10.2)', banner: 'SW1 console (Cisco IOS simulyasiyası). Əmrlər: ?', hint: 'məs.: show interfaces status (siyahı: ?)' },
  r1: { title: 'Console — R1 (ISR 2911, 192.168.10.1 / 10.99.0.1)', banner: 'R1 console (Cisco IOS simulyasiyası). Əmrlər: ?', hint: 'məs.: show ip route (siyahı: ?)' },
}

/** Cisco IOS-style console of a synthetic lab device (switch SW1 or router R1). Nothing is sent to a real device. */
export function CiscoCli({ className, device = 'sw1' }: { className?: string; device?: Device }) {
  const dev = DEVICES[device]
  const [lines, setLines] = useState<string[]>([dev.banner, ''])
  const [sw, setSw] = useState<CliState>(initialCli)
  const [rt, setRt] = useState<RouterState>(initialRouter)
  const [cmd, setCmd] = useState('')
  const [history, setHistory] = useState<string[]>([])
  const [hi, setHi] = useState(-1)
  const end = useRef<HTMLDivElement>(null)
  useEffect(() => { const el = end.current; if (el) el.scrollTop = el.scrollHeight }, [lines])
  const current = device === 'r1' ? routerPrompt(rt) : cliPrompt(sw)
  const submit = () => {
    let out: string[]
    if (device === 'r1') { const [o, n] = runRouter(cmd, rt); out = o; setRt(n) } else { const [o, n] = runCli(cmd, sw); out = o; setSw(n) }
    setLines((l) => [...l, `${current}${cmd}`, ...out])
    if (cmd.trim()) setHistory((h) => [cmd, ...h].slice(0, 30))
    setHi(-1)
    setCmd('')
  }
  return (
    <section aria-label="Cisco CLI" className={cn('overflow-hidden rounded-lg border border-line', className)}>
      <div className="flex items-center justify-between gap-2 border-b border-line bg-surface-2 px-3 py-1.5">
        <span className="font-mono text-xs text-fg-muted">{dev.title}</span>{SYN}
      </div>
      <div ref={end} className="h-80 overflow-auto bg-[#050b14] px-3 py-2 font-mono text-[12px] leading-relaxed text-sky-100" role="log" aria-live="polite">
        {lines.map((l, i) => <div key={i} className="whitespace-pre break-normal">{l || '\u00a0'}</div>)}
      </div>
      <form className="flex items-center gap-2 border-t border-line bg-[#050b14] px-3 py-2" onSubmit={(e) => { e.preventDefault(); submit() }}>
        <span className="font-mono text-xs text-sky-300">{current}</span>
        <input aria-label="CLI command" value={cmd} onChange={(e) => setCmd(e.target.value)} spellCheck={false} autoComplete="off"
          onKeyDown={(e) => {
            if (e.key === 'ArrowUp' && history.length) { e.preventDefault(); const n = Math.min(hi + 1, history.length - 1); setHi(n); setCmd(history[n] ?? '') }
            if (e.key === 'ArrowDown') { e.preventDefault(); const n = hi - 1; setHi(n); setCmd(n >= 0 ? history[n] ?? '' : '') }
          }}
          className="min-w-0 flex-1 bg-transparent font-mono text-[12px] text-sky-50 outline-none placeholder:text-sky-900" placeholder={dev.hint} />
      </form>
    </section>
  )
}

const PROTO_TONE: Record<string, string> = {
  ISAKMP: 'text-purple-200', ESP: 'text-purple-200', RADIUS: 'text-lime-200', TELNET: 'text-rose-200',
  ARP: 'text-amber-200', ICMP: 'text-pink-200', DNS: 'text-sky-200', DHCP: 'text-violet-200', HTTP: 'text-emerald-200',
  TCP: 'text-fg-muted', SMTP: 'text-orange-200', FTP: 'text-rose-200', 'FTP-DATA': 'text-rose-200', EAPOL: 'text-lime-200', '802.11': 'text-cyan-200',
  SMB2: 'text-yellow-200', DTP: 'text-red-200', CDP: 'text-teal-200', OSPF: 'text-indigo-200', SNMP: 'text-fuchsia-200', Syslog: 'text-stone-200', NTP: 'text-blue-200',
  ICMPv6: 'text-pink-200', IPv6: 'text-sky-200', TLS: 'text-emerald-200', SSH: 'text-lime-200',
}

/** Wireshark-style viewer for a synthetic capture: packet list, display filter and packet details. */
export function CaptureViewer({ packets }: { packets: NetPacket[] }) {
  const [filter, setFilter] = useState('')
  const [sel, setSel] = useState<number | null>(packets[0]?.no ?? null)
  const compiled = useMemo(() => { try { return { test: compileFilter(filter), error: false } } catch { return { test: () => true, error: true } } }, [filter])
  const shown = packets.filter(compiled.test)
  const pkt = packets.find((p) => p.no === sel) ?? null
  if (!packets.length) return <p className="text-xs text-fg-muted">Bu modul üçün capture yoxdur.</p>
  return (
    <section aria-label="Packet capture" className="overflow-hidden rounded-lg border border-line">
      <div className="flex flex-wrap items-center gap-2 border-b border-line bg-surface-2 px-3 py-1.5">
        <span className="font-mono text-xs text-fg-muted">capture.pcapng — {packets.length} packets</span>
        <span className="ml-auto">{SYN}</span>
      </div>
      <div className="border-b border-line px-3 py-2">
        <input aria-label="Display filter" value={filter} onChange={(e) => setFilter(e.target.value)} spellCheck={false}
          placeholder="Display filter: arp, dns, ip.addr == 192.168.10.5, tcp.port == 21, frame contains &quot;PASS&quot;"
          className={cn('w-full rounded border bg-surface px-2 py-1.5 font-mono text-xs outline-none',
            filter && (compiled.error ? 'border-rose-700 bg-rose-950/30' : 'border-emerald-800 bg-emerald-950/20'), !filter && 'border-line-strong')} />
        {compiled.error && <p className="mt-1 text-[11px] text-rose-300">Filtr başa düşülmədi. Nümunə: <code>dns</code>, <code>ip.src == 192.168.10.25</code>, <code>tcp.port == 25 &amp;&amp; smtp</code>, <code>tcp.flags.syn == 1 &amp;&amp; tcp.flags.ack == 0</code>, <code>http.request.method == &quot;POST&quot;</code>, <code>http.user_agent contains &quot;curl&quot;</code>, <code>frame.len &gt; 1000</code>, <code>(dns || http) &amp;&amp; !(ip.dst == 192.168.10.53)</code></p>}
      </div>
      <div className="max-h-56 overflow-auto">
        <table className="w-full font-mono text-[11.5px]">
          <thead className="sticky top-0 bg-surface-2 text-left text-fg-subtle">
            <tr className="[&>th]:px-2 [&>th]:py-1 [&>th]:font-medium [&>th]:whitespace-nowrap"><th>No.</th><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Length</th><th>Info</th></tr>
          </thead>
          <tbody>
            {shown.map((p) => (
              <tr key={p.no} onClick={() => setSel(p.no)} aria-selected={sel === p.no}
                className={cn('cursor-pointer border-t border-line align-top [&>td]:px-2 [&>td]:py-1', sel === p.no ? 'bg-accent-soft' : 'hover:bg-surface-2')}>
                <td>{p.no}</td><td>{p.time}</td><td className="whitespace-nowrap">{p.src}</td><td className="whitespace-nowrap">{p.dst}</td>
                <td className={PROTO_TONE[p.proto] ?? ''}>{p.proto}</td><td>{p.length}</td><td className="min-w-[220px]">{p.info}</td>
              </tr>
            ))}
            {shown.length === 0 && <tr><td colSpan={7} className="px-2 py-3 text-center text-fg-subtle">Filtrə uyğun paket yoxdur.</td></tr>}
          </tbody>
        </table>
      </div>
      {pkt && (
        <div className="border-t border-line bg-surface px-3 py-2 font-mono text-[11.5px]" aria-label="Packet details">
          <p className="mb-1 text-fg-subtle">Frame {pkt.no}: {pkt.length} bytes</p>
          {pkt.layers.map((l) => (
            <details key={l.name} open className="mb-1">
              <summary className="cursor-pointer text-fg">{l.name}</summary>
              <ul className="ml-4 text-fg-muted">{l.lines.map((x) => <li key={x}>{x}</li>)}</ul>
            </details>
          ))}
        </div>
      )}
    </section>
  )
}

/** Subnet calculator: real IPv4/CIDR arithmetic. */
export function SubnetCalculator() {
  const [value, setValue] = useState('192.168.10.77/26')
  const info = subnet(value)
  const rows: [string, string][] = info ? [
    ['Network', info.network], ['Broadcast', info.broadcast], ['First host', info.first], ['Last host', info.last],
    ['Usable hosts', info.usable.toLocaleString()], ['Mask', `${info.mask} (/${info.prefix})`], ['Wildcard', info.wildcard],
  ] : []
  return (
    <section aria-label="Subnet calculator" className="rounded-lg border border-line p-3">
      <label className="text-xs text-fg-muted" htmlFor="subnet-in">IP / prefix (və ya IP və mask)</label>
      <input id="subnet-in" value={value} onChange={(e) => setValue(e.target.value)} spellCheck={false}
        className={cn('mt-1 w-full rounded border bg-surface-2 px-2 py-1.5 font-mono text-sm outline-none focus:border-accent', info || !value ? 'border-line-strong' : 'border-rose-700')} />
      {!info ? <p className="mt-2 text-xs text-rose-300">Format: 192.168.10.77/26 və ya 192.168.10.77 255.255.255.192</p> : (
        <>
          <dl className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
            {rows.map(([k, v]) => <div key={k} className="rounded border border-line bg-surface-2 px-2 py-1.5"><dt className="text-[11px] text-fg-subtle">{k}</dt><dd className="font-mono text-xs">{v}</dd></div>)}
          </dl>
          <div className="mt-3 overflow-x-auto font-mono text-[11.5px] leading-relaxed">
            <div><span className="inline-block w-12 text-fg-subtle">IP</span>{colorBits(info.binaryIp, info.prefix)}</div>
            <div><span className="inline-block w-12 text-fg-subtle">Mask</span>{colorBits(info.binaryMask, info.prefix)}</div>
            <p className="mt-1 text-[11px] text-fg-subtle"><span className="text-sky-300">mavi</span> — şəbəkə bitləri, <span className="text-amber-300">sarı</span> — host bitləri</p>
          </div>
        </>
      )}
    </section>
  )
}

function colorBits(b: string, prefix: number) {
  let i = 0
  return b.split('').map((ch, k) => {
    if (ch === '.') return <span key={k} className="text-fg-subtle">.</span>
    const net = i++ < prefix
    return <span key={k} className={net ? 'text-sky-300' : 'text-amber-300'}>{ch}</span>
  })
}

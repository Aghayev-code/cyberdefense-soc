/**
 * Synthetic lab network behind the simulated terminal. It mirrors the backend content
 * (app/training/networking/content_a.py): nothing here touches a real network.
 */
export interface LabHost { ip: string; name: string; mac: string; ttl: number; hops: number; ports: [number, string][] }

export const ME = { ip: '192.168.10.25', mask: '255.255.255.0', gw: '192.168.10.1', dns: '192.168.10.53', dhcp: '192.168.10.5', mac: '00-1A-2B-3C-4D-25', host: 'PC-ANALYST' }

const H = (ip: string, name: string, mac: string, ttl: number, hops: number, ports: [number, string][] = []): LabHost => ({ ip, name, mac, ttl, hops, ports })

export const HOSTS: LabHost[] = [
  H('192.168.10.1', 'r1.netlab.local', '00-0c-29-aa-10-01', 255, 0, [[22, 'ssh'], [23, 'telnet']]),
  H('192.168.10.5', 'srv-dhcp.netlab.local', '00-0c-29-aa-10-05', 128, 0, [[67, 'dhcps (udp)']]),
  H('192.168.10.53', 'srv-dns.netlab.local', '00-0c-29-aa-10-53', 128, 0, [[53, 'domain']]),
  H('192.168.10.31', 'pc-muhasib.netlab.local', '00-1a-2b-3c-4d-31', 128, 0, [[135, 'msrpc'], [445, 'microsoft-ds']]),
  H('192.168.20.1', 'r1.netlab.local', '00-0c-29-aa-20-01', 255, 0, [[22, 'ssh']]),
  H('192.168.20.80', 'intranet.netlab.local', '00-0c-29-bb-20-80', 64, 1, [[22, 'ssh'], [80, 'http'], [443, 'https']]),
  H('192.168.20.25', 'mail.netlab.local', '00-0c-29-bb-20-25', 64, 1, [[25, 'smtp'], [110, 'pop3'], [143, 'imap'], [587, 'submission']]),
  H('192.168.20.21', 'ftp.netlab.local', '00-0c-29-bb-20-21', 64, 1, [[21, 'ftp'], [22, 'ssh']]),
  H('198.51.100.1', 'isp-gw.example.net', '', 255, 1),
  H('203.0.113.10', 'www.example.com', '', 64, 12, [[80, 'http'], [443, 'https']]),
]

export const DNS: Record<string, string> = Object.fromEntries(
  HOSTS.filter((h) => h.ip !== '192.168.20.1' && h.ip !== '198.51.100.1').map((h) => [h.name, h.ip]),
)
export const MX: Record<string, string> = { 'netlab.local': 'mail.netlab.local', 'example.com': 'mail.example.com' }

export const findHost = (ip: string) => HOSTS.find((h) => h.ip === ip)
export const isLabIp = (ip: string) => /^192\.168\.(10|20)\.\d{1,3}$/.test(ip)
export const isIp = (s: string) => /^(\d{1,3})(\.\d{1,3}){3}$/.test(s) && s.split('.').every((o) => Number(o) <= 255)

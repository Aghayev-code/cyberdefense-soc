import { ExternalLink, ShieldAlert } from 'lucide-react'
import { Link } from 'react-router-dom'
import { CiscoCli, LabTerminal, SubnetCalculator } from '../components/networking/LabTools'
import { Callout } from '../components/ui/Callout'
import { BackLink } from '../components/ui/BackLink'

const GUIDES: { tool: string; what: string; steps: string[]; link?: { label: string; href: string } }[] = [
  {
    tool: 'Cisco Packet Tracer',
    what: 'Cisco-nun pulsuz şəbəkə simulyatoru: router, switch, PC qoyub kabelləyir, konfiqurasiya edir və paketləri addım-addım izləyirsiniz.',
    steps: [
      'Cisco Networking Academy-də pulsuz hesab açın və Packet Tracer-i yükləyin.',
      'End Devices → PC, Network Devices → Switch 2960 / Router 2911 sürükləyin.',
      'Connections (ildırım) → Copper Straight-Through ilə birləşdirin.',
      'PC → Desktop → IP Configuration: IP, mask, gateway yazın; Command Prompt-da ping edin.',
      'Sağ altda Simulation rejimi → Play: paketlərin (ARP, ICMP, DHCP) yolunu görün.',
      'Hər modulun Practice hissəsində həmin mövzu üçün ayrıca Packet Tracer tapşırığı var.',
    ],
    link: { label: 'netacad.com — Packet Tracer', href: 'https://www.netacad.com/cisco-packet-tracer' },
  },
  {
    tool: 'Wireshark',
    what: 'Şəbəkə kartından keçən paketləri tutub layer-layer göstərir. SOC-da PCAP analizi üçün əsas alətdir.',
    steps: [
      'wireshark.org-dan yükləyin, öz Wi-Fi / Ethernet interfeysinizi seçin.',
      'Display filter nümunələri: arp · dns · dhcp · icmp · ip.addr == 192.168.1.1 · tcp.port == 443 · http.request',
      'Paketə klikləyin: aşağıda Ethernet → IP → TCP/UDP → tətbiq layer-ləri açılır.',
      'Brauzerdə sayt açıb dns və tcp.flags.syn == 1 filtrləri ilə DNS + TCP handshake-ə baxın.',
      'Platformadakı capture-lar eyni üslubdadır, amma tam sintetikdir.',
    ],
    link: { label: 'wireshark.org', href: 'https://www.wireshark.org/download.html' },
  },
  {
    tool: 'Nmap',
    what: 'Host və açıq port kəşfi. Müdafiəçi üçün: öz şəbəkəndə nə açıq olduğunu bilmək.',
    steps: [
      'nmap.org-dan yükləyin (Windows üçün Zenmap qrafik interfeysi ilə gəlir).',
      'Öz ev şəbəkəniz: nmap -sn 192.168.1.0/24 — hansı cihazlar onlayndır.',
      'Öz kompüteriniz: nmap -sT -p 1-1024 127.0.0.1 — hansı portlar açıqdır.',
      'Lab terminalında nmap yalnız sintetik lab şəbəkəsinə (192.168.10.0/24, 192.168.20.0/24) işləyir.',
    ],
    link: { label: 'nmap.org', href: 'https://nmap.org/download' },
  },
  {
    tool: 'Windows CMD',
    what: 'Gündəlik diaqnostika əmrləri. Aşağıdakı lab terminalı bunların simulyasiyasıdır.',
    steps: ['ipconfig /all — IP, gateway, DNS, DHCP server, MAC', 'ping, tracert — əlçatanlıq və marşrut', 'arp -a — IP→MAC cədvəli', 'nslookup [-type=mx] — DNS sorğuları', 'netstat -an — açıq bağlantılar və dinlənən portlar'],
  },
]

export function NetworkToolsPage() {
  return (
    <div className="mx-auto max-w-[1200px] space-y-4 px-6 py-6">
      <div>
        <BackLink to="/learning/networking" label="Back to Networking modules" />
        <p className="text-xs text-fg-subtle"><Link to="/learning" className="hover:text-fg">Learning Center</Link> / <Link to="/learning/networking" className="hover:text-fg">Networking</Link> / Tools</p>
        <h2 className="text-xl font-semibold">Network lab tools</h2>
        <p className="mt-1 max-w-3xl text-sm text-fg-muted" lang="az">
          Brauzerdə işləyən alətlər (terminal, Cisco CLI, subnet kalkulyatoru; capture-lar modulların praktikasında) sintetik lab şəbəkəsi üzərində simulyasiyadır —
          heç bir real sistemə sorğu getmir. Packet Tracer, Wireshark və Nmap-i isə öz kompüterinizdə quraşdırıb təlimatla işlədirsiniz.
        </p>
      </div>
      <Callout tone="warning" title="Yalnız icazəli şəbəkə">
        <span lang="az">Wireshark və Nmap-i yalnız özünüzə məxsus və ya yazılı icazəniz olan şəbəkədə işlədin. Başqasının şəbəkəsini skan etmək qanunsuz ola bilər.</span>
      </Callout>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        <section aria-labelledby="lab-net" className="space-y-2">
          <h3 id="lab-net" className="text-sm font-semibold">Lab terminal</h3>
          <LabTerminal />
          <p className="text-xs text-fg-muted" lang="az">
            Lab şəbəkəsi: ofis 192.168.10.0/24 (siz: PC-ANALYST .25, gateway .1, DHCP .5, DNS .53), server LAN 192.168.20.0/24
            (intranet .80, mail .25, ftp .21), ISP 198.51.100.1, www.example.com. Sınayın: <code>ipconfig /all</code>, <code>ping intranet.netlab.local</code>,
            <code> tracert www.example.com</code>, <code>nslookup -type=mx netlab.local</code>, <code>nmap -sn 192.168.20.0/24</code>.
          </p>
        </section>
        <section aria-labelledby="subnet-h" className="space-y-2">
          <h3 id="subnet-h" className="text-sm font-semibold">Subnet calculator</h3>
          <SubnetCalculator />
        </section>
      </div>

      <section aria-labelledby="cli-h" className="space-y-2">
        <h3 id="cli-h" className="text-sm font-semibold">Cisco CLI — SW1</h3>
        <CiscoCli />
        <p className="text-xs text-fg-muted" lang="az">
          Lab switch-i SW1 (Catalyst 2960 simulyasiyası). Sınayın: <code>show interfaces status</code>, <code>show mac address-table</code>,
          <code> show ip interface brief</code>, <code>show port-security interface fa0/5</code>, <code>conf t</code> → <code>interface fa0/8</code> →
          <code> no shutdown</code> → <code>end</code>. Qısaltmalar işləyir (<code>sh ip int br</code>); <code>?</code> əmrləri göstərir.
        </p>
      </section>

      <section aria-labelledby="real-tools" className="space-y-2" lang="az">
        <h3 id="real-tools" className="flex items-center gap-1.5 text-sm font-semibold"><ShieldAlert className="size-4 text-fg-subtle" aria-hidden /> Real alətlər — öz kompüterinizdə</h3>
        <div className="grid gap-3 md:grid-cols-2">
          {GUIDES.map((g) => (
            <article key={g.tool} className="rounded-lg border border-line bg-surface p-4">
              <h4 className="text-sm font-semibold" lang="en">{g.tool}</h4>
              <p className="mt-1 text-xs text-fg-muted">{g.what}</p>
              <ol className="mt-2 list-decimal space-y-1 pl-5 text-[13px] text-fg-muted">{g.steps.map((s) => <li key={s}>{s}</li>)}</ol>
              {g.link && <a href={g.link.href} target="_blank" rel="noreferrer noopener" className="mt-2 inline-flex items-center gap-1 text-xs text-accent hover:underline">{g.link.label} <ExternalLink className="size-3" aria-hidden /></a>}
            </article>
          ))}
        </div>
      </section>

      <section aria-labelledby="cd-tools" className="rounded-lg border border-line bg-surface p-4" lang="az">
        <h3 id="cd-tools" className="text-sm font-semibold">CyberDefense alətləri</h3>
        <ul className="mt-2 grid gap-2 text-sm sm:grid-cols-2 lg:grid-cols-4">
          <li><Link to="/logs" className="font-medium text-accent hover:underline" lang="en">Log Explorer</Link><p className="text-xs text-fg-muted">Firewall, DNS, proxy loglarında IP/port axtarışı.</p></li>
          <li><Link to="/alerts" className="font-medium text-accent hover:underline" lang="en">Alert Queue</Link><p className="text-xs text-fg-muted">Şəbəkə əsaslı alertlər (port scan, brute force).</p></li>
          <li><Link to="/threat-intel" className="font-medium text-accent hover:underline" lang="en">Threat Intel</Link><p className="text-xs text-fg-muted">Şübhəli IP və domenlərin reputasiyası.</p></li>
          <li><Link to="/learning?tab=scenarios" className="font-medium text-accent hover:underline" lang="en">Scenarios</Link><p className="text-xs text-fg-muted">Şəbəkə bilgisini sintetik araşdırmada tətbiq edin.</p></li>
        </ul>
      </section>
    </div>
  )
}

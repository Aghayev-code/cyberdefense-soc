"""Registry of the 23-module Networking roadmap (approved). Ready modules carry full content; draft modules are the short v1
modules moved into their roadmap slot until the full version is written; planned modules have no content yet."""
from __future__ import annotations

from app.training.networking import content_a, content_b, content_c
from app.training.networking.model import Module
from app.training.networking.mods import (m01_foundations, m02_models, m03_physical, m04_switching, m05_ipv4,
                                          m06_subnetting, m07_routing, m08_transport, m09_dhcp, m10_dns, m11_web, m12_home,
                                          m13_mail, m14_files, m15_vlan, m16_routing, m17_ipv6, m18_mgmt, m19_security, m20_wireshark, m21_netlogs, m22_monitoring, m23_capstone)
from app.training.networking.track import Lesson, PTLab, Section, TrackModule, prepare

# (num, key, category, title, title_az, icon, summary) for every slot of the roadmap
ROADMAP = (
    (1, "foundations", "basics", "Network Foundations", "Şəbəkə əsasları", "🌐", ""),
    (2, "osi-tcpip", "basics", "OSI & TCP/IP Models", "OSI və TCP/IP modelləri", "🧱", ""),
    (3, "physical-ethernet", "basics", "Physical Layer & Ethernet", "Fiziki qat və Ethernet", "🔌", ""),
    (4, "switching", "basics", "Hub vs Switch", "Hub və Switch", "🔀", ""),
    (5, "ipv4-arp", "ip", "IPv4 Addressing & ARP", "IPv4 ünvanlama və ARP", "🧭", ""),
    (6, "subnetting", "ip", "Subnetting & VLSM", "Subnetting və VLSM", "🧮",
     "Mask və prefiks, şəbəkə/broadcast/host aralığı, /24–/30 hesablamaları, VLSM planlaması, subnet kalkulyatoru ilə məşq."),
    (7, "routing-subnetting", "ip", "Router & Default Gateway", "Router və Default Gateway", "🛰️", ""),
    (8, "tcp-udp", "ip", "TCP, UDP & Ports", "TCP, UDP və portlar", "🚪", ""),
    (9, "dhcp", "services", "DHCP", "DHCP", "🏷️", ""),
    (10, "dns-web", "services", "DNS", "DNS", "📖", ""),
    (11, "web-tls", "services", "HTTP, HTTPS, TLS & Proxy", "HTTP, HTTPS, TLS və Proxy", "🔒",
     "HTTP sorğu/cavab, status kodları, HTTPS və TLS handshake, sertifikatlar, forward/reverse proxy, load balancer, veb loglarının analizi."),
    (12, "home-router", "services", "Wi-Fi & NAT", "Ev və korporativ Wi-Fi, NAT", "📶", ""),
    (13, "mail", "services", "E-mail", "E-poçt", "✉️", ""),
    (14, "ftp", "services", "File Transfer & SMB", "Fayl ötürmə və SMB", "📁", ""),
    (15, "vlan-routing", "enterprise", "VLAN & Trunk", "VLAN və Trunk", "🧩", ""),
    (16, "routing-ospf", "enterprise", "Static Routing & OSPF", "Static routing və OSPF", "🗺️",
     "Routing cədvəli, static və default route, longest prefix match, OSPF-ə giriş, routing problemlərinin diaqnostikası."),
    (17, "ipv6", "enterprise", "IPv6 & IPv6 Security", "IPv6 və IPv6 təhlükəsizliyi", "6️⃣",
     "IPv6 ünvan növləri, SLAAC, NDP, DHCPv6, dual-stack, RA spoofing və IPv6 trafikinin monitorinqi."),
    (18, "mgmt-logs", "enterprise", "NTP, SNMP, Syslog & SSH", "NTP, SNMP, Syslog, SSH və log analizi", "🛠️",
     "Vaxt sinxronizasiyası, SNMP, Syslog səviyyələri, SSH ilə idarəetmə, şəbəkə cihazı loglarının analizi."),
    (19, "net-security", "soc", "Network Security", "Şəbəkə təhlükəsizliyi", "🛡️",
     "Firewall, ACL, IDS/IPS, DMZ, VPN və Remote Access, Proxy/SWG, NAC, seqmentasiya, ZTNA."),
    (20, "wireshark", "soc", "Wireshark Analysis", "Wireshark ilə analiz", "🦈",
     "Capture və display filtrləri, axınların izlənməsi, protokol statistikası, şübhəli trafikin PCAP-da tapılması."),
    (21, "net-logs", "soc", "Network Logs Analysis", "Şəbəkə loglarının analizi", "📜",
     "Firewall, proxy, DNS, DHCP, VPN və NetFlow logları, korrelyasiya və zaman xətti."),
    (22, "net-monitoring", "soc", "Network Monitoring & Detection", "Şəbəkə monitorinqi və aşkarlama", "📡",
     "Zeek logları, Suricata alertləri, TI/IOC, alert araşdırması və false positive ayrılması."),
    (23, "capstone", "soc", "SOC Capstone", "SOC Capstone", "🏁",
     "Sintetik log, PCAP və alertlərlə tam insident araşdırması: aşkarlama → triage → zaman xətti → hesabat."),
)

READY = {m.key: m for m in (m01_foundations.MODULE, m02_models.MODULE, m03_physical.MODULE, m04_switching.MODULE,
                            m05_ipv4.MODULE, m06_subnetting.MODULE, m07_routing.MODULE, m08_transport.MODULE,
                            m09_dhcp.MODULE, m10_dns.MODULE, m11_web.MODULE,
                            m12_home.MODULE, m13_mail.MODULE, m14_files.MODULE, m15_vlan.MODULE, m16_routing.MODULE, m17_ipv6.MODULE, m18_mgmt.MODULE, m19_security.MODULE, m20_wireshark.MODULE, m21_netlogs.MODULE, m22_monitoring.MODULE, m23_capstone.MODULE)}
V1 = {m.key: m for m in content_a.MODULES_A + content_b.MODULES_B + content_c.MODULES_C}


def _draft(v1: Module, num: int, key: str, category: str, title: str, title_az: str, icon: str) -> TrackModule:
    """Short v1 module in its roadmap slot: lessons kept, all v1 questions on the last lesson, tasks become the lab."""
    lessons = [Lesson(ls.key, ls.title, "", tuple(Section(s.heading, s.body, s.simple, s.example) for s in ls.sections), ())
               for ls in v1.lessons]
    pt = (PTLab(f"{key}-pt", "Packet Tracer laboratoriyası", "ok", tuple(("do", step) for step in v1.packet_tracer),
                "Addımları tamamladıqdan sonra nəticəni gözlənilənlə müqayisə edin."),) if v1.packet_tracer else ()
    last = lessons[-1]
    lessons[-1] = Lesson(last.key, last.title, last.short, last.sections, v1.questions, pt)
    return TrackModule(key=key, num=num, category=category, title=title, title_az=title_az, icon=icon, summary=v1.summary,
                       status="draft", lessons=tuple(lessons), lab=v1.tasks, real_tools=v1.real_tools, capture=v1.capture,
                       platform=v1.platform)


def _build() -> tuple[TrackModule, ...]:
    out = []
    for num, key, category, title, title_az, icon, summary in ROADMAP:
        if key in READY:
            out.append(prepare(READY[key]))
        elif key in V1:
            out.append(prepare(_draft(V1[key], num, key, category, title, title_az, icon)))
        else:
            out.append(TrackModule(key=key, num=num, category=category, title=title, title_az=title_az, icon=icon,
                                   summary=summary, status="planned"))
    return tuple(out)


MODULES: tuple[TrackModule, ...] = _build()
BY_KEY = {m.key: m for m in MODULES}

"""Module 17: IPv6 & IPv6 Security (new material: why IPv6, notation, address types, EUI-64 and SLAAC, DHCPv6, NDP, router configuration,
dual-stack and transition, troubleshooting, RA spoofing, rogue DHCPv6 DNS takeover, NDP spoofing, RA Guard and IPv6 monitoring).
The lab router R1, the analyst PC terminal and a synthetic ICMPv6/DHCPv6 capture answer the lab tasks. All data is synthetic;
2001:db8::/32 is the documentation prefix."""
from __future__ import annotations

from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.model import P
from app.training.networking.track import Soc, TrackModule

WHY = L(
    "why-ipv6", "Niyə IPv6 və ünvan yazılışı",
    "IPv4-də ~4.3 milyard ünvan var və bitib. IPv6 — 128 bit, 8 qrup × 16 bit hex. Qısaltma: hər qrupda öndəki sıfırlar atılır, ardıcıl sıfır qrupları bir dəfə :: ilə əvəz olunur. LAN-da prefiks həmişə /64.",
    [
        S("Bu nədir və nə üçün yaradılıb?",
          "IPv4 32 bitdir (2^32 ≈ 4.3 milyard). İnternetin böyüməsi ilə ünvanlar tükəndi; NAT (12-ci modul) müvəqqəti həll oldu. IPv6 128 bitdir (2^128 ≈ 3.4 × 10^38) — hər cihaza qlobal unikal ünvan.\n"
          "Əsas fərqlər: broadcast yoxdur (multicast var); ARP yoxdur (NDP — ICMPv6); başlıq sadələşdirilib (checksum yoxdur, router fraqmentasiya etmir); avtomatik konfiqurasiya (SLAAC); NAT adətən lazım deyil; IPsec dəstəyi standartdır (məcburi istifadə deyil).",
          "IPv4 — 7 rəqəmli telefon nömrələri ilə bütün dünyanı nömrələməyə çalışmaqdır; IPv6 — hər qum dənəsinə nömrə vermək imkanı.",
          "2001:0db8:acad:0010:0000:0000:0000:0001 → 2001:db8:acad:10::1"),
        S("Yazılış qaydaları",
          "1) Hər 16 bitlik qrupda öndəki sıfırları atmaq olar: 0db8 → db8, 0010 → 10, 0000 → 0.\n"
          "2) Bir və ya daha çox ardıcıl sıfır qrupunu :: ilə əvəz etmək olar — amma ünvanda yalnız BİR dəfə (əks halda neçə qrupun sıfır olduğu bilinməz).\n"
          "3) Hex hərfləri böyük və ya kiçik ola bilər (RFC 5952 kiçik hərfi tövsiyə edir).\n"
          "4) Prefiks CIDR kimi: 2001:db8:acad:10::/64 — ilk 64 bit şəbəkə (prefix), son 64 bit interfeys ID-si.",
          table=[["Tam yazılış", "Qısa yazılış"], ["2001:0db8:0000:0000:0000:ff00:0042:8329", "2001:db8::ff00:42:8329"], ["fe80:0000:0000:0000:021a:2bff:fe3c:4d25", "fe80::21a:2bff:fe3c:4d25"],
                 ["0000:0000:0000:0000:0000:0000:0000:0001", "::1"], ["2001:0db8:0000:0001:0000:0000:0000:0001", "2001:db8:0:1::1"]],
          note="Yanlış: 2001:db8::1::5 (iki dəfə ::). Wireshark və loglarda eyni ünvan fərqli formada (tam/qısa, böyük/kiçik hərf) görünə bilər — SIEM axtarışında normallaşdırma vacibdir.", kind="warn"),
    ],
    [
        Q("q1", "IPv6 ünvanı neçə bitdir?", ["32", "64", "128", "256"], 2, "8 qrup × 16 bit."),
        Q("q2", "2001:0db8:0000:0000:0000:0000:0000:0010 ünvanının düzgün qısa yazılışı?", ["2001:db8::10", "2001:db8::0010::", "2001:db8:0:0::1", "2001::db8::10"], 0, "Öndəki sıfırlar atılır, sıfır qrupları bir dəfə ::."),
        Q("q3", "IPv6-da hansı ünvan növü YOXDUR?", ["Unicast", "Multicast", "Anycast", "Broadcast"], 3, "Broadcast əvəzinə multicast (ff02::1 — bütün node-lar)."),
    ],
    [PT("t17-a", "Router-də IPv6-nı aktiv et", "ok", [
        ("do", "1 × 2911 (R1), 1 × 2960, 2 PC. R1 G0/0 → switch."),
        ("cmd", "R1(config)# ipv6 unicast-routing"), ("cmd", "R1(config)# interface g0/0"), ("cmd", "R1(config-if)# ipv6 address 2001:db8:acad:10::1/64"),
        ("cmd", "R1(config-if)# ipv6 address fe80::1 link-local"), ("cmd", "R1(config-if)# no shutdown"), ("cmd", "R1# show ipv6 interface brief"),
    ], "G0/0 [up/up] altında FE80::1 və 2001:DB8:ACAD:10::1 görünür.")],
)

TYPES = L(
    "address-types", "IPv6 ünvan növləri",
    "GUA (2000::/3) — internetdə marşrutlaşan; Link-local (fe80::/10) — yalnız seqment daxilində, hər interfeysdə avtomatik; ULA (fc00::/7, praktikada fd) — daxili; multicast ff00::/8; loopback ::1; unspecified ::.",
    [
        S("Növlər",
          "Link-local ünvan hər IPv6 interfeysində mütləqdir və router-dən keçmir — NDP, RA və OSPFv3 qonşuluğu bunlarla işləyir. Ona görə Windows default gateway-i adətən fe80::1%12 kimi göstərir (%12 — interfeys indeksi/zone ID).",
          table=[["Növ", "Prefiks", "Nümunə", "Harada?"], ["Global Unicast (GUA)", "2000::/3", "2001:db8:acad:10::1", "İnternetdə marşrutlaşır"], ["Link-local", "fe80::/10", "fe80::1", "Yalnız yerli link"],
                 ["Unique Local (ULA)", "fc00::/7 (fd00::/8)", "fd12:3456:789a::1", "Daxili, internetə çıxmır (RFC1918 analoqu)"], ["Multicast", "ff00::/8", "ff02::1 bütün node-lar, ff02::2 bütün router-lər", "Bir-çoxa"],
                 ["Solicited-node multicast", "ff02::1:ff00:0/104", "ff02::1:ff3c:4d25", "NS (ARP əvəzi) — son 24 bit"], ["Loopback", "::1/128", "::1", "127.0.0.1 analoqu"],
                 ["Unspecified", "::/128", "::", "DAD zamanı mənbə"], ["Documentation", "2001:db8::/32", "2001:db8::1", "Kitab və laboratoriya — real şəbəkədə yox"]]),
        S("Anycast və bir interfeysdə çoxlu ünvan",
          "Anycast — eyni ünvan bir neçə cihazda; paket ən yaxın olana gedir (DNS root serverləri, CDN). Bir IPv6 interfeysinin eyni vaxtda bir neçə ünvanı olur: link-local + GUA (SLAAC) + temporary (privacy) + bəzən ULA və DHCPv6 ünvanı. Lab PC-də ipconfig bunu göstərir.",
          code="C:\\> ipconfig\n   IPv6 Address. . . . . . . . . . . : 2001:db8:acad:10:21a:2bff:fe3c:4d25\n   Temporary IPv6 Address. . . . . . : 2001:db8:acad:10:9c4e:51d2:e8a7:3b10\n   Link-local IPv6 Address . . . . . : fe80::21a:2bff:fe3c:4d25%12\n   IPv4 Address. . . . . . . . . . . : 192.168.10.25",
          note="SOC: eyni host bir neçə IPv6 ünvanından (və tez-tez dəyişən temporary ünvanlardan) çıxış edə bilər — IP-yə görə host axtarışında NDP cədvəli (MAC ↔ IPv6) və EDR məlumatı lazımdır.", kind="soc"),
    ],
    [
        Q("q1", "fe80::1 hansı ünvan növüdür?", ["Global unicast", "Link-local", "Multicast", "ULA"], 1, "fe80::/10."),
        Q("q2", "ff02::2 kimə göndərilir?", ["Bütün node-lara", "Bütün router-lərə", "DHCP serverə", "DNS-ə"], 1, "ff02::1 — bütün node-lar, ff02::2 — bütün router-lər."),
        Q("q3", "Hansı prefiks IPv4-dəki 10.0.0.0/8 kimi daxili istifadə üçündür?", ["2000::/3", "fe80::/10", "fc00::/7", "ff00::/8"], 2, "ULA."),
        Q("q4", "2001:db8::/32 nə üçündür?", ["Google DNS", "Sənədləşdirmə və nümunələr", "Multicast", "Loopback"], 1, "RFC 3849 — real şəbəkədə istifadə edilmir."),
    ],
)

SLAAC = L(
    "slaac-dhcpv6", "EUI-64, SLAAC və DHCPv6",
    "SLAAC: host router-in RA-sından /64 prefiksi alır və interfeys ID-sini özü yaradır (EUI-64 və ya təsadüfi). RA bayraqları: A — SLAAC, O — digər məlumat (DNS) DHCPv6-dan, M — ünvan da DHCPv6-dan. Windows default olaraq təsadüfi ID və temporary ünvanlar istifadə edir.",
    [
        S("EUI-64 hesablanması",
          "MAC 00-1A-2B-3C-4D-25 → 1) ortadan ikiyə böl və FFFE əlavə et: 001A2B FFFE 3C4D25; 2) birinci baytın 7-ci bitini (U/L) çevir: 00 → 02; 3) nəticə: 021a:2bff:fe3c:4d25; 4) prefiks + ID: 2001:db8:acad:10:21a:2bff:fe3c:4d25.\n"
          "Problem: EUI-64 MAC-ı ünvanın içində göstərir — cihaz şəbəkələr arası izlənə bilər. Ona görə privacy extensions (RFC 8981) temporary ünvanlar və stable-privacy (RFC 7217) ID-lər yaradılıb.",
          "SLAAC — yeni məhəlləyə köçəndə küçə adını (prefiks) lövhədən oxuyub ev nömrəsini (interfeys ID) özün yazmaqdır.",
          table=[["Addım", "Nəticə"], ["MAC", "00:1a:2b:3c:4d:25"], ["FFFE əlavə", "00:1a:2b:ff:fe:3c:4d:25"], ["U/L bit (00→02)", "02:1a:2b:ff:fe:3c:4d:25"], ["Interfeys ID", "021a:2bff:fe3c:4d25 → 21a:2bff:fe3c:4d25"]]),
        S("SLAAC, stateless və stateful DHCPv6",
          "• SLAAC (A=1, M=0, O=0): ünvan RA-dan; DNS RA-nın RDNSS seçimindən (RFC 8106).\n"
          "• Stateless DHCPv6 (A=1, O=1): ünvan SLAAC ilə, DNS və domen DHCPv6-dan.\n"
          "• Stateful DHCPv6 (M=1): ünvan da DHCPv6 serverdən (IPv4 DHCP-yə ən yaxın model, audit üçün rahat).\n"
          "DHCPv6 mesajları: Solicit → Advertise → Request → Reply (UDP 546 client / 547 server, multicast ff02::1:2). Default gateway DHCPv6-dan gəlmir — həmişə RA-dan!\n"
          "DAD (Duplicate Address Detection): host ünvanı istifadə etməzdən əvvəl mənbəsi :: olan NS göndərir; cavab gəlsə, ünvan təkrardır.",
          code="R1(config)# interface g0/0.10\nR1(config-subif)# ipv6 nd other-config-flag        ! O=1 — DNS DHCPv6-dan\nR1(config-subif)# ipv6 dhcp server LAN10-POOL\nR1(config)# ipv6 dhcp pool LAN10-POOL\nR1(config-dhcpv6)# dns-server 2001:db8:acad:20::53\nR1(config-dhcpv6)# domain-name netlab.local",
          note="Packet Tracer SLAAC, stateless və stateful DHCPv6-nı dəstəkləyir: PC → IP Configuration → IPv6 → Automatic seçin və nəticəni ipv6config ilə yoxlayın.", kind="pt"),
    ],
    [
        Q("q1", "MAC 00:50:56:9a:77:11 üçün EUI-64 interfeys ID-si?", ["250:56ff:fe9a:7711", "50:56ff:fe9a:7711", "250:569a:7711:fffe", "0050:56ff:fe9a:7711"], 0, "FFFE ortaya, 00 → 02."),
        Q("q2", "Default gateway IPv6 host-a necə gəlir?", ["DHCPv6 Reply-dan", "Router Advertisement-dən", "DNS-dən", "ARP-dan"], 1, "DHCPv6 gateway vermir."),
        Q("q3", "RA-da M=1 bayrağı nə deməkdir?", ["SLAAC istifadə et", "Ünvanı stateful DHCPv6-dan al", "Router deyiləm", "DNS yoxdur"], 1, "Managed address configuration."),
        Q("q4", "DAD zamanı NS-in mənbə ünvanı nədir?", ["::1", "::", "fe80::1", "ff02::1"], 1, "Ünvan hələ təsdiqlənməyib — unspecified."),
    ],
    [PT("t17-b", "SLAAC ilə ünvan al", "ok", [
        ("do", "R1-də ipv6 unicast-routing və G0/0-da 2001:db8:acad:10::1/64 olsun."),
        ("do", "PC1 → Desktop → IP Configuration → IPv6 Configuration: Automatic."),
        ("cmd", "PC1 > ipv6config"), ("look", "IPv6 ünvanı 2001:DB8:ACAD:10:: ilə başlayır, interfeys ID-si MAC-dan (EUI-64); gateway FE80::1."),
        ("cmd", "PC1 > ping 2001:db8:acad:10::1"),
    ], "PC prefiksi RA-dan aldı, ID-ni özü yaratdı; gateway link-local ünvandır.")],
)

NDP = L(
    "ndp", "NDP: ARP-ın IPv6 əvəzi (ICMPv6 133–137)",
    "Neighbor Discovery ICMPv6 ilə işləyir: RS (133) — \"router varmı?\", RA (134) — \"mən router-əm, prefiks budur\", NS (135) — \"bu IPv6 kimindir?\" (ARP request), NA (136) — \"mənimdir, MAC budur\", Redirect (137).",
    [
        S("Mesajlar",
          "NS hədəfin solicited-node multicast ünvanına (ff02::1:ff + son 24 bit) göndərilir — broadcast əvəzinə yalnız uyğun host-lar emal edir. NA cavabı MAC-ı verir və neighbor cache-ə (show ipv6 neighbors, netsh interface ipv6 show neighbors) yazılır. ICMPv6 IPv6 üçün vacibdir — firewall-da tam bloklanarsa, NDP və Path MTU Discovery pozulur.",
          table=[["Tip", "Ad", "Kimdən → kimə", "IPv4 analoqu"], ["133", "Router Solicitation", "Host → ff02::2", "—"], ["134", "Router Advertisement", "Router → ff02::1 (və ya host)", "DHCP gateway / ICMP router discovery"],
                 ["135", "Neighbor Solicitation", "Host → ff02::1:ffXX:XXXX", "ARP request"], ["136", "Neighbor Advertisement", "Hədəf → sorğu göndərən", "ARP reply"], ["137", "Redirect", "Router → host", "ICMP redirect"]],
          code="R1# show ipv6 neighbors\nIPv6 Address                              Age Link-layer Addr State Interface\nFE80::21A:2BFF:FE3C:4D25                    0 001a.2b3c.4d25  REACH Gi0/0.10\nFE80::250:56FF:FE9A:7711                    1 0050.569a.7711  REACH Gi0/0.10"),
        S("Wireshark filtrləri",
          "icmpv6 — bütün ICMPv6; icmpv6.type == 134 — RA; icmpv6.type == 135/136 — NS/NA; dhcpv6 — DHCPv6. Bu modulun capture-ında legitim RA (fe80::1), saxta RA (fe80::250:56ff:fe9a:7711) və saxta DHCPv6 cavabı var.",
          note="SOC: IPv4-də ARP spoofing-in IPv6 analoqu NA spoofing-dir; RA spoofing isə bütün seqmentin default gateway-ini dəyişə bilər — daha güclüdür.", kind="soc"),
    ],
    [
        Q("q1", "IPv6-da ARP-ın funksiyasını hansı mesaj cütü yerinə yetirir?", ["RS/RA", "NS/NA", "Solicit/Reply", "Echo/Reply"], 1, "Neighbor Solicitation / Advertisement."),
        Q("q2", "Router Advertisement ICMPv6 tipi?", ["133", "134", "135", "136"], 1, "133 RS, 134 RA, 135 NS, 136 NA, 137 Redirect."),
        Q("q3", "Firewall-da bütün ICMPv6-nı bloklamaq niyə səhvdir?", ["Daha yavaş olur", "NDP və Path MTU Discovery pozulur, IPv6 işləmir", "DNS işləmir", "Heç nə olmur"], 1, "RFC 4890 — hansı ICMPv6 tiplərinin buraxılmalı olduğunu göstərir."),
    ],
)

DUAL = L(
    "dual-stack", "Dual-stack, keçid mexanizmləri və troubleshooting",
    "Dual-stack — cihaz eyni vaxtda IPv4 və IPv6 işlədir; ən geniş yayılmış keçid modelidir. Tunnel-lər (6in4, 6to4, Teredo) IPv6-nı IPv4 içində daşıyır; NAT64/DNS64 yalnız IPv6 olan şəbəkədən IPv4 serverlərə çıxış verir. Happy Eyeballs — client hər ikisini sınayıb sürətlini seçir.",
    [
        S("Dual-stack və prioritet",
          "DNS-də həm A (IPv4), həm AAAA (IPv6) qeydi varsa, müasir OS-lər IPv6-ya üstünlük verir (RFC 6724). Nəticə: şəbəkədə IPv6 \"rəsmi olaraq\" istifadə olunmasa belə, Windows/macOS/Linux link-local ünvanlarla və RA gəldikdə GUA ilə IPv6 danışır.\n"
          "Router: ipv6 unicast-routing + hər interfeysə ipv6 address; marşrutlar: ipv6 route ::/0 <next-hop>, OSPFv3 (ipv6 ospf 1 area 0).",
          code="R1# show ipv6 route\nS   ::/0 [1/0]\n     via 2001:DB8:FFFF::1\nC   2001:DB8:ACAD:10::/64 [0/0]\n     via GigabitEthernet0/0.10, directly connected\nL   2001:DB8:ACAD:10::1/128 [0/0]\n     via GigabitEthernet0/0.10, receive"),
        S("Troubleshooting",
          "1) Interfeys up və link-local varmı? (show ipv6 interface brief, ipconfig). 2) ipv6 unicast-routing yazılıbmı? (yoxdursa router RA göndərmir və marşrutlaşdırmır). 3) Host GUA alıbmı — RA gəlirmi (Wireshark icmpv6.type==134)? 4) Gateway fe80::... düzgün router-dirmi? 5) ping/tracert -6; 6) Firewall ICMPv6-nı bloklayırmı? 7) DNS AAAA cavabı verirmi?\n"
          "Tipik səhvlər: prefiks /64 əvəzinə /48 və ya /120 (SLAAC işləmir); link-local-u ping edərkən zone ID-ni (%12) unutmaq; IPv4 firewall qaydalarını IPv6-ya köçürməmək.",
          note="Packet Tracer-də dual-stack tam mümkündür: PC-də həm IPv4, həm IPv6 konfiqurasiya edib ping və ping -6 ilə yoxlayın (PT-də IPv6 ping sadəcə ping <IPv6>).", kind="pt"),
    ],
    [
        Q("q1", "Dual-stack nə deməkdir?", ["Yalnız IPv6", "Cihaz eyni vaxtda IPv4 və IPv6 işlədir", "İki router", "İki VLAN"], 1, "Ən geniş yayılmış keçid modeli."),
        Q("q2", "Router RA göndərmir və IPv6 paketlərini ötürmür. Hansı əmr unudulub?", ["ip routing", "ipv6 unicast-routing", "ipv6 enable", "no shutdown"], 1, "Bu əmr olmadan router IPv6 router kimi işləmir."),
        Q("q3", "Teredo/6to4 tunelləri SOC üçün niyə maraqlıdır?", ["Sürəti artırır", "IPv6 trafikini IPv4 içində gizlədib IPv4 filtrlərindən yayına bilər", "DNS-i sürətləndirir", "Heç vaxt istifadə olunmur"], 1, "Tunel protokollarını (IP proto 41, UDP 3544) monitorinq edin və lazım deyilsə bloklayın."),
    ],
    [PT("t17-c", "Dual-stack və IPv6 static route", "ok", [
        ("do", "İki router (R1, R2), aralarında 2001:db8:ffff::/64; hər router-in LAN-ında IPv6 /64 və IPv4."),
        ("cmd", "R1(config)# ipv6 route 2001:db8:acad:50::/64 2001:db8:ffff::2"), ("cmd", "R2(config)# ipv6 route ::/0 2001:db8:ffff::1"),
        ("cmd", "R1# show ipv6 route"), ("cmd", "PC1 > ping 2001:db8:acad:50::10"), ("cmd", "PC1 > tracert 2001:db8:acad:50::10"),
    ], "IPv4 və IPv6 ping-ləri paralel işləyir; show ipv6 route-da S qeydi.")],
)

SECURITY = L(
    "ipv6-security", "IPv6 təhlükəsizliyi: RA spoofing, saxta DHCPv6 və monitorinq",
    "Ən təhlükəli IPv6 hücumları lokal seqmentdədir: saxta RA ilə özünü gateway etmək, saxta DHCPv6 ilə özünü DNS server etmək (\"IPv4 şəbəkəsi\" olsa belə Windows IPv6 soruşur), NA spoofing. Müdafiə: RA Guard, DHCPv6 Guard, ND inspection, IPv6 firewall qaydaları və IPv6-nı da əhatə edən monitorinq.",
    [
        S("Hücumlar",
          "• RA spoofing: hücumçu ff02::1-ə RA göndərir (router lifetime > 0, bəlkə yeni prefiks) — host-lar onu default gateway kimi əlavə edir; trafik ondan keçir (MITM) və ya itir (DoS). Bir host-dan RA flood — CPU yüklənməsi.\n"
          "• Rogue DHCPv6 / DNS takeover: Windows hər açılışda DHCPv6 Solicit göndərir. Şəbəkədə legitim DHCPv6 yoxdursa, hücumçu cavab verib özünü IPv6 DNS server edir; Windows IPv6 DNS-ə üstünlük verir → daxili adlar (wpad, intranet) hücumçuya həll olunur → proxy autentifikasiyası ilə NTLM hash-lər ələ keçirilir və ya relay edilir.\n"
          "• NA spoofing — ARP spoofing-in IPv6 analoqu.\n"
          "• Kor nöqtə: firewall/IDS qaydaları yalnız IPv4 üçün yazılıb, loglarda IPv6 ünvanları yoxdur, SIEM IPv6-nı parse etmir.",
          "Kimsə bütün mərtəbəyə \"Mən yeni qəbul masasıyam, bütün məktubları mənə verin\" elanı asır — və heç kim yoxlamır."),
        S("Müdafiə və aşkarlama",
          "• RA Guard (switch): RA yalnız router portlarından qəbul edilir — ipv6 nd raguard policy HOST → device-role host; portlara tətbiq.\n"
          "• DHCPv6 Guard: DHCPv6 cavabları yalnız etibarlı portlardan (DHCP snooping-in IPv6 analoqu).\n"
          "• IPv6 lazım deyilsə belə \"söndürmək\" əvəzinə idarə etmək: legitim RA və DHCPv6, RA Guard; və ya switch səviyyəsində IPv6 RA/DHCPv6-nı bloklamaq. Host-larda IPv6-nı söndürmək Microsoft tərəfindən tövsiyə edilmir.\n"
          "• WPAD-ı söndürmək/DNS-də qeyd etmək, NTLM məhdudiyyətləri, SMB/LDAP signing.\n"
          "• Aşkarlama: switch logları (RA Guard drop), Zeek/IDS: gözlənilməz mənbədən ICMPv6 type 134, DHCPv6 Advertise/Reply qeyri-server MAC-dan, NDP cədvəlində yeni router; host-larda ikinci IPv6 gateway/DNS.",
          code="SW1(config)# ipv6 nd raguard policy HOST-PORTS\nSW1(config-nd-raguard)# device-role host\nSW1(config)# interface range fa0/1 - 24\nSW1(config-if-range)# ipv6 nd raguard attach-policy HOST-PORTS\nSW1(config)# ipv6 dhcp guard policy CLIENTS\nSW1(config-dhcp-guard)# device-role client",
          note="Lab PC-də ipconfig /all-a baxın: IPv6 gateway və DNS siyahısında fe80::250:56ff:fe9a:7711 var — bu, R1 (fe80::1) deyil. Capture və R1-in show ipv6 neighbors çıxışı ilə həmin cihazın MAC-ını tapacaqsınız.", kind="soc"),
    ],
    [
        Q("q1", "Saxta RA-ya qarşı switch funksiyası?", ["Port security", "RA Guard", "DHCP snooping (IPv4)", "STP BPDU Guard"], 1, "RA yalnız router portlarından."),
        Q("q2", "Şəbəkədə \"IPv6 istifadə etmirik\". Niyə yenə də IPv6 hücumu mümkündür?", ["Mümkün deyil", "Host-lar default olaraq IPv6 aktivdir, link-local ilə danışır və RA/DHCPv6 cavablarını qəbul edir", "Router IPv6-nı məcbur edir", "Yalnız Linux-da"], 1, "IPv6 \"söndürülmüş\" deyil, sadəcə idarə olunmur."),
        Q("q3", "Rogue DHCPv6 DNS takeover-in tipik nəticəsi?", ["Disk dolur", "Daxili adlar (wpad) hücumçuya həll olunur, NTLM etimadnamələri ələ keçirilir", "VLAN dəyişir", "Wi-Fi kəsilir"], 1, "Ona görə WPAD söndürülür və NTLM məhdudlaşdırılır."),
    ],
)

LESSONS = (WHY, TYPES, SLAAC, NDP, DUAL, SECURITY)

FAQ = (
    ("IPv6 ünvanını necə qısaltmaq olar?", "Hər qrupda öndəki sıfırları atın; ardıcıl sıfır qrupları bir dəfə :: ilə əvəz edin. 2001:0db8:0000:0000:0000:0000:0000:0001 → 2001:db8::1."),
    ("Niyə IPv6-da hər LAN /64-dür?", "SLAAC interfeys ID-si üçün 64 bit tələb edir. /64-dən kiçik prefiksdə SLAAC işləmir. Point-to-point linklərdə /127, loopback-də /128 istifadə olunur."),
    ("IPv6-da NAT lazımdırmı?", "Adətən yox — ünvan çatışmazlığı yoxdur. Təhlükəsizliyi NAT yox, stateful firewall verir (\"daxildən başlayan bağlantılara icazə, xaricdən gələnləri blokla\")."),
    ("Link-local ünvanı ping edəndə niyə %12 lazımdır?", "fe80::/10 hər interfeysdə eynidir; OS hansı interfeysdən göndərəcəyini bilməlidir: ping fe80::1%12 (Windows interfeys indeksi) və ya ping fe80::1%eth0 (Linux)."),
    ("Wireshark-da IPv6 trafikini necə tapım?", "ipv6, icmpv6, icmpv6.type == 134 (RA), dhcpv6, ipv6.addr == 2001:db8::1. Tunelləri tapmaq üçün ip.proto == 41 (6in4) və udp.port == 3544 (Teredo)."),
    ("Host-larda IPv6-nı söndürmək lazımdırmı?", "Microsoft Windows-da IPv6-nı tam söndürməyi dəstəkləmir (bəzi komponentlər asılıdır). Daha düzgünü şəbəkədə IPv6-nı idarə etməkdir: legitim RA/DHCPv6, RA Guard, DHCPv6 Guard, IPv6 firewall qaydaları və monitorinq."),
    ("Ən çox edilən səhvlər hansılardır?", "İki dəfə :: yazmaq; LAN-da /64-dən fərqli prefiks; ipv6 unicast-routing-i unutmaq; DHCPv6-dan gateway gözləmək; bütün ICMPv6-nı bloklamaq; firewall/IDS qaydalarını yalnız IPv4 üçün yazmaq."),
)

CAPTURE = (
    P(1, "0.000", "fe80::21a:2bff:fe3c:4d25", "ff02::2", "ICMPv6", 70, "Router Solicitation from 00:1a:2b:3c:4d:25",
      ("Ethernet II", ("Source: 00:1a:2b:3c:4d:25", "Destination: 33:33:00:00:00:02")), ("IPv6", ("Source: fe80::21a:2bff:fe3c:4d25", "Destination: ff02::2", "Hop Limit: 255")),
      ("ICMPv6", ("Type: Router Solicitation (133)",))),
    P(2, "0.012", "fe80::1", "ff02::1", "ICMPv6", 118, "Router Advertisement from 00:d0:bc:11:00:10 — prefix 2001:db8:acad:10::/64",
      ("Ethernet II", ("Source: 00:d0:bc:11:00:10", "Destination: 33:33:00:00:00:01")), ("IPv6", ("Source: fe80::1", "Destination: ff02::1", "Hop Limit: 255")),
      ("ICMPv6", ("Type: Router Advertisement (134)", "Flags: M=0, O=0", "Router lifetime (s): 1800", "Prefix: 2001:db8:acad:10::/64 (A=1, L=1)", "Source link-layer address: 00:d0:bc:11:00:10"))),
    P(3, "0.410", "::", "ff02::1:ff3c:4d25", "ICMPv6", 86, "Neighbor Solicitation for 2001:db8:acad:10:21a:2bff:fe3c:4d25 (DAD)",
      ("IPv6", ("Source: ::", "Destination: ff02::1:ff3c:4d25")), ("ICMPv6", ("Type: Neighbor Solicitation (135)", "Target Address: 2001:db8:acad:10:21a:2bff:fe3c:4d25"))),
    P(4, "2.100", "2001:db8:acad:10:21a:2bff:fe3c:4d25", "ff02::1:ff00:1", "ICMPv6", 86, "Neighbor Solicitation for 2001:db8:acad:10::1",
      ("IPv6", ("Source: 2001:db8:acad:10:21a:2bff:fe3c:4d25", "Destination: ff02::1:ff00:1")), ("ICMPv6", ("Type: Neighbor Solicitation (135)", "Target Address: 2001:db8:acad:10::1"))),
    P(5, "2.101", "2001:db8:acad:10::1", "2001:db8:acad:10:21a:2bff:fe3c:4d25", "ICMPv6", 86, "Neighbor Advertisement 2001:db8:acad:10::1 (rtr, sol) is at 00:d0:bc:11:00:10",
      ("ICMPv6", ("Type: Neighbor Advertisement (136)", "Flags: Router, Solicited, Override", "Target link-layer address: 00:d0:bc:11:00:10"))),
    P(6, "301.550", "fe80::250:56ff:fe9a:7711", "ff02::1", "ICMPv6", 110, "Router Advertisement from 00:50:56:9a:77:11 — Router lifetime 9000, prefix-siz",
      ("Ethernet II", ("Source: 00:50:56:9a:77:11", "Destination: 33:33:00:00:00:01")), ("IPv6", ("Source: fe80::250:56ff:fe9a:7711", "Destination: ff02::1", "Hop Limit: 255")),
      ("ICMPv6", ("Type: Router Advertisement (134)", "Flags: M=0, O=1", "Cur hop limit: 64", "Router lifetime (s): 9000", "Default router preference: High", "Recursive DNS Server: fe80::250:56ff:fe9a:7711"))),
    P(7, "305.020", "fe80::21a:2bff:fe3c:4d25", "ff02::1:2", "DHCPv6", 118, "Information-request XID: 0x6c1d2e",
      ("UDP", ("Source port: 546", "Destination port: 547")), ("DHCPv6", ("Message type: Information-request (11)", "Client Identifier: 00:01:00:01:2e:3a:11:90:00:1a:2b:3c:4d:25", "Option Request: DNS recursive name server, Domain Search List"))),
    P(8, "305.021", "fe80::250:56ff:fe9a:7711", "fe80::21a:2bff:fe3c:4d25", "DHCPv6", 134, "Reply XID: 0x6c1d2e — DNS fe80::250:56ff:fe9a:7711",
      ("Ethernet II", ("Source: 00:50:56:9a:77:11",)), ("UDP", ("Source port: 547", "Destination port: 546")),
      ("DHCPv6", ("Message type: Reply (7)", "Server Identifier: 00:01:00:01:2f:00:aa:01:00:50:56:9a:77:11", "DNS recursive name server: fe80::250:56ff:fe9a:7711", "Domain Search List: netlab.local"))),
    P(9, "310.400", "fe80::21a:2bff:fe3c:4d25", "fe80::250:56ff:fe9a:7711", "DNS", 92, "Standard query 0x4f10 A wpad.netlab.local",
      ("UDP", ("Source port: 61022", "Destination port: 53")), ("DNS", ("Query: wpad.netlab.local type A",))),
    P(10, "310.402", "fe80::250:56ff:fe9a:7711", "fe80::21a:2bff:fe3c:4d25", "DNS", 108, "Standard query response 0x4f10 A wpad.netlab.local A 192.168.10.88",
      ("DNS", ("Query: wpad.netlab.local", "Answer: wpad.netlab.local A 192.168.10.88"))),
)

LAB = (
    T("i1", "terminal", "PC-ANALYST-də ipconfig: Link-local IPv6 ünvanı nədir? (zone ID-siz)", "fe80::21a:2bff:fe3c:4d25 — MAC 00-1A-2B-3C-4D-25-dən EUI-64; %12 interfeys indeksidir.",
      accept=("fe80::21a:2bff:fe3c:4d25", "fe80::21a:2bff:fe3c:4d25%12"), hint="Terminal: ipconfig"),
    T("i2", "terminal", "ipconfig: PC-nin IPv6 default gateway-ləri arasında R1 (fe80::1) olmayan hansıdır?", "fe80::250:56ff:fe9a:7711 — PC ondan da RA alıb və onu gateway kimi əlavə edib. Bu, saxta router əlamətidir.",
      accept=("fe80::250:56ff:fe9a:7711", "fe80::250:56ff:fe9a:7711%12"), hint="Terminal: ipconfig → Default Gateway"),
    T("i3", "terminal", "ipconfig /all: DNS Servers siyahısında 192.168.10.53-dən başqa hansı ünvan var?", "fe80::250:56ff:fe9a:7711 — eyni cihaz DHCPv6 ilə özünü IPv6 DNS server edib; Windows IPv6 DNS-ə üstünlük verir.",
      accept=("fe80::250:56ff:fe9a:7711", "fe80::250:56ff:fe9a:7711%12"), hint="Terminal: ipconfig /all"),
    T("i4", "cli", "R1-də show ipv6 interface brief: serverlər şəbəkəsinə (GigabitEthernet0/1) baxan GUA ünvanı?", "2001:DB8:ACAD:20::1 — və hər interfeysdə FE80::1 link-local.",
      accept=("2001:db8:acad:20::1",), hint="Cisco CLI (R1): show ipv6 interface brief"),
    T("i5", "cli", "show ipv6 route: IPv6 default route hansı next-hop-a gedir?", "S ::/0 [1/0] via 2001:DB8:FFFF::1 — provayder.", accept=("2001:db8:ffff::1",), hint="show ipv6 route"),
    T("i6", "cli", "show ipv6 neighbors: fe80::250:56ff:fe9a:7711-in MAC ünvanı və interfeysi? (MAC yazın)", "0050.569a.7711 Gi0/0.10 — USERS VLAN-ındakı bir host. OUI 00:50:56 — VMware virtual maşını.",
      accept=("0050.569a.7711", "00:50:56:9a:77:11", "00-50-56-9a-77-11"), hint="show ipv6 neighbors"),
    T("i7", "cli", "show ipv6 neighbors: PC-ANALYST (001a.2b3c.4d25) neçə fərqli IPv6 ünvanı ilə görünür?", "Üç: link-local FE80::21A:2BFF:FE3C:4D25, SLAAC GUA ...:21A:2BFF:FE3C:4D25 və temporary ...:9C4E:51D2:E8A7:3B10.",
      accept=("3", "üç"), hint="show ipv6 neighbors → Link-layer Addr"),
    T("i8", "capture", "Paket 2 (legitim RA): hansı prefiks elan olunur?", "Prefix: 2001:db8:acad:10::/64 (A=1 — SLAAC). Mənbə fe80::1, MAC 00:d0:bc:11:00:10 — R1.", accept=("2001:db8:acad:10::/64",), hint="Filtr: icmpv6"),
    T("i9", "capture", "Paket 6: saxta RA-nın hansı xüsusiyyəti host-ları onu seçməyə vadar edir?", "Router lifetime 9000 və Default router preference: High — host-lar onu üstün gateway kimi seçir; O=1 ilə DNS üçün DHCPv6-ya yönləndirir; RDNSS özünü göstərir.",
      options=("Prefiks elan edir", "Router preference High və uzun lifetime, RDNSS özü", "Hop limit 255", "Mənbə ünvanı ::"), correct=1, hint="Paket 6 → ICMPv6"),
    T("i10", "capture", "Paket 8: DHCPv6 cavabı hansı DNS server ünvanını verir?", "DNS recursive name server: fe80::250:56ff:fe9a:7711 — saxta server özünü DNS edir.", accept=("fe80::250:56ff:fe9a:7711",), hint="Filtr: dhcpv6"),
    T("i11", "capture", "Paket 10: wpad.netlab.local hansı IPv4-ə həll olunur?", "192.168.10.88 — hücumçunun WPAD/proxy serveri; brauzerlər proxy autentifikasiyası üçün NTLM göndərəcək.", accept=("192.168.10.88",), hint="Filtr: dns"),
    T("i12", "capture", "Paket 3-də mənbə ünvanının :: olması nə deməkdir?", "DAD — host ünvanı istifadə etməzdən əvvəl təkrar olub-olmadığını yoxlayır; ünvan hələ təsdiqlənməyib.",
      options=("Xəta", "DAD (Duplicate Address Detection)", "Hücum", "Multicast qeydiyyatı"), correct=1),
    T("i13", "evidence", "Bu ünvanın düzgün qısa yazılışı nədir?", "Öndəki sıfırlar atılır, ən uzun sıfır qrupu bir dəfə :: ilə əvəz olunur.", accept=("2001:db8:0:1::1",),
      evidence="2001:0db8:0000:0001:0000:0000:0000:0001"),
    T("i14", "evidence", "MAC 00:50:56:9a:77:11 üçün EUI-64 interfeys ID-si (qısa yazılış)?", "00:50:56 | ff:fe | 9a:77:11 → 00 → 02 (U/L bit) → 0250:56ff:fe9a:7711 → 250:56ff:fe9a:7711. Elə saxta RA-nın link-local ünvanının ID-si.",
      accept=("250:56ff:fe9a:7711", "0250:56ff:fe9a:7711"), evidence="MAC: 00:50:56:9a:77:11\nAddım 1: ortaya ff:fe\nAddım 2: birinci baytın 7-ci bitini çevir"),
    T("i15", "evidence", "Hansı ünvan link-local, hansı GUA, hansı ULA? Düzgün sıralamanı seçin: A) fd00:10::5  B) fe80::5  C) 2001:db8:10::5",
      "fd00::/8 — ULA, fe80::/10 — link-local, 2000::/3 — GUA (2001:db8 sənədləşdirmə hissəsidir).",
      options=("A GUA, B ULA, C link-local", "A ULA, B link-local, C GUA", "A link-local, B GUA, C ULA", "Hamısı GUA"), correct=1, evidence="A) fd00:10::5\nB) fe80::5\nC) 2001:db8:10::5"),
)

SOC = Soc(
    "\"Bizdə IPv6 yoxdur\" — amma etimadnamələr IPv6 ilə oğurlanıb",
    "Səhər identity komandası bildirir: gecə bir neçə istifadəçi hesabı ilə qeyri-adi host-dan LDAP/SMB girişləri olub. Şəbəkə komandası \"IPv6 istifadə etmirik\" deyir. Sübutlara baxın.",
    (
        ("Zeek dhcpv6 / icmpv6 (sintetik)",
         "08:01–08:40  fe80::250:56ff:fe9a:7711 (00:50:56:9a:77:11) → 41 host: DHCPv6 Reply, DNS = fe80::250:56ff:fe9a:7711\n08:01 ICMPv6 RA from 00:50:56:9a:77:11 router_lifetime=9000 pref=high\nLegitim DHCPv6 server: yoxdur; legitim RA: fe80::1 (R1)"),
        ("DNS və proxy (sintetik)",
         "Hücumçu DNS cavabları: wpad.netlab.local A 192.168.10.88 (41 host)\n192.168.10.88:80 HTTP 407 Proxy-Authenticate: NTLM → 41 host NTLM auth göndərib\n"
         "Legitim DNS (192.168.10.53) logu: wpad.netlab.local NXDOMAIN — qeyd yoxdur"),
        ("Windows / AD (sintetik)",
         "08:22 4624 LogonType 3 NTLM Account=r.aliyev Source=192.168.10.88 → FS01 (SMB)\n08:25 4624 NTLM Account=f.mammadova Source=192.168.10.88 → DC01 (LDAP)\n08:26 LDAP: f.mammadova → yeni kompüter hesabı yaratmaq cəhdi (rədd edildi — LDAP signing tələb olunur)"),
        ("DHCP/asset (sintetik)", "192.168.10.88 ↔ 00:50:56:9a:77:11 hostname \"test-vm\" — SW1 Fa0/14 (OTAQ-9), qeydiyyatda yoxdur\nSW1: RA Guard və DHCPv6 Guard konfiqurasiya edilməyib"),
    ),
    (
        T("q1", "evidence", "Saxta IPv6 router/DNS cihazının MAC ünvanı?", "00:50:56:9a:77:11 (VMware VM, IPv4 192.168.10.88).", accept=("00:50:56:9a:77:11", "0050.569a.7711", "00-50-56-9a-77-11")),
        T("q2", "evidence", "Hücum zəncirini düzgün təsvir edən hansıdır?", "Rogue RA + DHCPv6 → IPv6 DNS takeover → WPAD 192.168.10.88 → proxy NTLM auth → relay to SMB/LDAP.",
          options=("ARP spoofing → HTTPS downgrade", "Rogue DHCPv6/RA ilə IPv6 DNS takeover → WPAD → NTLM etimadnamələrinin ələ keçirilməsi və relay", "Phishing məktubu", "RDP brute force"), correct=1),
        T("q3", "evidence", "Niyə \"IPv6 istifadə etmirik\" müdafiə deyil?", "Windows default olaraq IPv6 aktivdir, DHCPv6 Solicit göndərir və IPv6 DNS-ə üstünlük verir; şəbəkədə idarə olunmayan IPv6 hücumçuya boş meydan verir.",
          options=("Çünki router IPv6 göndərir", "Host-larda IPv6 default aktivdir və cavabsız DHCPv6/RA-ları hücumçu doldurur", "Çünki DNS IPv6-dır", "Fərq etmir"), correct=1),
        T("q4", "evidence", "Hansı hesablar risk altındadır və relay uğurlu olubmu?", "41 host-un istifadəçiləri NTLM göndərib; r.aliyev SMB və f.mammadova LDAP ilə relay edilib; LDAP-da kompüter hesabı yaratmaq LDAP signing sayəsində rədd edilib.",
          options=("Heç biri", "41 host-un istifadəçiləri; r.aliyev (SMB) və f.mammadova (LDAP) relay olunub, LDAP dəyişikliyi signing sayəsində rədd edilib", "Yalnız admin", "Yalnız test-vm"), correct=1),
        T("q5", "evidence", "Düzgün addımlar?", "Mənbəni təcrid et, RA/DHCPv6 Guard, WPAD söndür/qeyd yarat, SMB signing və NTLM məhdudiyyəti, hesabları sıfırla, relay təsirini yoxla.",
          options=("Bütün host-larda IPv6-nı reyestrdən söndürmək və bitirmək",
                   "Fa0/14-ü bağlamaq və test-vm-i təcrid etmək; SW1-də RA Guard və DHCPv6 Guard tətbiq etmək; WPAD üçün DNS-də blok qeydi/GPO ilə avtomatik proxy aşkarlamanı söndürmək; SMB signing-i hər yerdə tələb etmək və NTLM-i məhdudlaşdırmaq; 41 host-un istifadəçilərinin parollarını sıfırlamaq, r.aliyev və f.mammadova sessiyalarını ləğv edib FS01/DC01-də edilənləri araşdırmaq; SIEM-də ICMPv6 RA və DHCPv6 qaydaları əlavə etmək; eskalasiya",
                   "Yalnız 192.168.10.88-i firewall-da bloklamaq", "DNS serveri yenidən başlatmaq"), correct=1),
    ),
    "Hücum zəncirini, niyə uğurlu olduğunu (idarə olunmayan IPv6), təsirə məruz qalan hesabları və təcili + uzunmüddətli tədbirləri yazın.",
    "08:01 SW1 Fa0/14-ə qoşulmuş qeydiyyatsız \"test-vm\" (MAC 00:50:56:9a:77:11, 192.168.10.88) yüksək prioritetli saxta RA (O=1, RDNSS özü) göndərdi və legitim DHCPv6 server olmadığı üçün 41 host-un DHCPv6 sorğusuna cavab verib özünü IPv6 DNS etdi. Windows IPv6 DNS-ə üstünlük verdiyi üçün wpad.netlab.local 192.168.10.88-ə həll olundu, brauzerlər proxy-yə NTLM ilə autentifikasiya etdi. "
    "Hücumçu r.aliyev-in NTLM-ini FS01-ə (SMB) və f.mammadova-nınkını DC01-ə (LDAP) relay etdi; LDAP-da kompüter hesabı yaratmaq LDAP signing sayəsində rədd edildi.\n"
    "Səbəb: host-larda IPv6 default aktivdir, şəbəkədə isə IPv6 idarə olunmur — RA Guard/DHCPv6 Guard yoxdur, WPAD qeydiyyatsızdır, SMB signing hər yerdə tələb olunmur.\n"
    "Addımlar: 1) Fa0/14-ü bağlamaq, test-vm-i təcrid edib sübutları toplamaq; 2) RA Guard (device-role host) və DHCPv6 Guard bütün istifadəçi portlarında; 3) WPAD-ı DNS blok qeydi və GPO ilə söndürmək; 4) SMB signing tələbi, NTLM-in məhdudlaşdırılması, LDAP signing/channel binding-in saxlanması; "
    "5) 41 host-un istifadəçilərinin parollarını sıfırlamaq, relay olunan hesabların FS01/DC01-də fəaliyyətini araşdırmaq; 6) SIEM-ə gözlənilməz RA/DHCPv6 aşkarlama qaydaları; 7) eskalasiya.",
    ("Mənbə: test-vm 00:50:56:9a:77:11 / 192.168.10.88", "Zəncir: rogue RA + DHCPv6 → DNS → WPAD → NTLM relay", "Səbəb: idarə olunmayan IPv6, RA/DHCPv6 Guard yox", "Təcrid, Guard-lar, WPAD off, SMB signing, parol sıfırlama"),
)

MODULE = TrackModule(
    key="ipv6", num=17, category="enterprise", title="IPv6 & IPv6 Security", title_az="IPv6 və IPv6 təhlükəsizliyi", icon="6️⃣",
    summary="IPv6 ünvan yazılışı və növləri, EUI-64, SLAAC, stateless/stateful DHCPv6, NDP (RS/RA/NS/NA), router konfiqurasiyası, dual-stack və tunellər, troubleshooting, "
            "RA spoofing, rogue DHCPv6 DNS takeover, RA Guard/DHCPv6 Guard və IPv6 trafikinin SOC monitorinqi.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=CAPTURE, cli="r1",
    real_tools=(("Windows CMD", "ipconfig /all  |  netsh interface ipv6 show neighbors", "IPv6 ünvanları, gateway, DNS və neighbor cache"), ("Cisco CLI", "show ipv6 interface brief  |  show ipv6 route  |  show ipv6 neighbors", "Router-in IPv6 vəziyyəti"),
                ("Wireshark", "icmpv6.type == 134  |  dhcpv6  |  ipv6.addr == fe80::1", "RA, DHCPv6 və konkret ünvan"), ("Linux", "ip -6 addr  |  ip -6 route  |  ip -6 neigh", "Linux host-da IPv6")),
    soc=SOC, platform=(("Learning: SIEM", "/learning/topics/siem"),),
)

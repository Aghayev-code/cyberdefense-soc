"""Module 19: Network Security (new material: defence in depth and segmentation, firewalls (stateless, stateful, NGFW), rule order and
implicit deny, Cisco standard/extended ACLs and wildcard masks, DMZ design, IDS/IPS and rule anatomy, IPsec and SSL VPN, split tunnelling
and MFA, proxy/SWG, NAC/802.1X, ZTNA and what each control logs for the SOC). The lab router R1 answers the ACL tasks. All data is
synthetic; 203.0.113.0/24 and 198.51.100.0/24 are documentation ranges."""
from __future__ import annotations

from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.model import P
from app.training.networking.track import Soc, TrackModule

DEPTH = L(
    "defense-in-depth", "Dərin müdafiə və seqmentasiya",
    "Tək bir \"divar\" kifayət etmir. Dərin müdafiə (defence in depth) — hücumçunun hər mərhələdə yeni bir maneə ilə qarşılaşmasıdır: perimetr firewall, seqmentlər arası ACL, IDS/IPS, proxy, NAC, endpoint qoruması, MFA, loglama.",
    [
        S("Qatlar və zonalar",
          "Şəbəkə etibar səviyyəsinə görə zonalara bölünür: Internet (etibarsız) → DMZ (ictimai xidmətlər) → daxili istifadəçilər → serverlər → idarəetmə (ən həssas). Zonalar arasında trafik yalnız lazım olan port və istiqamətdə icazəlidir (least privilege). Düz (flat) şəbəkədə bir kompüter ələ keçəndə hər şey əlçatan olur — ransomware-in sürətlə yayılmasının əsas səbəbi budur.",
          "Gəmi kupeləri: bir kupedə su olsa, qapılar bağlanır və gəmi batmır. Seqmentasiya şəbəkənin kupeləridir.",
          table=[["Zona", "Nümunə", "Kimə icazə?"], ["Internet", "—", "Yalnız DMZ xidmətlərinə (80/443, 25)"], ["DMZ", "Veb, mail relay, reverse proxy", "Daxilə yalnız konkret server/port"],
                 ["İstifadəçilər (VLAN 10)", "PC-lər", "Serverlərə tətbiq portları, internetə proxy ilə"], ["Qonaq (VLAN 30)", "Qonaq Wi-Fi", "Yalnız internet; daxili şəbəkəyə heç nə"],
                 ["Serverlər (192.168.20.0/24)", "AD, fayl, intranet", "İstifadəçilərdən tətbiq portları"], ["Management (10.99.0.0/24)", "SSH, SNMP, Syslog", "Yalnız admin jump host-dan"]]),
        S("Lab şəbəkəsinə baxış",
          "Əvvəlki modullarda gördüyünüz kimi, qonaq VLAN-ındakı 192.168.30.66 router-ə Telnet ilə daxil ola, OSPF qonşusu qura və SNMP sorğuları göndərə bilirdi. Səbəb: Gi0/0.30-a tətbiq olunan ACL 130 yalnız qonaq → istifadəçilər (192.168.10.0/24) trafikini bloklayır; serverlər və management şəbəkəsi açıqdır, ardınca \"permit ip any any\" gəlir.",
          note="Laboratoriyada R1-də show access-lists və show running-config | section 0.30 ilə bunu özünüz təsdiqləyəcəksiniz.", kind="soc"),
    ],
    [
        Q("q1", "Düz (flat) şəbəkənin əsas riski?", ["Sürət azalır", "Bir host ələ keçəndə bütün şəbəkə əlçatandır — lateral movement asanlaşır", "IP çatışmır", "DNS işləmir"], 1, "Seqmentasiya yayılmanı məhdudlaşdırır."),
        Q("q2", "Qonaq Wi-Fi seqmentindən hansı trafikə icazə verilməlidir?", ["Hər şeyə", "Yalnız internetə", "Serverlərə", "Management-ə"], 1, "Qonaq daxili şəbəkəni görməməlidir."),
        Q("q3", "Least privilege şəbəkədə nə deməkdir?", ["Hamıya admin", "Yalnız lazım olan mənbə/təyinat/port icazəlidir, qalanı bloklanır", "Firewall-suz", "Yalnız ICMP"], 1, "Default deny + açıq icazələr."),
    ],
)

FIREWALL = L(
    "firewall", "Firewall: stateless, stateful, NGFW və qayda sırası",
    "Firewall qaydaları yuxarıdan aşağı yoxlanılır və ilk uyğun gələn qayda tətbiq olunur (first match). Sonda gizli \"deny all\" (implicit deny) var. Stateful firewall əlaqə cədvəli saxlayır və cavab paketlərini avtomatik buraxır; NGFW əlavə olaraq tətbiqi (App-ID), istifadəçini (User-ID), URL kateqoriyasını və IPS-i görür.",
    [
        S("Növlər",
          "• Stateless (paket filtri, router ACL) — hər paketi ayrı yoxlayır; cavab trafiki üçün ayrıca qayda lazımdır.\n• Stateful — sessiya cədvəli (5-tuple + TCP vəziyyəti); \"established\" cavablar avtomatik keçir.\n"
          "• NGFW (Palo Alto, Fortinet, Check Point, Cisco FTD) — tətbiq, istifadəçi, URL, TLS inspection, IPS, sandbox.\n• WAF — veb tətbiqlərini (SQLi, XSS) qoruyur; host firewall (Windows Defender Firewall, iptables/nftables) — endpoint səviyyəsində.",
          table=[["Qayda", "Mənbə", "Təyinat", "Port", "Hərəkət"], ["1", "192.168.10.0/24", "192.168.20.80", "443", "allow"], ["2", "192.168.30.0/24", "any", "any", "deny"], ["3", "any", "203.0.113.10", "443", "allow"], ["4", "192.168.0.0/16", "any", "any", "allow"], ["—", "any", "any", "any", "deny (implicit)"]],
          code="Sual: 192.168.30.66 → 203.0.113.10:443?  Qayda 2 əvvəl uyğun gəlir → deny (qayda 3-ə çatmır).\nSual: 192.168.10.25 → 8.8.8.8:53? Qayda 4 → allow."),
        S("Ən çox edilən səhvlər və SOC",
          "• Geniş \"any-any\" qaydalar (müvəqqəti açılıb unudulub); • kölgədə qalan (shadowed) qaydalar — yuxarıdakı geniş qayda aşağıdakı dəqiq qaydanı heç vaxt işə düşməyə qoymur; • deny qaydalarında loglamanın olmaması; • istifadə olunmayan qaydalar (hit count 0) — müntəzəm audit.\n"
          "SOC üçün firewall logu: zaman, qayda adı/ID, mənbə/təyinat IP və port, NAT, hərəkət, bayt. Şübhəli: daxildən internetə qeyri-adi portlar (4444, 8443, 1337), bir mənbədən çox təyinat/port (scan), bloklanmış trafikin təkrarlanması (beaconing), DMZ-dən daxilə yeni əlaqələr.",
          note="Firewall qaydası \"allow\" olsa da, bu trafikin təhlükəsiz olduğu demək deyil — 443 portu ilə C2 trafiki də keçir. Firewall logu kontekstdir, hökm deyil.", kind="soc"),
    ],
    [
        Q("q1", "Yuxarıdakı cədvəldə 192.168.30.66 → 203.0.113.10:443 nəticəsi?", ["allow (qayda 3)", "deny (qayda 2)", "allow (qayda 4)", "implicit deny"], 1, "First match — qayda 2."),
        Q("q2", "Stateful firewall-un stateless-dən əsas fərqi?", ["Daha ucuzdur", "Sessiya cədvəli saxlayır və cavab paketlərini avtomatik tanıyır", "Yalnız ICMP", "Log yazmır"], 1, "5-tuple + vəziyyət."),
        Q("q3", "Heç bir qaydaya uyğun gəlməyən paketə nə olur?", ["Keçir", "Implicit deny ilə bloklanır", "Router-ə qayıdır", "Loglanmır və keçir"], 1, "Sonda gizli deny all."),
    ],
)

ACL = L(
    "acl", "Cisco ACL: standard, extended və wildcard mask",
    "Standard ACL (1–99, 1300–1999) yalnız mənbə IP-yə baxır — təyinata yaxın qoyulur. Extended ACL (100–199, 2000–2699) mənbə, təyinat, protokol və portlara baxır — mənbəyə yaxın qoyulur. Wildcard mask — subnet maskın tərsi: /24 → 0.0.0.255, /26 → 0.0.0.63.",
    [
        S("Sintaksis",
          "Wildcard: 0 bit — \"uyğun olmalıdır\", 1 bit — \"fərq etməz\". 255.255.255.255 − mask = wildcard. host 10.99.0.1 = 10.99.0.1 0.0.0.0; any = 0.0.0.0 255.255.255.255.\n"
          "Bir interfeys, bir istiqamət, bir protokol üçün bir ACL. Sonda implicit deny — ona görə \"permit ip any any\" yazılmasa, hər şey bloklanır. Named ACL-də sətir nömrəsi ilə ortaya əlavə etmək olar (ip access-list extended GUEST-IN → 15 deny ...).",
          code="R1(config)# ip access-list extended GUEST-IN\nR1(config-ext-nacl)# 10 deny   ip 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255\nR1(config-ext-nacl)# 20 deny   ip 192.168.30.0 0.0.0.255 10.0.0.0 0.255.255.255\n"
               "R1(config-ext-nacl)# 30 permit udp 192.168.30.0 0.0.0.255 host 192.168.10.53 eq 53\nR1(config-ext-nacl)# 40 permit ip 192.168.30.0 0.0.0.255 any\nR1(config)# interface gi0/0.30\nR1(config-subif)# ip access-group GUEST-IN in\nR1# show access-lists GUEST-IN",
          table=[["Prefiks", "Mask", "Wildcard"], ["/24", "255.255.255.0", "0.0.0.255"], ["/26", "255.255.255.192", "0.0.0.63"], ["/30", "255.255.255.252", "0.0.0.3"], ["/16", "255.255.0.0", "0.0.255.255"], ["/32", "255.255.255.255", "0.0.0.0 (host)"]]),
        S("Diqqət: sıra",
          "Yuxarıdakı GUEST-IN nümunəsində 30-cu sətir (DNS icazəsi) 10-cu sətirdən (192.168.0.0/16-ya hər şey deny) sonra gəlir — 192.168.10.53 192.168.0.0/16-nın içindədir, ona görə DNS heç vaxt keçməyəcək! Düzgün: DNS icazəsi deny-dan əvvəl (məs. 5 permit udp ... eq 53). Bu, real dünyada ən çox rast gəlinən ACL səhvidir.",
          note="Packet Tracer-də extended ACL tam işləyir: show access-lists-də matches sayğacları artır, Simulation-da paketin hansı ACL-də düşdüyü göstərilir.", kind="pt"),
    ],
    [
        Q("q1", "192.168.10.0/26 üçün wildcard?", ["0.0.0.255", "0.0.0.63", "0.0.0.64", "255.255.255.192"], 1, "255−192 = 63."),
        Q("q2", "Extended ACL harada tətbiq olunmalıdır?", ["Təyinata yaxın", "Mənbəyə yaxın", "Fərq etməz", "Yalnız WAN-da"], 1, "Lazımsız trafik şəbəkəyə girməzdən əvvəl düşür."),
        Q("q3", "ACL-də yalnız deny sətirləri var. Nəticə?", ["Yalnız deny olunanlar bloklanır", "Implicit deny səbəbilə bütün trafik bloklanır", "ACL işləmir", "Yalnız ICMP keçir"], 1, "Ən azı bir permit lazımdır."),
        Q("q4", "GUEST-IN nümunəsindəki DNS sətri niyə işləmir?", ["Port səhvdir", "Ondan əvvəlki deny 192.168.0.0/16 DNS serverini də əhatə edir — first match", "UDP icazə verilmir", "Wildcard səhvdir"], 1, "Sıra vacibdir."),
    ],
    [PT("t19-a", "Qonaq VLAN-ı üçün extended ACL", "ok", [
        ("do", "Router-on-a-stick topologiyası: VLAN 10 (istifadəçilər), VLAN 30 (qonaq), server şəbəkəsi 192.168.20.0/24."),
        ("cmd", "R1(config)# ip access-list extended GUEST-IN"), ("cmd", " 5 permit udp 192.168.30.0 0.0.0.255 host 192.168.20.53 eq 53"),
        ("cmd", " 10 deny ip 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255"), ("cmd", " 20 permit ip 192.168.30.0 0.0.0.255 any"),
        ("cmd", "R1(config)# interface g0/0.30 → ip access-group GUEST-IN in"),
        ("check", "Qonaq PC-dən: ping 192.168.20.80 → uğursuz; nslookup → işləyir; ping 8.8.8.8 (Internet cloud) → işləyir."),
        ("cmd", "R1# show access-lists"), ("look", "Hər sətrin matches sayğacı."),
    ], "Qonaq yalnız DNS və internetə çıxır.")],
)

DMZ = L(
    "dmz", "DMZ və perimetr dizaynı",
    "DMZ (demilitarized zone) — internetdən əlçatan serverlərin (veb, mail relay, VPN, reverse proxy) daxili şəbəkədən ayrıca seqmentdə saxlanmasıdır. DMZ serveri ələ keçsə, hücumçu birbaşa daxili şəbəkəyə düşmür.",
    [
        S("Dizayn və qaydalar",
          "Klassik: Internet → firewall → DMZ; firewall → daxili. Və ya iki firewall (fərqli vendor). Qaydalar: Internet → DMZ yalnız xidmət portları; DMZ → daxili yalnız konkret server/port (məs. veb → DB 1433), mümkünsə heç nə; daxili → DMZ idarəetmə yalnız jump host-dan; DMZ → Internet minimal (yeniləmələr proxy ilə).",
          "DMZ — mağazanın vitrin otağı: müştərilər girir, amma anbara qapı kilidlidir və yalnız işçi kartı ilə açılır.",
          table=[["İstiqamət", "Nümunə qayda", "Niyə?"], ["Internet → DMZ", "any → 203.0.113.10:443 allow", "İctimai veb sayt"], ["DMZ → daxili", "web01 → db01:1433 allow; qalanı deny", "Ələ keçmiş veb serverin yayılmaması"],
                 ["DMZ → Internet", "deny (proxy istisna)", "Reverse shell/C2 çətinləşir"], ["Daxili → DMZ", "jump host → 22 allow", "İdarəetmə nəzarət altında"]]),
        S("SOC baxışı",
          "Ən təhlükəli siqnallar: DMZ serverindən daxili şəbəkəyə yeni növ əlaqə (SMB 445, RDP 3389, LDAP 389); DMZ-dən internetə gözlənilməyən çıxış əlaqəsi (reverse shell); DMZ veb serverində yeni proses (w3wp.exe → cmd.exe). Bunlar web shell və lateral movement əlamətləridir.",
          note="Packet Tracer-də DMZ: ASA 5505/5506 ilə security-level (inside 100, dmz 50, outside 0) — funksiyalar məhduddur, amma zona məntiqini göstərmək üçün kifayətdir.", kind="pt"),
    ],
    [
        Q("q1", "DMZ veb serverindən daxili fayl serverinə 445 əlaqəsi görünür. Bu nədir?", ["Normal", "Lateral movement şübhəsi — DMZ → daxili SMB olmamalıdır", "DNS", "NTP"], 1, "DMZ-dən daxilə yalnız konkret icazələr."),
        Q("q2", "Hansı server DMZ-də olmamalıdır?", ["Ictimai veb sayt", "Mail relay", "Domain Controller", "Reverse proxy"], 2, "DC ən həssas daxili aktivdir."),
    ],
)

IDS = L(
    "ids-ips", "IDS/IPS: aşkarlama və bloklama",
    "IDS trafikin surətini (SPAN/TAP) analiz edib alert yaradır; IPS inline dayanır və paketi düşürə/sessiyanı kəsə bilər. Aşkarlama üsulları: imza (signature), anomaliya (baseline-dan kənar), davranış/heuristik. Snort, Suricata (imza), Zeek (protokol logları və skriptlər).",
    [
        S("Suricata/Snort qaydasının anatomiyası",
          "Hər qayda: hərəkət, protokol, mənbə, port, istiqamət, təyinat, port, sonra seçimlər (msg, flow, content, sid, rev, classtype).",
          code="alert http $HOME_NET any -> $EXTERNAL_NET any (msg:\"LAB Possible PowerShell download cradle\"; flow:established,to_server;\n  http.user_agent; content:\"WindowsPowerShell\"; nocase; classtype:trojan-activity; sid:9000101; rev:2;)\n\n"
               "drop tcp $GUEST_NET any -> $MGMT_NET [22,23,161] (msg:\"LAB Guest to management plane\"; flags:S; sid:9000202; rev:1;)",
          table=[["Hissə", "Mənası"], ["alert / drop / reject / pass", "IDS-də alert; IPS-də drop (səssiz düşür), reject (RST/ICMP göndərir)"], ["$HOME_NET -> $EXTERNAL_NET", "İstiqamət"], ["flow:established,to_server", "Yalnız qurulmuş sessiyada müştəridən serverə"],
                 ["content / http.user_agent", "Axtarılan bayt/sahə"], ["sid / rev", "Qayda ID-si və versiyası"], ["classtype", "Kateqoriya və prioritet"]]),
        S("False positive və tuning",
          "IDS alerti hökm deyil, ipucudur. Triage: qayda nəyi axtarır? Paket/PCAP-da həqiqətən var? Mənbə və təyinat kimdir (asset, istifadəçi)? Eyni vaxtda endpoint/proxy logunda nə var? Nəticə: true positive, benign true positive (məs. icazəli skaner), false positive. Tuning: qaydanı söndürmək əvəzinə istisnanı dar etmək (konkret host, konkret qayda — suppress/threshold).\n"
          "IPS riskləri: false positive biznes trafikini kəsə bilər — yeni qaydalar əvvəl alert rejimində sınanır. Şifrəli trafikdə (TLS) content uyğunluğu işləmir — JA3/JA4, SNI, sertifikat və davranışa baxılır.",
          note="Modul 22-də Suricata alertləri və Zeek logları ilə tam triage edəcəksiniz.", kind="soc"),
    ],
    [
        Q("q1", "IDS ilə IPS-in əsas fərqi?", ["IDS daha bahalıdır", "IPS inline-dır və bloklaya bilər; IDS surət üzərində işləyir və alert verir", "IDS yalnız Windows", "Fərq yoxdur"], 1, "Inline vs passiv."),
        Q("q2", "Qaydada flow:established,to_server nə deməkdir?", ["Yalnız SYN paketləri", "Qurulmuş sessiyada müştəridən serverə gedən trafik", "Yalnız UDP", "Serverdən cavablar"], 1, "Kontekst məhdudlaşdırır."),
        Q("q3", "İcazəli zəiflik skaneri hər həftə yüzlərlə alert yaradır. Düzgün addım?", ["Bütün qaydaları söndürmək", "Skaner IP-si və həmin qaydalar üçün dar suppress, sənədləşdirmə", "IDS-i silmək", "Alertlərə baxmamaq"], 1, "Dar istisna, geniş söndürmə yox."),
    ],
    [PT("t19-b", "IDS/IPS-i real alətlərdə görmək", "no", [
        ("do", "Packet Tracer-də IPS funksiyaları (ip ips) yalnız bəzi ISR modellərində və çox məhdud imzalarla var — real Suricata/Snort qaydalarını sınamaq üçün uyğun deyil."),
        ("site", "Öz lab-ınızda: Security Onion və ya Suricata + sintetik PCAP (suricata -r file.pcap) — yalnız icazəli, öz trafikiniz."),
        ("look", "eve.json-da alert.signature, src_ip, dest_ip, alert.severity sahələri."),
    ], "IDS qaydasının necə alert yaratdığını anlamaq.", "Bu platformada Modul 22 sintetik Suricata alertləri ilə eyni işi görür.")],
)

VPN = L(
    "vpn", "VPN və uzaqdan giriş: IPsec, SSL VPN, split tunnel, MFA",
    "Site-to-site VPN (IPsec: IKE UDP 500/4500, ESP protokol 50) iki ofisi şifrəli tunellə birləşdirir. Remote access VPN (SSL/TLS 443, IPsec IKEv2, WireGuard UDP 51820) işçini korporativ şəbəkəyə qoşur. VPN girişi internetə açıq ən cazibədar hədəflərdən biridir — MFA məcburidir.",
    [
        S("IPsec mərhələləri",
          "IKE Phase 1 (IKE_SA_INIT/Main Mode) — tərəflər autentifikasiya olunur (PSK və ya sertifikat), idarəetmə tuneli qurulur. Phase 2 (CHILD_SA/Quick Mode) — data tuneli (ESP) üçün açarlar. ESP paketləri şifrəlidir — Wireshark-da yalnız SPI və sıra nömrəsi görünür. NAT varsa, NAT-T: ESP UDP 4500 içində.",
          code="R1# show crypto isakmp sa\ndst             src             state          conn-id status\n203.0.113.20    198.51.100.2    QM_IDLE           1001 ACTIVE\nR1# show crypto ipsec sa | include pkts\n    #pkts encaps: 18422, #pkts encrypt: 18422\n    #pkts decaps: 17960, #pkts decrypt: 17960"),
        S("Remote access riskləri",
          "• Parol spreyi/brute force VPN portalına; MFA olmayan istisna qruplar (\"legacy\", \"service\").\n• VPN cihazının zəiflikləri (Fortinet, Pulse/Ivanti, Citrix, Cisco ASA kritik CVE-ləri) — tez yeniləmə vacibdir.\n"
          "• Split tunnel: yalnız korporativ trafik tunelə gedir, internet birbaşa — performans üçün yaxşı, amma istifadəçinin internet trafiki korporativ proxy/IDS-dən keçmir.\n• VPN pool-a geniş icazə (10.8.0.0/24 → any) — VPN istifadəçisi \"daxili\" sayılır.\n"
          "SOC: VPN logunda istifadəçi, xarici IP, ölkə/ASN, cihaz, MFA nəticəsi, verilən daxili IP. Şübhəli: mümkünsüz səyahət (impossible travel), çoxlu uğursuz → uğur, qeyri-adi saat, yeni cihaz, hosting provayder IP-ləri.",
          note="VPN-in verdiyi daxili IP (məs. 10.8.0.23) daxili loglarda görünür — onu VPN logu ilə istifadəçiyə bağlamaq SOC-un əsas korrelyasiya addımıdır.", kind="soc"),
    ],
    [
        Q("q1", "IPsec ESP hansı IP protokol nömrəsidir?", ["6", "17", "50", "51"], 2, "ESP 50, AH 51."),
        Q("q2", "Split tunnel-in təhlükəsizlik riski?", ["VPN yavaşlayır", "İstifadəçinin internet trafiki korporativ müdafiədən (proxy, IDS) keçmir", "Şifrələmə zəifləyir", "IP dəyişir"], 1, "Görünürlük itir."),
        Q("q3", "VPN logunda 20 uğursuz login, ardınca uğurlu login, xarici hosting IP-si. Nə edirsiniz?", ["Gözləyirik", "Kompromis şübhəsi: sessiyanı kəsmək, hesabı bloklamaq/parolu sıfırlamaq, MFA-nı yoxlamaq, daxili fəaliyyəti araşdırmaq", "VPN-i söndürmək", "İstifadəçiyə e-poçt"], 1, "Klassik credential attack."),
    ],
    [PT("t19-c", "Site-to-site IPsec VPN", "ok", [
        ("do", "İki ISR router (R1, R2) arasında \"internet\" router-i; hər tərəfdə LAN."),
        ("cmd", "crypto isakmp policy 10 → encryption aes 256 → hash sha → authentication pre-share → group 14"),
        ("cmd", "crypto isakmp key Lab-PSK-2026 address <peer>"), ("cmd", "crypto ipsec transform-set TS esp-aes 256 esp-sha-hmac"),
        ("cmd", "access-list 110 permit ip <LAN1> <LAN2> → crypto map CM 10 ipsec-isakmp → set peer / set transform-set TS / match address 110"),
        ("cmd", "interface <WAN> → crypto map CM"),
        ("check", "LAN1 PC → LAN2 PC ping; show crypto isakmp sa (QM_IDLE), show crypto ipsec sa (encaps/decaps artır)."),
        ("sim", "Simulation-da \"internet\" router-indəki paket: ESP, daxili IP-lər görünmür."),
    ], "İki LAN şifrəli tunellə əlaqələnir.", "PT-də security paket lisenziyası tələb oluna bilər: license boot module c1900 technology-package securityk9.")],
)

ACCESS = L(
    "proxy-nac-ztna", "Proxy/SWG, NAC (802.1X) və Zero Trust",
    "Proxy/SWG istifadəçilərin veb trafikini mərkəzdən idarə edir (URL kateqoriyası, malware skan, TLS inspection, log). NAC (802.1X + RADIUS) şəbəkəyə qoşulan cihaz və istifadəçini portda yoxlayır. ZTNA \"şəbəkədəsənsə etibarlısan\" fikrini rədd edir: hər tətbiqə giriş istifadəçi, cihaz vəziyyəti və kontekstə görə ayrıca verilir.",
    [
        S("Proxy və SWG",
          "Explicit proxy (brauzerdə qurulub, HTTP CONNECT, 407 Proxy Authentication Required) və transparent proxy. Cloud SWG (Zscaler, Netskope, Cisco Umbrella). Logda: istifadəçi, URL/host, kateqoriya, hərəkət (allow/block), bayt, user-agent. SOC üçün DNS-dən sonra ən dəyərli \"kimin hara getdiyi\" mənbəyi.\n"
          "Şübhəli: \"Uncategorized\"/\"Newly registered\" domenlərə müntəzəm sorğular, qeyri-adi user-agent (PowerShell, curl) iş stansiyasından, böyük həcmdə upload (exfiltration), proxy-dən yan keçən birbaşa 443 əlaqələri (firewall logunda)."),
        S("NAC / 802.1X",
          "Rollar: supplicant (cihaz), authenticator (switch/AP), authentication server (RADIUS — Cisco ISE, Aruba ClearPass, NPS). EAPOL (EtherType 0x888E) cihaz ↔ switch, RADIUS (UDP 1812/1813) switch ↔ server. Nəticə: Access-Accept (+ VLAN/ACL), Access-Reject, və ya MAB (MAC Authentication Bypass — printerlər üçün; MAC saxtalaşdırıla bilər!).\n"
          "SOC: eyni MAC-ın eyni anda iki portda görünməsi, printer MAC-ı ilə qoşulmuş cihazın Windows kimi davranması (MAB spoofing), çoxlu Access-Reject.",
          code="SW1(config)# aaa new-model\nSW1(config)# radius server ISE → address ipv4 10.99.0.30 auth-port 1812 acct-port 1813\nSW1(config)# dot1x system-auth-control\nSW1(config-if)# authentication port-control auto\nSW1(config-if)# dot1x pae authenticator\nSW1(config-if)# mab"),
        S("Zero Trust / ZTNA",
          "Prinsiplər: heç vaxt avtomatik etibar etmə, həmişə yoxla; minimum hüquq; pozulmanı fərz et. ZTNA istifadəçini bütün şəbəkəyə yox, konkret tətbiqə qoşur (broker vasitəsilə) — VPN-in \"geniş daxili giriş\" problemini həll edir. Mikroseqmentasiya (VMware NSX, Illumio) server-server trafikini də məhdudlaşdırır.",
          note="Lab SW1-də Fa0/17 (konfrans otağı) DTP ilə trunk-a çevrilmişdi (Modul 15) — 802.1X/NAC olsaydı, naməlum cihaz port-da autentifikasiyadan keçməyəcək və heç bir VLAN-a buraxılmayacaqdı.", kind="soc"),
    ],
    [
        Q("q1", "802.1X-də switch hansı roldadır?", ["Supplicant", "Authenticator", "Authentication server", "Proxy"], 1, "Switch arada vasitəçidir."),
        Q("q2", "MAB-ın zəif tərəfi?", ["Yavaşdır", "MAC ünvanı saxtalaşdırıla bilər", "RADIUS lazım deyil", "Yalnız Wi-Fi"], 1, "MAC autentifikasiya deyil, identifikasiyadır."),
        Q("q3", "ZTNA-nın klassik VPN-dən əsas fərqi?", ["Daha sürətli internet", "İstifadəçi bütün şəbəkəyə yox, yalnız icazəli tətbiqlərə qoşulur və hər giriş kontekstlə yoxlanılır", "Şifrələmə yoxdur", "Yalnız ofisdə"], 1, "Tətbiq səviyyəsində giriş."),
        Q("q4", "Proxy cavabı 407 nə deməkdir?", ["Sayt tapılmadı", "Proxy autentifikasiyası tələb olunur", "Bloklanıb", "Server xətası"], 1, "Proxy Authentication Required."),
    ],
)

SOCVIEW = L(
    "soc-view", "SOC baxışı: hər nəzarət hansı logu verir?",
    "SOC analitiki üçün hər təhlükəsizlik nəzarəti həm də sensordur. Insidentdə sual \"nə bloklandı?\" deyil, \"hansı izlər qaldı və bir-birinə necə bağlanır?\"-dır.",
    [
        S("Mənbələr xəritəsi",
          "Korrelyasiya açarları: zaman (NTP!), IP (DHCP/VPN ilə istifadəçiyə bağlanır), istifadəçi adı, host adı, MAC.",
          table=[["Nəzarət", "Log", "Cavab verdiyi sual"], ["Firewall", "allow/deny, NAT, bayt", "Kim kimlə, hansı portda danışdı? Bloklandımı?"], ["IDS/IPS", "alert, signature, severity", "Bilinən hücum nümunəsi varmı?"],
                 ["Proxy/SWG", "URL, kateqoriya, user-agent, bayt", "İstifadəçi hara getdi, nə yüklədi/göndərdi?"], ["VPN", "login, MFA, xarici IP, daxili IP", "Kim, haradan qoşuldu?"],
                 ["NAC/RADIUS", "Accept/Reject, MAC, port", "Hansı cihaz harada qoşuldu?"], ["Router/Switch", "Syslog, ACL log", "Konfiq dəyişikliyi, ACL düşmələri"], ["DNS/DHCP", "sorğular, lease", "IP → host → istifadəçi"]]),
    ],
    [
        Q("q1", "Daxili logda 10.8.0.23 IP-si görünür. Bunu istifadəçiyə necə bağlayırsınız?", ["DHCP logu", "VPN logu (verilən daxili IP)", "NTP", "SNMP"], 1, "10.8.0.0/24 VPN pool-dur."),
        Q("q2", "\"Hansı cihaz Fa0/17 portuna qoşuldu?\" sualına ən yaxşı mənbə?", ["Proxy", "NAC/RADIUS və switch MAC cədvəli", "VPN", "IDS"], 1, "Port səviyyəsində kimlik."),
    ],
)

LESSONS = (DEPTH, FIREWALL, ACL, DMZ, IDS, VPN, ACCESS, SOCVIEW)

FAQ = (
    ("ACL və firewall eyni şeydirmi?", "Router ACL stateless paket filtridir; firewall adətən stateful-dur və tətbiq, istifadəçi, URL, IPS kimi əlavə funksiyalar verir. Hər ikisi lazım ola bilər: ACL seqmentlər arası sadə filtr, firewall perimetr və zonalar üçün."),
    ("Wildcard maskı necə tez hesablayım?", "255.255.255.255-dən subnet maskı çıxın: 255.255.255.224 → 0.0.0.31. Subnet kalkulyatoru (Modul 6) wildcard-ı da göstərir."),
    ("Implicit deny loglanırmı?", "Cisco ACL-də yox — sona açıq \"deny ip any any log\" əlavə etsəniz, düşən paketlər loglanır. Firewall-larda default qaydanın loglanması ayrıca aktivləşdirilməlidir."),
    ("IDS alerti varsa, demək hücum olub?", "Xeyr. Alert — qaydaya uyğun trafik görünüb. PCAP, asset, kontekst və digər loglarla yoxlanmalıdır: true positive, benign və ya false positive."),
    ("VPN varsa, MFA niyə lazımdır?", "VPN yalnız kanalı şifrələyir; parol sızıbsa, hücumçu da şifrəli kanalla daxil olur. MFA oğurlanmış parolu tək başına yararsız edir (amma MFA fatigue və sessiya oğurluğuna diqqət)."),
    ("TLS inspection məxfiliyi pozmurmu?", "Korporativ siyasət, hüquqi razılıq və istisnalar (bank, səhiyyə kateqoriyaları) ilə tətbiq olunur. Onsuz şifrəli trafikdəki zərərli məzmun görünmür — balans qərarıdır."),
    ("Packet Tracer-də hansı mövzuları tam sınaya bilərəm?", "Standard/extended/named ACL, ASA ilə zonalar (məhdud), site-to-site IPsec (securityk9), AAA/RADIUS/TACACS+ əsasları, port security. IDS/IPS, NGFW, proxy və ZTNA üçün real alətlər və ya bu platformanın sintetik labları."),
    ("Ən çox edilən səhvlər hansılardır?", "any-any qaydalar; ACL sırası (deny geniş qayda icazəni kölgədə qoyur); qonaq/VPN seqmentinin daxili şəbəkəyə açıq qalması; deny loglarının olmaması; MFA istisnaları; VPN cihazının yenilənməməsi; IDS alertlərini yoxlamadan bağlamaq."),
)

CAPTURE = (
    P(1, "0.000", "198.51.100.2", "203.0.113.20", "ISAKMP", 422, "IKE_SA_INIT MID=00 Initiator Request",
      ("UDP", ("Source port: 500", "Destination port: 500")), ("ISAKMP", ("Version: 2.0", "Exchange type: IKE_SA_INIT (34)", "Payload: Security Association", "Payload: Key Exchange (group 14)", "Payload: Nonce"))),
    P(2, "0.410", "198.51.100.2", "203.0.113.20", "ESP", 166, "ESP (SPI=0x8c2a11f4)",
      ("IPv4", ("Protocol: ESP (50)", "Source: 198.51.100.2", "Destination: 203.0.113.20")), ("ESP", ("ESP SPI: 0x8c2a11f4", "ESP Sequence: 1", "(məzmun şifrəlidir — daxili IP-lər görünmür)"))),
    P(3, "10.002", "00:1a:2b:3c:4d:91", "01:80:c2:00:00:03", "EAPOL", 60, "Start",
      ("Ethernet II", ("Source: 00:1a:2b:3c:4d:91", "Destination: 01:80:c2:00:00:03", "Type: 802.1X Authentication (0x888e)")), ("EAPOL", ("Version: 802.1X-2004", "Type: Start (1)"))),
    P(4, "10.120", "10.99.0.2", "10.99.0.30", "RADIUS", 312, "Access-Request id=41",
      ("UDP", ("Source port: 1645", "Destination port: 1812")), ("RADIUS", ("Code: Access-Request (1)", "User-Name: printer-001a2b3c4d91", "Calling-Station-Id: 00-1A-2B-3C-4D-91", "NAS-Port-Id: FastEthernet0/17", "Service-Type: Call-Check (MAB)"))),
    P(5, "10.180", "10.99.0.30", "10.99.0.2", "RADIUS", 96, "Access-Reject id=41",
      ("UDP", ("Source port: 1812", "Destination port: 1645")), ("RADIUS", ("Code: Access-Reject (3)", "Reply-Message: Endpoint profile mismatch: MAC registered as Printer, observed Windows (DHCP fingerprint)"))),
    P(6, "20.000", "192.168.10.25", "192.168.10.8", "HTTP", 220, "CONNECT updates-cdn.example.net:443 HTTP/1.1",
      ("TCP", ("Source port: 50422", "Destination port: 8080")), ("HTTP", ("Request Method: CONNECT", "Host: updates-cdn.example.net:443", "User-Agent: Mozilla/5.0 (Windows NT 10.0)"))),
    P(7, "20.004", "192.168.10.8", "192.168.10.25", "HTTP", 180, "HTTP/1.1 407 Proxy Authentication Required",
      ("TCP", ("Source port: 8080", "Destination port: 50422")), ("HTTP", ("Status Code: 407", "Proxy-Authenticate: Negotiate"))),
    P(8, "21.300", "192.168.10.8", "192.168.10.31", "HTTP", 410, "HTTP/1.1 403 Forbidden (category: Newly Registered Domain)",
      ("TCP", ("Source port: 8080", "Destination port: 50510")), ("HTTP", ("Status Code: 403", "X-Proxy-Category: Newly Registered Domain", "X-Proxy-Rule: Block-NRD", "Host: invoice-docs-review.example"))),
    P(9, "30.000", "192.168.30.66", "10.99.0.1", "TCP", 66, "50133 → 22 [SYN]",
      ("TCP", ("Source port: 50133", "Destination port: 22", "Flags: 0x002 (SYN)"))),
    P(10, "30.001", "10.99.0.1", "192.168.30.66", "TCP", 54, "22 → 50133 [RST, ACK] (IPS reject: sid 9000202)",
      ("TCP", ("Source port: 22", "Destination port: 50133", "Flags: 0x014 (RST, ACK)", "(IPS tərəfindən göndərilib — LAB Guest to management plane)"))),
)

LAB = (
    T("s1", "cli", "R1: show running-config | section 0.30 — qonaq alt-interfeysinə hansı ACL tətbiq olunub? (nömrə)", "ip access-group 130 in — Gi0/0.30-a daxil olan trafik ACL 130 ilə yoxlanılır.", accept=("130",), hint="show running-config | section 0.30"),
    T("s2", "cli", "show access-lists: ACL 130-un deny sətri neçə dəfə işə düşüb?", "1532 matches — qonaq → istifadəçi VLAN-ı (192.168.10.0/24) cəhdləri bloklanıb.", accept=("1532",), hint="show access-lists"),
    T("s3", "cli", "ACL 130 qonaq VLAN-ından 10.99.0.1:23 (Telnet) trafikini bloklayırmı?", "Xeyr. Yeganə deny 192.168.10.0/24-ə aiddir; 10.99.0.0/24 \"permit ip any any\"-ə düşür. Elə buna görə 192.168.30.66 R1-ə Telnet ilə daxil ola bilib.",
      options=("Bəli, deny sətri ilə", "Xeyr — permit ip any any-ə düşür", "Bəli, implicit deny ilə", "ACL tətbiq olunmayıb"), correct=1, hint="show access-lists"),
    T("s4", "cli", "show snmp community: N3tL4b-RO-2026 community-si hansı ACL ilə məhdudlaşdırılıb? (nömrə)", "access-list: 1 — permit 192.168.0.0 0.0.255.255; yəni qonaq VLAN-ı da daxil olmaqla bütün 192.168.x.x. ACL çox genişdir — yalnız monitorinq serveri (host 10.99.0.x) olmalı idi.",
      accept=("1",), hint="show snmp community və show access-lists"),
    T("s5", "cli", "show access-lists: VTY-MGMT ACL-i hansı şəbəkəyə icazə verir?", "10.99.0.0 0.0.0.255 — management şəbəkəsi. Amma line vty-də access-class olmasa, bu ACL heç nə etmir.", accept=("10.99.0.0", "10.99.0.0/24", "10.99.0.0 0.0.0.255"), hint="show access-lists"),
    T("s6", "evidence", "Qonaq şəbəkəsini (192.168.30.0/24) management şəbəkəsindən (10.99.0.0/24) bloklayan extended ACL sətrini yazın (access-list 130 deny ip ...).",
      "access-list 130 deny ip 192.168.30.0 0.0.0.255 10.99.0.0 0.0.0.255 — amma nömrəli ACL-də yeni sətir sona (permit any-dən sonra) əlavə olunur və işləməz; named/sequenced ACL ilə permit-dən əvvəl (məs. 15) yerləşdirilməlidir.",
      accept=("access-list 130 deny ip 192.168.30.0 0.0.0.255 10.99.0.0 0.0.0.255", "deny ip 192.168.30.0 0.0.0.255 10.99.0.0 0.0.0.255"),
      evidence="Mövcud ACL 130:\n  10 deny ip 192.168.30.0 0.0.0.255 192.168.10.0 0.0.0.255\n  20 permit ip any any"),
    T("s7", "evidence", "Bu firewall qaydalarında 192.168.30.66 → 203.0.113.10:443 hansı qayda ilə emal olunur?", "Qayda 2 (deny) — first match; qayda 3-ə heç vaxt çatmır.",
      options=("Qayda 1", "Qayda 2 — deny", "Qayda 3 — allow", "Qayda 4 — allow"), correct=1,
      evidence="1  192.168.10.0/24  → 192.168.20.80   tcp/443  allow\n2  192.168.30.0/24  → any             any      deny\n3  any              → 203.0.113.10    tcp/443  allow\n4  192.168.0.0/16   → any             any      allow"),
    T("s8", "subnet", "192.168.10.64/26 şəbəkəsi üçün wildcard mask?", "255.255.255.192 → wildcard 0.0.0.63.", accept=("0.0.0.63",), hint="Subnet kalkulyatoru: 192.168.10.64/26"),
    T("s9", "evidence", "Bu Suricata qaydası hansı halda işə düşür?", "Qonaq şəbəkəsindən management şəbəkəsinin 22, 23 və ya 161 portlarına SYN göndəriləndə; drop — IPS rejimində paket düşürülür.",
      options=("Management-dən qonağa istənilən trafik", "Qonaq şəbəkəsindən management-in 22/23/161 portlarına SYN — IPS paketi düşürür", "Yalnız HTTP", "Heç vaxt"), correct=1,
      evidence="drop tcp $GUEST_NET any -> $MGMT_NET [22,23,161] (msg:\"LAB Guest to management plane\"; flags:S; sid:9000202; rev:1;)\n\n$GUEST_NET = 192.168.30.0/24   $MGMT_NET = 10.99.0.0/24"),
    T("s10", "capture", "Paket 2: ESP hansı IP protokol nömrəsi ilə daşınır?", "Protocol: ESP (50). Məzmun şifrəlidir — yalnız SPI və sequence görünür.", accept=("50",), hint="Filtr: esp"),
    T("s11", "capture", "Paket 4–5: Fa0/17-yə qoşulan cihaz niyə rədd edildi?", "MAB ilə printer MAC-ı göndərilib, amma ISE profili Windows (DHCP fingerprint) görüb — MAC spoofing şübhəsi.",
      options=("Parol səhvdir", "Printer MAC-ı ilə qoşulub, amma cihaz Windows kimi profillənib — MAB spoofing şübhəsi", "RADIUS server işləmir", "Port shutdown-dır"), correct=1, hint="Filtr: radius"),
    T("s12", "capture", "Paket 8: proxy hansı kateqoriyaya görə saytı blokladı?", "X-Proxy-Category: Newly Registered Domain — yeni qeydiyyatdan keçmiş domenlər fişinq/malware-də çox istifadə olunur.", accept=("newly registered domain", "nrd"), hint="Filtr: http"),
    T("s13", "capture", "Paket 9–10: 192.168.30.66-nın management-ə SSH cəhdinə kim cavab verdi?", "RST, ACK — IPS qaydası sid 9000202 (reject); əlaqə qurulmadı.", options=("SSH server — login səhifəsi", "IPS RST göndərdi — sessiya kəsildi", "Firewall NAT etdi", "Cavab yoxdur"), correct=1, hint="Filtr: tcp"),
    T("s14", "evidence", "Bu VPN konfiqurasiyasında ən böyük risk hansıdır?", "MFA istisna qrupu (VPN-Legacy) + pool-dan any-yə icazə: parol sızsa, hücumçu MFA-sız bütün daxili şəbəkəyə çıxır.",
      options=("AES-256 istifadə olunur", "VPN-Legacy qrupu MFA-dan azaddır və VPN pool-un bütün daxili şəbəkəyə icazəsi var", "Port 443-dür", "Split tunnel söndürülüb"), correct=1,
      evidence="vpn-group VPN-Users    auth: AD + MFA (push)   pool 10.8.0.0/24\nvpn-group VPN-Legacy   auth: AD only            pool 10.8.0.0/24   members: 14\nfirewall: 10.8.0.0/24 -> any  any  allow  (rule 7, \"temporary — 2024\")"),
)

SOC = Soc(
    "Gecə VPN girişi və daxili skan",
    "SIEM gecə saat 03:00-dan sonra üç alert birləşdirib: VPN portalında çoxlu uğursuz giriş, eyni şəxsin uğurlu girişi və VPN pool IP-sindən daxili şəbəkədə port skanı (IDS). Hadisəni araşdırın.",
    (
        ("VPN logu (sintetik)",
         "03:02:11  user=k.huseynov   src=203.0.113.77  result=FAIL  reason=bad_password\n03:02:12  user=n.ismayilova src=203.0.113.77  result=FAIL  reason=bad_password\n03:02:13  user=e.quliyev    src=203.0.113.77  result=FAIL  reason=bad_password\n"
         "... (03:02–03:09 arası 214 istifadəçi, hər birinə 1 cəhd, eyni parol nümunəsi)\n03:09:40  user=t.babayeva   src=203.0.113.77  result=SUCCESS  group=VPN-Legacy  mfa=not_required  assigned_ip=10.8.0.23  device=unknown\n"
         "Geo: 203.0.113.77 — hosting provayder (VPS), ölkə istifadəçinin adi ölkəsi deyil"),
        ("IDS və firewall (sintetik)",
         "03:14:02  IDS  ET SCAN Possible Nmap SYN scan  src=10.8.0.23  dst=192.168.20.0/24  ports=22,80,135,139,389,445,3389,5985\n03:14:05  FW   rule 7 allow 10.8.0.23 -> 192.168.20.10:445  (1 820 əlaqə 03:14–03:16)\n"
         "03:21:33  FW   rule 7 allow 10.8.0.23 -> 192.168.20.10:389\n03:24:10  IDS  ET POLICY SMB2 NT Create AndX Request For an Executable File  src=10.8.0.23  dst=192.168.20.21"),
        ("Kontekst",
         "t.babayeva — mühasib, adətən 09:00–18:00 ofisdə, VPN-dən son 8 ayda istifadə etməyib.\nVPN-Legacy qrupu köhnə mobil müştəri üçün 2024-də yaradılıb, MFA tələb olunmur, 14 üzv.\nRule 7: 10.8.0.0/24 → any any allow (\"temporary — 2024\")."),
    ),
    (
        T("q1", "evidence", "03:02–03:09 arası hansı hücum növüdür?", "Password spraying — çox istifadəçi, hər birinə az cəhd, eyni mənbə; lockout-dan qaçmaq üçün.",
          options=("Brute force bir hesaba", "Password spraying — çox hesab, az cəhd", "DDoS", "Phishing"), correct=1),
        T("q2", "evidence", "Hansı hesab ələ keçib?", "t.babayeva — 03:09:40 SUCCESS, VPN-Legacy, MFA tələb olunmayıb, device unknown.", accept=("t.babayeva",)),
        T("q3", "evidence", "Hücumçuya hansı daxili IP verildi?", "10.8.0.23 — daxili loglarda (IDS, FW) bu IP-ni t.babayeva-nın VPN sessiyası ilə əlaqələndiririk.", accept=("10.8.0.23",)),
        T("q4", "evidence", "Hansı iki nəzarət zəifliyi hücumu mümkün etdi?", "VPN-Legacy-nin MFA istisnası və rule 7 — VPN pool-dan any-yə müvəqqəti, unudulmuş icazə.",
          options=("NTP və DNS", "MFA istisnası (VPN-Legacy) və VPN pool üçün geniş firewall qaydası (rule 7 any-any)", "Proxy və SNMP", "IDS-in olmaması"), correct=1),
        T("q5", "evidence", "Dərhal addımlar?", "Sessiyanı kəs, hesabı blokla/parolu sıfırla, 203.0.113.77-ni blokla, VPN-Legacy-ni ləğv et və MFA-nı məcbur et, rule 7-ni sil/daralt, 192.168.20.10 (DC?) və .21-də fəaliyyəti (icra olunan fayl) araşdır, digər spray hədəflərini yoxla, eskalasiya et.",
          options=("Yalnız istifadəçiyə zəng etmək",
                   "VPN sessiyasını kəsmək, t.babayeva hesabını bloklamaq və parolu sıfırlamaq, 203.0.113.77-ni bloklamaq, VPN-Legacy qrupunu ləğv edib hamı üçün MFA, rule 7-ni silmək, 192.168.20.10 və .21-də SMB ilə ötürülən icra faylını və LDAP sorğularını araşdırmaq, spray olunan digər hesablarda uğurlu girişləri yoxlamaq, IR-ə eskalasiya",
                   "IDS-i söndürmək", "Firewall-u yenidən başlatmaq"), correct=1),
    ),
    "Hücumun gedişatını (spray → MFA-sız giriş → daxili skan → SMB ilə fayl ötürülməsi), uğursuz nəzarətləri və tədbirləri yazın.",
    "03:02–03:09 203.0.113.77 (VPS) VPN portalına password spraying etdi: 214 hesaba bir cəhd. 03:09:40 t.babayeva hesabı ilə uğurlu giriş — hesab VPN-Legacy qrupundadır, MFA tələb olunmur, cihaz naməlumdur, istifadəçi adətən VPN işlətmir. Hücumçu 10.8.0.23 aldı. "
    "03:14 server şəbəkəsində SYN skanı (22, 135, 389, 445, 3389, 5985), 03:14–03:16 192.168.20.10-a 1 820 SMB əlaqəsi, 03:21 LDAP (AD kəşfiyyatı), 03:24 192.168.20.21-ə SMB ilə icra faylı ötürülməsi (IDS). Firewall-da rule 7 (VPN pool → any, \"temporary — 2024\") bunların hamısına icazə verdi.\n"
    "Uğursuz nəzarətlər: MFA istisnası, geniş VPN qaydası, VPN-də geo/hosting IP məhdudiyyətinin olmaması, spray aşkarlamasının bloklamaya çevrilməməsi.\n"
    "Tədbirlər: sessiyanı kəsmək, hesabı bloklamaq və parolu sıfırlamaq, mənbəni bloklamaq; VPN-Legacy-ni ləğv edib hamıya MFA; rule 7-ni silib VPN istifadəçilərinə yalnız lazım olan tətbiqlərə icazə (və ya ZTNA); 192.168.20.21-də ötürülən faylı və icrasını EDR ilə araşdırmaq, .10-da (AD) dəyişiklikləri yoxlamaq; "
    "spray siyahısındakı digər hesabların uğurlu girişlərini yoxlamaq; IR-ə eskalasiya.",
    ("Password spraying 203.0.113.77-dən", "t.babayeva — VPN-Legacy, MFA yox", "10.8.0.23 → skan, SMB, LDAP, exe ötürülməsi", "Rule 7 any-any + MFA istisnası", "Sessiya kəs, MFA, qaydanı daralt, eskalasiya"),
)

MODULE = TrackModule(
    key="net-security", num=19, category="soc", title="Network Security", title_az="Şəbəkə təhlükəsizliyi", icon="🛡️",
    summary="Dərin müdafiə və seqmentasiya, firewall növləri və qayda sırası, Cisco standard/extended ACL və wildcard, DMZ dizaynı, IDS/IPS və Suricata qaydası, IPsec və SSL VPN, split tunnel və MFA, "
            "proxy/SWG, NAC/802.1X, Zero Trust/ZTNA və hər nəzarətin SOC üçün logları.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=CAPTURE, cli="r1",
    real_tools=(("Cisco CLI", "show access-lists  |  show running-config | section 0.30", "ACL və tətbiq yeri"), ("Cisco CLI", "show crypto isakmp sa  |  show crypto ipsec sa", "IPsec tunelinin vəziyyəti"),
                ("Wireshark", "isakmp  |  esp  |  eapol  |  radius", "VPN və NAC trafiki"), ("Suricata", "suricata -r lab.pcap -S local.rules", "Öz PCAP-ınızda qayda sınağı (yalnız lab)"),
                ("Packet Tracer", "ACL, ASA zonaları, IPsec", "Laboratoriya topologiyası")),
    soc=SOC, platform=(("Learning: SIEM", "/learning/topics/siem"),),
)

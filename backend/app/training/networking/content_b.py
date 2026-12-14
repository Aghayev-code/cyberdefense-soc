"""Networking track, modules 4-6: DHCP, DNS and web, home router and access point (same lab network as content_a)."""
from app.training.networking.model import P, Lesson, Module, Question, Section, Task

DHCP = Module(
    key="dhcp", num=4, title="DHCP Server", title_az="DHCP server", icon="🏷️",
    summary="Kompüter IP-ni necə avtomatik alır: DORA, lease, scope, relay və saxta (rogue) DHCP server.",
    lessons=(
        Lesson("dora", "DHCP və DORA", (
            Section("DORA — 4 addım",
                    "IP-si olmayan kompüter Discover göndərir (broadcast, 0.0.0.0 → 255.255.255.255). Server Offer ilə ünvan təklif edir, "
                    "kompüter Request ilə qəbul edir, server ACK ilə təsdiqləyir. DHCP UDP 67 (server) və 68 (client) portlarını işlədir. "
                    "Server IP ilə birlikdə mask, gateway və DNS ünvanını da verir.",
                    "DORA oteldə otaq almaq kimidir: “Otaq var?” — “204 boşdur” — “Götürürəm” — “Açar sizindir”.",
                    "Noutbuk ofis Wi-Fi-ına qoşulan kimi bir saniyədə 192.168.10.x ünvanını alır."),
        )),
        Lesson("lease", "Lease, scope və relay", (
            Section("Lease və scope",
                    "Scope serverin payladığı ünvan aralığıdır (məs. 192.168.10.100–200). Ünvan lease müddətinə verilir (məs. 8 saat); "
                    "müddətin yarısında kompüter onu yeniləyir. Server, router və printerlər isə scope-dan kənar static IP alır.",
                    "Lease kirayə müqaviləsidir: müddət bitəndə uzadılmasa, otaq başqasına verilir.",
                    "ipconfig /all-da “Lease Obtained” və “Lease Expires” sətirləri görünür."),
            Section("DHCP relay",
                    "Broadcast router-dən keçmir. DHCP server başqa şəbəkədədirsə, router-də ip helper-address yazılır: router "
                    "Discover-i unicast kimi serverə ötürür.",
                    "Relay katibə kimidir: zəngi başqa binadakı müdürə yönləndirir.",
                    "R1(config-if)# ip helper-address 192.168.20.5"),
        )),
        Lesson("rogue", "SOC baxışı: rogue DHCP", (
            Section("Saxta DHCP server",
                    "Şəbəkəyə qoşulmuş icazəsiz router və ya hücumçu öz DHCP serverini işlədib səhv gateway/DNS paylaya bilər — "
                    "trafik onun üzərindən keçər (man-in-the-middle). Əlamət: eyni Discover-ə iki fərqli serverdən Offer gəlir. "
                    "Müdafiə: switch-də DHCP snooping (yalnız etibarlı portdan Offer-ə icazə).",
                    "Rogue DHCP saxta “məlumat masası” qurub qonaqlara səhv xəritə paylamaq kimidir.",
                    "İşçi evdən gətirdiyi Wi-Fi router-i ofis rozetkasına qoşur və router 192.168.0.x paylamağa başlayır."),
        )),
    ),
    questions=(
        Question("q1", "DORA-nın düzgün ardıcıllığı hansıdır?",
                 ("Discover, Offer, Request, ACK", "Request, Offer, Discover, ACK", "Discover, Request, Offer, ACK", "Offer, Discover, ACK, Request"), 0,
                 "Discover → Offer → Request → ACK."),
        Question("q2", "DHCP server hansı UDP portunda dinləyir?", ("53", "67", "68", "80"), 1, "Server 67, client 68."),
        Question("q3", "DHCP server başqa şəbəkədədir. Router-də nə lazımdır?",
                 ("ip helper-address", "ip route 0.0.0.0", "switchport trunk", "NAT"), 0, "ip helper-address broadcast-ı serverə ötürür."),
        Question("q4", "Rogue DHCP-ə qarşı switch-də hansı funksiya istifadə olunur?",
                 ("Port mirroring", "DHCP snooping", "Spanning Tree", "CDP"), 1, "DHCP snooping Offer-ləri yalnız etibarlı portlardan buraxır."),
    ),
    tasks=(
        Task("t1", "terminal", "Analitik kompüterinə ünvanı hansı DHCP server verib?", accept=("192.168.10.5",), hint="Terminalda: ipconfig /all",
             explanation="ipconfig /all → “DHCP Server . . . : 192.168.10.5”."),
        Task("t2", "capture", "DORA-nın üçüncü paketi hansıdır?", kind="choice",
             options=("DHCP Discover", "DHCP Offer", "DHCP Request", "DHCP ACK"), correct=2, hint="Filtr: dhcp",
             explanation="Discover → Offer → Request (3-cü) → ACK."),
        Task("t3", "capture", "Capture-da ikinci (saxta) Offer hansı IP-dən gəlir?", accept=("192.168.10.99",), hint="Filtr: dhcp — Offer paketlərini müqayisə edin",
             explanation="Rəsmi server 192.168.10.5-dir. 192.168.10.99 da Offer göndərir və gateway kimi özünü təklif edir — rogue DHCP."),
        Task("t4", "evidence", "“İşçilər səhv gateway alır və internet yavaşdır.” Ən düzgün addım hansıdır?", kind="choice",
             options=("Bütün kompüterlərə static IP vermək", "192.168.10.99 cihazının fiziki portunu tapıb ayırmaq və DHCP snooping qurmaq",
                      "DNS serveri dəyişmək", "Router-i yenidən başlatmaq"), correct=1,
             evidence="ipconfig /all (işçi PC-si):\n   IPv4 Address . . . : 192.168.10.143\n   Default Gateway . . : 192.168.10.99\n   DHCP Server . . . . : 192.168.10.99",
             explanation="İşçi ünvanı saxta serverdən alıb. Cihaz switch MAC cədvəli ilə tapılır və ayrılır, təkrarlanmasın deyə DHCP snooping qurulur."),
    ),
    packet_tracer=(
        "Switch-ə Server və 2 PC qoşun. Server: 192.168.10.5/24 (static).",
        "Server → Services → DHCP: On, Default Gateway 192.168.10.1, DNS 192.168.10.53, Start IP 192.168.10.100 → Save.",
        "Simulation rejimində filtrdə yalnız DHCP saxlayın.",
        "PC0 → IP Configuration → DHCP seçin və DORA-nın 4 paketini bir-bir açın.",
        "Hər paketdə Source/Destination IP-yə baxın: Discover 0.0.0.0 → 255.255.255.255.",
        "PC0-da ipconfig /all ilə DHCP Server sətrini yoxlayın.",
    ),
    real_tools=(
        ("Windows CMD", "ipconfig /all", "DHCP server, lease vaxtı, gateway, DNS"),
        ("Windows CMD", "ipconfig /renew", "Yeni DORA (yalnız öz cihazında və icazəli şəbəkədə)"),
        ("Wireshark", "dhcp", "Discover, Offer, Request, ACK"),
    ),
    capture=(
        P(1, "0.000", "0.0.0.0", "255.255.255.255", "DHCP", 342, "DHCP Discover - Transaction ID 0x3f2a1b9c",
          ("IPv4", ("Source: 0.0.0.0", "Destination: 255.255.255.255")), ("UDP", ("Source port: 68", "Destination port: 67")),
          ("DHCP", ("Message type: Discover (1)", "Client MAC: 00:1a:2b:3c:4d:25"))),
        P(2, "0.012", "192.168.10.5", "255.255.255.255", "DHCP", 342, "DHCP Offer - 192.168.10.25",
          ("IPv4", ("Source: 192.168.10.5", "Destination: 255.255.255.255")), ("UDP", ("Source port: 67", "Destination port: 68")),
          ("DHCP", ("Message type: Offer (2)", "Your IP: 192.168.10.25", "Router (gateway): 192.168.10.1", "DNS: 192.168.10.53", "Lease time: 8 hours", "Server identifier: 192.168.10.5"))),
        P(3, "0.014", "192.168.10.99", "255.255.255.255", "DHCP", 342, "DHCP Offer - 192.168.10.143",
          ("IPv4", ("Source: 192.168.10.99", "Destination: 255.255.255.255")), ("UDP", ("Source port: 67", "Destination port: 68")),
          ("DHCP", ("Message type: Offer (2)", "Your IP: 192.168.10.143", "Router (gateway): 192.168.10.99", "DNS: 192.168.10.99", "Lease time: 30 days", "Server identifier: 192.168.10.99"))),
        P(4, "0.020", "0.0.0.0", "255.255.255.255", "DHCP", 342, "DHCP Request - 192.168.10.25",
          ("DHCP", ("Message type: Request (3)", "Requested IP: 192.168.10.25", "Server identifier: 192.168.10.5"))),
        P(5, "0.031", "192.168.10.5", "255.255.255.255", "DHCP", 342, "DHCP ACK - 192.168.10.25",
          ("DHCP", ("Message type: ACK (5)", "Your IP: 192.168.10.25", "Lease time: 8 hours"))),
    ),
    platform=(("Log Explorer — şəbəkə logları", "/logs"),),
)

DNS_WEB = Module(
    key="dns-web", num=5, title="DNS and Web Server", title_az="DNS və Web server", icon="🔎",
    summary="Brauzerdə ünvan yazıb Enter basandan səhifə açılana qədər: DNS sorğusu, A/MX/CNAME qeydləri, HTTP/HTTPS və status kodları.",
    lessons=(
        Lesson("dns", "DNS", (
            Section("Ad IP-yə necə çevrilir?",
                    "Kompüter əvvəlcə öz keşinə baxır, sonra DNS serverə sorğu göndərir (UDP 53). Server bilmirsə, root → .local/.com → "
                    "domen serverlərindən addım-addım soruşur və cavabı keşləyir. Qeyd tipləri: A (IPv4), AAAA (IPv6), CNAME (ləqəb), "
                    "MX (mail server), PTR (IP → ad).",
                    "DNS telefon kitabçasıdır: adı deyirsiniz, nömrəni (IP) verir.",
                    "nslookup intranet.netlab.local → 192.168.20.80"),
        )),
        Lesson("web", "Web server: HTTP və HTTPS", (
            Section("Sorğu və cavab",
                    "Brauzer TCP 80 (HTTP) və ya 443 (HTTPS) portuna qoşulur və GET sorğusu göndərir. Server status kodu ilə cavab verir: "
                    "200 OK, 301/302 yönləndirmə, 403 qadağandır, 404 tapılmadı, 500 server xətası. HTTPS trafiki TLS ilə şifrələnir — "
                    "Wireshark-da məzmun görünmür, yalnız server adı (SNI) görünür.",
                    "HTTP açıqcadır — poçtalyon da oxuya bilər; HTTPS möhürlü zərfdir.",
                    "Login səhifəsi HTTP ilə açılırsa, parol şəbəkədə açıq mətnlə gedir."),
        )),
        Lesson("soc", "SOC baxışı: DNS logları", (
            Section("Şübhəli DNS əlamətləri",
                    "DNS logları hər kəsin hansı domenlərə müraciət etdiyini göstərir. Şübhəli əlamətlər: yeni qeydiyyatlı və ya təsadüfi "
                    "görünüşlü domenlər (x7k2q9.example), bir hostdan qısa müddətdə çoxlu NXDOMAIN, çox uzun subdomain-lər. "
                    "Daxili DNS-ə dəyişiklik edilməsi də (saxta A qeydi) istifadəçiləri saxta sayta yönəldə bilər.",
                    "DNS logu binanın giriş jurnalıdır: kim hara getdiyini göstərir.",
                    "Bir kompüter hər 60 saniyədə qeyri-adi domenə sorğu göndərirsə, bu, zərərli proqramın idarəetmə serverini axtarması ola bilər."),
        )),
    ),
    questions=(
        Question("q1", "Hansı DNS qeydi mail serveri göstərir?", ("A", "CNAME", "MX", "PTR"), 2, "MX (Mail eXchanger) domenin poçt serverini göstərir."),
        Question("q2", "HTTPS hansı portu işlədir?", ("80", "443", "53", "25"), 1, "HTTPS = TCP 443."),
        Question("q3", "404 status kodu nə deməkdir?", ("Uğurlu", "Səhifə tapılmadı", "Server xətası", "Yönləndirmə"), 1, "404 Not Found."),
        Question("q4", "IP ilə sayt açılır, adla açılmır. Problem harada ola bilər?", ("Kabeldə", "DNS-də", "Gateway-də", "Web serverdə"), 1,
                 "IP ilə işləməsi şəbəkənin və serverin sağlam olduğunu göstərir; ad → IP çevrilməsi (DNS) işləmir."),
    ),
    tasks=(
        Task("t1", "terminal", "intranet.netlab.local hansı IP ünvanına uyğundur?", accept=("192.168.20.80",), hint="Terminalda: nslookup intranet.netlab.local",
             explanation="DNS serveri (192.168.10.53) A qeydini qaytarır: 192.168.20.80."),
        Task("t2", "capture", "Capture-da HTTP cavabının status kodu nədir?", accept=("200", "200 ok"), hint="Filtr: http",
             explanation="Paket 5: HTTP/1.1 200 OK — səhifə uğurla qaytarıldı."),
        Task("t3", "capture", "DNS sorğusu hansı protokol və portla gedir?", kind="choice", options=("TCP 80", "UDP 53", "TCP 443", "UDP 67"),
             correct=1, hint="Filtr: dns — UDP başlığına baxın", explanation="DNS sorğusu UDP, destination port 53."),
        Task("t4", "evidence", "“Intranet saytı adla açılmır.” Problem nədədir?", kind="choice",
             options=("Web server sönüb", "DNS-də intranet.netlab.local qeydi yoxdur və ya silinib", "Gateway səhvdir", "Brauzer köhnədir"), correct=1,
             evidence="C:\\> ping 192.168.20.80        → Reply from 192.168.20.80: TTL=63\n"
                      "C:\\> nslookup intranet.netlab.local\nServer:  srv-dns.netlab.local\nAddress: 192.168.10.53\n"
                      "*** srv-dns.netlab.local can't find intranet.netlab.local: Non-existent domain",
             explanation="Server IP ilə cavab verir (şəbəkə və server sağlamdır), DNS isə NXDOMAIN qaytarır — A qeydi yoxdur. Həll: DNS-də qeydi bərpa etmək "
                         "və kimin sildiyini audit logundan yoxlamaq."),
    ),
    packet_tracer=(
        "Switch-ə 1 PC və 2 Server qoşun: DNS server 192.168.10.53, Web server 192.168.20.80 (və ya eyni şəbəkədə).",
        "DNS server → Services → DNS: On, Name intranet.netlab.local, Type A Record, Address web serverin IP-si → Add.",
        "PC-də DNS Server xanasına 192.168.10.53 yazın.",
        "Simulation rejimində filtrdə DNS, HTTP saxlayın; PC → Web Browser → http://intranet.netlab.local.",
        "Əvvəl DNS sorğu/cavabını, sonra HTTP GET və cavabını açıb baxın.",
        "DNS qeydini silib yenidən yoxlayın — “Host Name Unresolved” xətasını görün.",
    ),
    real_tools=(
        ("Windows CMD", "nslookup example.com", "Domenin IP ünvanı və cavab verən DNS server"),
        ("Windows CMD", "nslookup -type=mx example.com", "Domenin mail serverləri"),
        ("Windows CMD", "ipconfig /displaydns", "DNS keşi"),
        ("Wireshark", "dns || http", "DNS sorğuları və HTTP trafiki"),
    ),
    capture=(
        P(1, "0.000", "192.168.10.25", "192.168.10.53", "DNS", 80, "Standard query 0x1a2b A intranet.netlab.local",
          ("IPv4", ("Source: 192.168.10.25", "Destination: 192.168.10.53")), ("UDP", ("Source port: 54012", "Destination port: 53")),
          ("DNS", ("Transaction ID: 0x1a2b", "Query: intranet.netlab.local type A, class IN"))),
        P(2, "0.003", "192.168.10.53", "192.168.10.25", "DNS", 96, "Standard query response 0x1a2b A intranet.netlab.local A 192.168.20.80",
          ("UDP", ("Source port: 53", "Destination port: 54012")),
          ("DNS", ("Transaction ID: 0x1a2b", "Answer: intranet.netlab.local A 192.168.20.80 (TTL 3600)"))),
        P(3, "0.010", "192.168.10.25", "192.168.20.80", "TCP", 66, "50123 → 80 [SYN] Seq=0",
          ("TCP", ("Source port: 50123", "Destination port: 80", "Flags: SYN"))),
        P(4, "0.015", "192.168.10.25", "192.168.20.80", "HTTP", 410, "GET /index.html HTTP/1.1",
          ("TCP", ("Source port: 50123", "Destination port: 80")),
          ("HTTP", ("GET /index.html HTTP/1.1", "Host: intranet.netlab.local", "User-Agent: Mozilla/5.0"))),
        P(5, "0.021", "192.168.20.80", "192.168.10.25", "HTTP", 1250, "HTTP/1.1 200 OK (text/html)",
          ("TCP", ("Source port: 80", "Destination port: 50123")),
          ("HTTP", ("HTTP/1.1 200 OK", "Server: nginx", "Content-Type: text/html"))),
    ),
    platform=(("Ssenari SCN-07 — Suspicious Web Activity", "/learning/scenarios/SCN-07"),),
)

HOME = Module(
    key="home-router", num=6, title="Home Router and Access Point", title_az="Ev router-i və access point", icon="📶",
    summary="Ev router-i bir qutuda router, switch, Wi-Fi, DHCP və NAT-dır. Private/public IP, NAT/PAT və Wi-Fi təhlükəsizliyi.",
    lessons=(
        Lesson("box", "Bir qutuda 5 cihaz", (
            Section("Ev router-i nədən ibarətdir?",
                    "Ev router-i eyni anda: router (ev şəbəkəsi ↔ provayder), switch (LAN portları), access point (Wi-Fi), DHCP server "
                    "(cihazlara 192.168.x paylayır) və NAT (hamını bir public IP arxasında internetə çıxarır). WAN portu provayderə, "
                    "LAN portları ev cihazlarına baxır.",
                    "Ev router-i çoxfunksiyalı mətbəx kombaynıdır: bir qutuda bir neçə alət.",
                    "Router-in admin səhifəsində WAN IP 198.51.100.7, LAN IP 192.168.10.1 görünür."),
        )),
        Lesson("nat", "NAT və PAT", (
            Section("Bir public IP — çox cihaz",
                    "Private ünvanlar internetdə marşrutlaşdırılmır. PAT (NAT overload) hər daxili bağlantını public IP + ayrıca port "
                    "nömrəsinə tərcümə edir və cədvəldə saxlayır; cavab gələndə geri tərcümə edir. Kənardan baxanda bütün ev bir IP kimi görünür.",
                    "NAT ofisin qəbul masasıdır: bütün məktublar ofisin ünvanı ilə gedir, cavab gələndə katibə hansı otağa aid olduğunu bilir.",
                    "192.168.10.25:50123 → 198.51.100.7:61001 → 203.0.113.10:443"),
        )),
        Lesson("wifi", "Wi-Fi və təhlükəsizlik", (
            Section("SSID, şifrələmə və risklər",
                    "SSID şəbəkənin adıdır. Şifrələmə: WPA2 və ya WPA3 (WEP və açıq şəbəkə təhlükəlidir). Defolt admin parolu dəyişdirilməli, "
                    "WPS söndürülməli, qonaq şəbəkəsi ayrılmalıdır. 2.4 GHz uzağa çatır, 5 GHz daha sürətlidir; qonşu şəbəkələrlə eyni kanal sürəti azaldır.",
                    "Açıq Wi-Fi qapısı açıq qalmış evdir.",
                    "Kafedə “Free_WiFi” adlı saxta access point (evil twin) qurub insanların trafikini dinləmək olar — VPN və HTTPS qoruyur."),
        )),
    ),
    questions=(
        Question("q1", "İnternetdəki server ev kompüterinizin hansı ünvanını görür?", ("192.168.10.25", "Router-in public IP-si", "MAC ünvanını", "127.0.0.1"), 1,
                 "NAT sayəsində kənardan yalnız router-in public (WAN) IP-si görünür."),
        Question("q2", "Hansı Wi-Fi təhlükəsizlik rejimi tövsiyə olunur?", ("WEP", "Açıq şəbəkə", "WPA2/WPA3", "WPS"), 2, "WEP sındırılıb; WPA2/WPA3 istifadə edin."),
        Question("q3", "PAT bir neçə daxili cihazı necə ayırır?", ("MAC ilə", "Port nömrələri ilə", "VLAN ilə", "DNS ilə"), 1, "Hər bağlantıya ayrıca public port verilir."),
        Question("q4", "Ev router-inin hansı portu provayderə qoşulur?", ("LAN1", "WAN/Internet", "Console", "USB"), 1, "WAN portu provayderə baxır."),
    ),
    tasks=(
        Task("t1", "evidence", "Bu NAT cədvəlinə görə 203.0.113.10 serveri 192.168.10.31-in bağlantısını hansı ünvan:port kimi görür?",
             accept=("198.51.100.7:61002",),
             evidence="Router# show ip nat translations\nPro  Inside local          Inside global          Outside global\n"
                      "tcp  192.168.10.25:50123   198.51.100.7:61001     203.0.113.10:443\n"
                      "tcp  192.168.10.31:51877   198.51.100.7:61002     203.0.113.10:443",
             explanation="Inside local 192.168.10.31:51877 → Inside global 198.51.100.7:61002. Server yalnız public IP və tərcümə olunmuş portu görür."),
        Task("t2", "terminal", "tracert 203.0.113.10 — ofisdən çıxandan sonra ilk hop (provayderin gateway-i) hansı IP-dir?", accept=("198.51.100.1",),
             hint="Terminalda: tracert 203.0.113.10", explanation="Hop 1 — R1 (192.168.10.1), hop 2 — provayder (198.51.100.1)."),
        Task("t3", "evidence", "“Wi-Fi qoşuludur, internet yoxdur.” Problem harada axtarılmalıdır?", kind="choice",
             options=("Kompüterin Wi-Fi kartında", "Router-in WAN tərəfində / provayderdə", "DNS keşində", "Brauzerdə"), correct=1,
             evidence="C:\\> ping 192.168.10.1   → Reply from 192.168.10.1: TTL=255\n"
                      "C:\\> ping 203.0.113.10  → Request timed out.\n"
                      "Router status: WAN — Disconnected (PPPoE authentication failed)",
             explanation="Gateway cavab verir (Wi-Fi və LAN sağlamdır), internet yoxdur və WAN “Disconnected”-dir: problem router-provayder əlaqəsindədir."),
        Task("t4", "evidence", "Router-in hansı ayarı ilk növbədə düzəldilməlidir?", kind="choice",
             options=("SSID adı", "Wi-Fi kanalı", "Defolt admin parolu (admin/admin) və WPS", "DHCP lease vaxtı"), correct=2,
             evidence="Router audit:\n  Admin login: admin / admin (factory default)\n  WPS: Enabled\n  Wi-Fi security: WPA2-PSK (AES)\n  Remote management: Off",
             explanation="Defolt admin parolu ilə router-i istənilən şəxs idarə edə bilər; WPS PIN hücumuna açıqdır. Əvvəl bunlar düzəldilir."),
    ),
    packet_tracer=(
        "Home Router (WRT300N), 1 PC (kabel) və 1 Laptop (Wi-Fi kartı ilə) qoyun.",
        "Router GUI → Setup: LAN IP 192.168.10.1, DHCP On.",
        "Wireless → SSID: NetLab-Ofis, Security: WPA2 Personal, parol yazın.",
        "Laptop → PC Wireless → şəbəkəni seçib parolla qoşulun, ipconfig ilə DHCP ünvanını yoxlayın.",
        "Router-in Internet portunu provayder router-inə qoşub NAT tərcüməsini Simulation-da izləyin.",
    ),
    real_tools=(
        ("Windows CMD", "netsh wlan show interfaces", "Qoşulduğunuz SSID, kanal, siqnal, şifrələmə"),
        ("Windows CMD", "ipconfig", "Ev şəbəkəsindəki private IP və gateway"),
        ("Brauzer", "http://192.168.1.1", "Öz router-inizin admin səhifəsi (yalnız öz cihazınız)"),
    ),
    platform=(("Ssenari SCN-05 — Possible C2 Traffic", "/learning/scenarios/SCN-05"),),
)

MODULES_B = (DHCP, DNS_WEB, HOME)

"""Networking track, modules 1-3: foundations, hub vs switch, routing and subnetting.

Lab network used by every module (it matches the simulated terminal in the frontend):
  office LAN 192.168.10.0/24  - PC-ANALYST .25 (MAC 00-1A-2B-3C-4D-25), router R1 .1 (00-0C-29-AA-10-01),
                                DHCP server .5, DNS server .53, accounting PC .31
  server LAN 192.168.20.0/24  - R1 .1, intranet web .80, mail .25, ftp .21 (Linux, TTL 64)
  internet                    - office public IP 198.51.100.7, www.example.com = 203.0.113.10
"""
from app.training.networking.model import P, Lesson, Module, Question, Section, Task

BC = "ff-ff-ff-ff-ff-ff"

FOUNDATIONS = Module(
    key="foundations", num=1, title="Network Foundations", title_az="Şəbəkənin bünövrəsi", icon="🌐",
    summary="Şəbəkənin hissələri, IP və MAC ünvanı, ARP, port, TCP/UDP və ping/TTL — bütün kursun əlifbası.",
    lessons=(
        Lesson("network", "Şəbəkə nədir?", (
            Section("Şəbəkənin 4 hissəsi",
                    "Hər şəbəkədə dörd şey var: son cihazlar (PC, telefon, server — məlumat orada yaranır və bitir), "
                    "ara cihazlar (switch, router, access point — məlumatı daşıyır), media (UTP kabel, fiber, Wi-Fi) və "
                    "protokollar (Ethernet, IP, TCP — danışıq qaydaları).",
                    "Şəbəkə poçt sistemi kimidir: evlər, poçtalyon, yollar və zərfin necə yazılacağı barədə qaydalar.",
                    "Evdə telefonunuz (son cihaz) Wi-Fi (media) ilə router-ə (ara cihaz) qoşulur."),
            Section("LAN, WAN, client və server",
                    "LAN bir bina və ya ofisi, WAN isə şəhər və ölkələri birləşdirir; ən böyük WAN internetdir. "
                    "Client sorğu göndərir (brauzer), server cavab verir (veb server). Server adətən sabit (static) IP ilə 7/24 işləyir.",
                    "Client restoranda sifariş verən müştəridir, server isə sifarişi hazırlayan mətbəx.",
                    "Universitetin kompüter otağı LAN-dır; bankın Bakı və Gəncə filiallarını birləşdirən şəbəkə WAN-dır."),
        )),
        Lesson("addresses", "IP, MAC və ARP", (
            Section("IP ünvanı",
                    "IPv4 ünvanı 32 bitdir və 4 ədədlə yazılır: 192.168.10.25. Subnet mask (məs. /24) hansı hissənin şəbəkə, "
                    "hansının host olduğunu göstərir. Private aralıqlar (10.x, 172.16–31.x, 192.168.x) yalnız daxili şəbəkədədir; "
                    "169.254.x.x (APIPA) görürsünüzsə, kompüter DHCP-dən ünvan ala bilməyib.",
                    "IP poçt ünvanıdır: şəhər-küçə (şəbəkə) və ev nömrəsi (host).",
                    "192.168.10.25 və 192.168.10.31 eyni “küçədədir”; 192.168.20.80 başqa küçədir — ora router lazımdır."),
            Section("MAC ünvanı və ARP",
                    "MAC şəbəkə kartının 48 bitlik fiziki ünvanıdır (00-1A-2B-3C-4D-25). Lokal şəbəkədə frame MAC-a görə çatdırılır. "
                    "ARP “bu IP kimindir?” sualını bütün şəbəkəyə (broadcast, ff-ff-ff-ff-ff-ff) verir, sahibi öz MAC-ı ilə cavab verir; "
                    "nəticə ARP cədvəlinə yazılır (arp -a).",
                    "IP — yaşadığınız ünvan, MAC — pasport nömrəniz. ARP sinifdə “Aysel kimdir?” deyə soruşmaq kimidir.",
                    "Kompüter gateway-ə ilk dəfə paket göndərəndə əvvəlcə ARP ilə onun MAC-ını öyrənir."),
        )),
        Lesson("ports", "Port, TCP/UDP və ping", (
            Section("Port, TCP və UDP",
                    "IP kompüteri tapır, port isə kompüterdəki proqramı: HTTP 80, HTTPS 443, DNS 53, SMTP 25, FTP 21, SSH 22. "
                    "TCP etibarlıdır (3-way handshake: SYN, SYN-ACK, ACK; itən paket yenidən göndərilir), UDP sürətlidir, təsdiq gözləmir (DNS, video zəng).",
                    "IP binanın ünvanıdır, port mənzil nömrəsi. TCP sifarişli məktubdur, UDP adi açıqca.",
                    "Brauzer 50123 kimi təsadüfi portdan serverin 443 portuna qoşulur."),
            Section("ICMP, ping və TTL",
                    "ping ICMP Echo Request göndərir və Echo Reply gözləyir. TTL hər router-dən keçəndə 1 azalır; 0 olanda paket atılır. "
                    "Başlanğıc TTL adətən Linux-da 64, Windows-da 128-dir — cavabdakı TTL-dən neçə router keçildiyini təxmin etmək olar. "
                    "tracert bu xüsusiyyətlə yolu addım-addım göstərir.",
                    "TTL paketin “yanacağı”dır: hər router bir litr yandırır.",
                    "Linux serverdən TTL=63 gəlirsə: 64 − 63 = 1 router keçilib."),
        )),
    ),
    questions=(
        Question("q1", "Switch, router və access point hansı qrupa aiddir?",
                 ("Son cihazlar", "Ara cihazlar", "Media", "Protokollar"), 1,
                 "Onlar məlumatı daşıyan ara (intermediary) cihazlardır; məlumat son cihazlarda yaranır."),
        Question("q2", "Kompüter 169.254.12.7 ünvanı alıb. Bu nə deməkdir?",
                 ("Public IP alıb", "DHCP server-dən cavab gəlməyib (APIPA)", "IPv6 ünvanıdır", "Gateway ünvanıdır"), 1,
                 "169.254.x.x APIPA-dır: Windows DHCP cavabı almayanda özünə bu ünvanı verir."),
        Question("q3", "ARP nə üçündür?",
                 ("Domen adını IP-yə çevirir", "IP ünvanına uyğun MAC ünvanını tapır", "IP ünvanı paylayır", "Paketi şifrələyir"), 1,
                 "ARP lokal şəbəkədə IP → MAC uyğunluğunu tapır; ad → IP işini DNS görür."),
        Question("q4", "DNS adətən hansı protokol və portla işləyir?",
                 ("TCP 80", "UDP 53", "TCP 21", "UDP 25"), 1, "DNS sorğuları əsasən UDP 53 ilə gedir."),
        Question("q5", "Linux serverdən TTL=62 cavabı gəlir. Neçə router keçilib?",
                 ("0", "1", "2", "62"), 2, "Linux 64 ilə başlayır: 64 − 62 = 2 router."),
    ),
    tasks=(
        Task("t1", "terminal", "Analitik kompüterinin default gateway ünvanı nədir?", kind="text",
             accept=("192.168.10.1",), hint="Terminalda: ipconfig",
             explanation="ipconfig çıxışında “Default Gateway . . . : 192.168.10.1” sətri — bu, R1 router-idir."),
        Task("t2", "terminal", "Gateway-in (192.168.10.1) MAC ünvanı nədir?", kind="text",
             accept=("00-0c-29-aa-10-01", "00:0c:29:aa:10:01", "000c.29aa.1001"), hint="Əvvəl ping 192.168.10.1, sonra arp -a",
             explanation="ping zamanı kompüter ARP ilə gateway-in MAC-ını öyrəndi və arp -a cədvəlinə yazdı: 00-0c-29-aa-10-01."),
        Task("t3", "capture", "ARP Request (paket 1) hansı MAC ünvanına göndərilir?", kind="text",
             accept=(BC, "ff:ff:ff:ff:ff:ff", "ffff.ffff.ffff", "broadcast"), hint="Capture-da filtr: arp",
             explanation="ARP Request broadcast-dır (ff-ff-ff-ff-ff-ff): IP-nin sahibini hələ bilmirik, ona görə hamıdan soruşuruq."),
        Task("t4", "terminal", "ping 192.168.20.80 — cavabda TTL neçədir?", kind="text", accept=("63",),
             hint="Terminalda: ping 192.168.20.80",
             explanation="Intranet serveri Linux-dur (TTL 64) və arada 1 router (R1) var: 64 − 1 = 63."),
        Task("t5", "capture", "“Ofisdə iki kompüter növbə ilə əlaqəni itirir.” Capture-da hansı IP ünvanına iki fərqli MAC cavab verir?",
             kind="text", accept=("192.168.10.31",), hint="Filtr: arp — paket 7 və 8-i müqayisə edin",
             explanation="192.168.10.31 üçün iki fərqli MAC cavab verir — bu IP konflikti (iki cihaz eyni IP-ni işlədir) əlaməti, "
                         "həm də ARP spoofing ola bilər. SOC baxışı: yeni MAC-ın sahibi tapılmalıdır."),
        Task("t6", "evidence", "Bu vəziyyətin ən ehtimal olunan səbəbi nədir?", kind="choice",
             options=("Kabel qırılıb", "İki cihaz eyni IP ünvanını işlədir (IP konflikti)", "DNS server işləmir", "Port 80 bağlıdır"),
             correct=1, evidence="Windows System log: Event ID 4199 — The system detected an address conflict for IP address "
                                 "192.168.10.31 with the system having network hardware address 00-1A-2B-77-01-99.",
             explanation="Windows 4199 hadisəsi açıq şəkildə IP konfliktini göstərir. Həll: hansı cihazın static IP verildiyi tapılır, "
                         "IP-lər DHCP ilə idarə olunur."),
    ),
    packet_tracer=(
        "2 PC və 1 switch (2960) qoyun, Copper Straight-Through kabellə qoşun.",
        "PC0: 192.168.10.10/24, PC1: 192.168.10.20/24 (Desktop → IP Configuration).",
        "Simulation rejiminə keçin, Edit Filters-də yalnız ARP və ICMP saxlayın.",
        "PC0 Command Prompt: ping 192.168.10.20 — Capture/Forward ilə addım-addım irəliləyin.",
        "ARP paketinə klikləyin: Destination MAC = FFFF.FFFF.FFFF olduğunu görün.",
        "PC0-da arp -a yazın: PC1-in IP ↔ MAC sətri yaranıb.",
    ),
    real_tools=(
        ("Windows CMD", "ipconfig /all", "IP, mask, gateway, DNS, MAC və DHCP server"),
        ("Windows CMD", "arp -a", "ARP cədvəli: IP ↔ MAC"),
        ("Windows CMD", "ping 8.8.8.8", "İnternetə çıxış və TTL"),
        ("Windows CMD", "tracert 8.8.8.8", "Paketin keçdiyi router-lər"),
        ("Wireshark", "arp || icmp", "ARP və ping paketləri"),
    ),
    capture=(
        P(1, "0.000", "00:1a:2b:3c:4d:25", BC.replace("-", ":"), "ARP", 42, "Who has 192.168.10.1? Tell 192.168.10.25",
          ("Ethernet II", ("Destination: ff:ff:ff:ff:ff:ff (Broadcast)", "Source: 00:1a:2b:3c:4d:25", "Type: ARP (0x0806)")),
          ("ARP", ("Opcode: request (1)", "Sender MAC: 00:1a:2b:3c:4d:25", "Sender IP: 192.168.10.25", "Target MAC: 00:00:00:00:00:00", "Target IP: 192.168.10.1"))),
        P(2, "0.001", "00:0c:29:aa:10:01", "00:1a:2b:3c:4d:25", "ARP", 60, "192.168.10.1 is at 00:0c:29:aa:10:01",
          ("Ethernet II", ("Destination: 00:1a:2b:3c:4d:25", "Source: 00:0c:29:aa:10:01", "Type: ARP (0x0806)")),
          ("ARP", ("Opcode: reply (2)", "Sender MAC: 00:0c:29:aa:10:01", "Sender IP: 192.168.10.1", "Target IP: 192.168.10.25"))),
        P(3, "0.002", "192.168.10.25", "192.168.20.80", "ICMP", 74, "Echo (ping) request id=0x0001, seq=1, ttl=128",
          ("Ethernet II", ("Destination: 00:0c:29:aa:10:01 (R1)", "Source: 00:1a:2b:3c:4d:25")),
          ("IPv4", ("Source: 192.168.10.25", "Destination: 192.168.20.80", "TTL: 128", "Protocol: ICMP (1)")),
          ("ICMP", ("Type: 8 (Echo request)", "Sequence: 1"))),
        P(4, "0.004", "192.168.20.80", "192.168.10.25", "ICMP", 74, "Echo (ping) reply id=0x0001, seq=1, ttl=63",
          ("Ethernet II", ("Destination: 00:1a:2b:3c:4d:25", "Source: 00:0c:29:aa:10:01 (R1)")),
          ("IPv4", ("Source: 192.168.20.80", "Destination: 192.168.10.25", "TTL: 63", "Protocol: ICMP (1)")),
          ("ICMP", ("Type: 0 (Echo reply)", "Sequence: 1"))),
        P(5, "1.120", "192.168.10.25", "192.168.10.53", "DNS", 80, "Standard query A intranet.netlab.local",
          ("IPv4", ("Source: 192.168.10.25", "Destination: 192.168.10.53")),
          ("UDP", ("Source port: 53311", "Destination port: 53")),
          ("DNS", ("Query: intranet.netlab.local type A",))),
        P(6, "1.121", "00:1a:2b:3c:4d:25", BC.replace("-", ":"), "ARP", 42, "Who has 192.168.10.31? Tell 192.168.10.25",
          ("ARP", ("Opcode: request (1)", "Target IP: 192.168.10.31"))),
        P(7, "1.122", "00:1a:2b:3c:4d:31", "00:1a:2b:3c:4d:25", "ARP", 60, "192.168.10.31 is at 00:1a:2b:3c:4d:31",
          ("ARP", ("Opcode: reply (2)", "Sender MAC: 00:1a:2b:3c:4d:31", "Sender IP: 192.168.10.31"))),
        P(8, "1.123", "00:1a:2b:77:01:99", "00:1a:2b:3c:4d:25", "ARP", 60, "192.168.10.31 is at 00:1a:2b:77:01:99 (duplicate use of 192.168.10.31 detected!)",
          ("ARP", ("Opcode: reply (2)", "Sender MAC: 00:1a:2b:77:01:99", "Sender IP: 192.168.10.31")),
          ("Expert Info", ("Duplicate IP address configured (192.168.10.31)",))),
    ),
    platform=(("Log Explorer — şəbəkə logları", "/logs"),),
)

SWITCHING = Module(
    key="switching", num=2, title="Hub vs Switch", title_az="Hub və Switch", icon="🔀",
    summary="Hub hər şeyi hamıya göndərir, switch MAC cədvəli ilə yalnız lazım olan porta. Broadcast domeni, port security və MAC flooding.",
    lessons=(
        Lesson("hub", "Hub", (
            Section("Hub necə işləyir?",
                    "Hub Layer 1 cihazıdır: bir portdan gələn siqnalı bütün digər portlara təkrarlayır. Bütün cihazlar eyni "
                    "collision domain-də olur, eyni anda yalnız biri danışa bilər, toqquşmalar (collision) sürəti azaldır. "
                    "Hər kəs başqalarının trafikini görür — bu həm də təhlükəsizlik riskidir.",
                    "Hub otaqda hamıya ucadan deyilən sözdür: hamı eşidir, iki nəfər eyni anda danışsa, heç kim başa düşmür.",
                    "Köhnə ofisdə hub-a qoşulmuş kompüterdə Wireshark açan şəxs başqalarının trafikini də görə bilərdi."),
        )),
        Lesson("switch", "Switch və MAC cədvəli", (
            Section("MAC cədvəli: öyrən, göndər, sel et",
                    "Switch Layer 2 cihazıdır. Gələn frame-in Source MAC-ını həmin portla birlikdə MAC cədvəlinə yazır (learn). "
                    "Destination MAC cədvəldə varsa, frame yalnız o porta gedir (forward); yoxdursa və ya broadcast-dırsa, "
                    "bütün portlara göndərilir (flood). Hər port ayrıca collision domain-dir.",
                    "Switch hər sakinin mənzilini yadda saxlayan qapıçıdır: məktubu yalnız lazım olan qapıya aparır.",
                    "show mac address-table əmrində 0011.2233.4455 → Fa0/3 görürsünüzsə, o cihaza gedən frame yalnız Fa0/3-ə çıxır."),
            Section("Broadcast domeni",
                    "Switch broadcast-ı (məs. ARP Request) yenə bütün portlara ötürür — bütün switch bir broadcast domenidir. "
                    "Broadcast domenini router və ya VLAN bölür (Mövzu 9).",
                    "Bina daxilindəki elan hamıya çatır, qonşu binaya yox.",
                    "100 kompüterli düz şəbəkədə ARP və DHCP broadcast-ları hamını yükləyir — ona görə şəbəkə VLAN-lara bölünür."),
        )),
        Lesson("security", "SOC baxışı: port security", (
            Section("MAC flooding və port security",
                    "Hücumçu minlərlə saxta MAC göndərib switch-in cədvəlini doldura bilər (MAC flooding) — switch hub kimi davranıb "
                    "trafiki hamıya sel edir. Müdafiə: port security (porta icazəli MAC sayı, məs. 1). Pozuntu olanda port "
                    "err-disabled vəziyyətinə düşür və log yazılır: %PORT_SECURITY-2-PSECURE_VIOLATION.",
                    "Port security qapıçıya “bu mənzilə yalnız bu sakin girə bilər” siyahısı verməkdir.",
                    "Kimsə iş masasındakı kabeli öz noutbukuna qoşanda port bağlanır və SOC-a xəbərdarlıq gəlir."),
        )),
    ),
    questions=(
        Question("q1", "Switch MAC cədvəlinə hansı ünvanı yazır?",
                 ("Destination MAC", "Source MAC", "Source IP", "Destination IP"), 1,
                 "Switch frame-in göndərənini (Source MAC) gəldiyi portla birlikdə öyrənir."),
        Question("q2", "Destination MAC cədvəldə yoxdursa, switch nə edir?",
                 ("Frame-i atır", "Bütün portlara göndərir (flood), gəldiyi port xaric", "Router-ə göndərir", "Gözləyir"), 1,
                 "Naməlum unicast və broadcast sel edilir; cavab gələndə switch yeni MAC-ı öyrənir."),
        Question("q3", "Hub hansı OSI layer-də işləyir?", ("Layer 1", "Layer 2", "Layer 3", "Layer 7"), 0,
                 "Hub sadəcə elektrik siqnalını təkrarlayır — fiziki layer."),
        Question("q4", "Broadcast domenini nə bölür?", ("Hub", "Switch", "Router və ya VLAN", "Kabel"), 2,
                 "Switch broadcast-ı ötürür; router və VLAN-lar broadcast domenini ayırır."),
    ),
    tasks=(
        Task("t1", "evidence", "Frame-in Destination MAC-ı 0050.7966.6805-dir. Switch onu hansı porta göndərəcək?", kind="text",
             accept=("fa0/5", "fastethernet0/5"),
             evidence="SW1# show mac address-table\n"
                      "Vlan  Mac Address       Type     Ports\n"
                      "  1   0050.7966.6801    DYNAMIC  Fa0/1\n"
                      "  1   0050.7966.6803    DYNAMIC  Fa0/3\n"
                      "  1   0050.7966.6805    DYNAMIC  Fa0/5\n"
                      "  1   000c.29aa.1001    DYNAMIC  Gi0/1",
             explanation="0050.7966.6805 cədvəldə Fa0/5 ilə bağlıdır — frame yalnız Fa0/5-ə gedir (forward)."),
        Task("t2", "evidence", "Destination MAC 0050.7966.6809 olan frame gəlir (eyni cədvəl). Switch nə edəcək?", kind="choice",
             options=("Yalnız Fa0/1-ə göndərəcək", "Frame-i atacaq", "Gəldiyi portdan başqa bütün portlara göndərəcək (flood)", "Router-ə göndərəcək"),
             correct=2, explanation="Bu MAC cədvəldə yoxdur — switch frame-i sel edir; cavab gələndə 0050.7966.6809-u öyrənəcək."),
        Task("t3", "evidence", "“Mühasibatın kompüteri birdən şəbəkədən düşdü.” Logda hansı port bağlanıb?", kind="text",
             accept=("fa0/7", "fastethernet0/7"),
             evidence="%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address 3c52.82e1.77a0 on port FastEthernet0/7.\n"
                      "%PM-4-ERR_DISABLE: psecure-violation error detected on Fa0/7, putting Fa0/7 in err-disable state\n"
                      "%LINK-3-UPDOWN: Interface FastEthernet0/7, changed state to down",
             explanation="Port security pozuntusu Fa0/7-ni err-disabled etdi: porta icazə verilməyən MAC (3c52.82e1.77a0) qoşulub."),
        Task("t4", "evidence", "SOC analitiki kimi ilk addımınız nə olmalıdır?", kind="choice",
             options=("Portu dərhal yenidən açmaq", "3c52.82e1.77a0 cihazının kimə aid olduğunu və niyə qoşulduğunu araşdırmaq",
                      "Port security-ni söndürmək", "Switch-i yenidən başlatmaq"),
             correct=1, explanation="Port təhlükəsizlik səbəbindən bağlanıb. Əvvəl naməlum cihaz araşdırılır (icazəsiz noutbuk, şəxsi router), "
                                    "sonra qərar verilir; portu sadəcə açmaq səbəbi gizlədir."),
    ),
    packet_tracer=(
        "Bir topologiyada hub-a 3 PC, digərində switch-ə 3 PC qoşun.",
        "Simulation rejimində hər iki topologiyada PC0-dan PC2-yə ping göndərin.",
        "Hub-da ICMP-nin bütün PC-lərə çatdığını, switch-də yalnız PC2-yə getdiyini müqayisə edin.",
        "Switch CLI: show mac address-table — öyrənilmiş MAC-ları görün.",
        "Fa0/1-də port security qurun: switchport mode access; switchport port-security; switchport port-security maximum 1.",
        "Başqa PC-ni həmin porta qoşub ping edin, sonra show interfaces status err-disabled ilə nəticəni görün.",
    ),
    real_tools=(
        ("Cisco CLI", "show mac address-table", "Switch-in öyrəndiyi MAC-lar və portlar"),
        ("Cisco CLI", "show port-security interface fa0/1", "Port security vəziyyəti və pozuntular"),
        ("Wireshark", "eth.dst == ff:ff:ff:ff:ff:ff", "Broadcast frame-lər"),
    ),
    platform=(("Alert Queue — şəbəkə alertləri", "/alerts"),),
)

ROUTING = Module(
    key="routing-subnetting", num=3, title="Router, Default Gateway and Subnetting", title_az="Router, gateway və subnetting", icon="🛰️",
    summary="Router şəbəkələri birləşdirir, default gateway “şəbəkədən çıxış qapısıdır”. Subnet mask, CIDR, network və broadcast hesablaması.",
    lessons=(
        Lesson("router", "Router və default gateway", (
            Section("Router nə edir?",
                    "Router Layer 3 cihazıdır: fərqli şəbəkələri birləşdirir və paketi Destination IP-yə görə routing table-dakı ən "
                    "uyğun marşruta göndərir. Hər interfeysi ayrı şəbəkədədir. Router-dən keçəndə IP-lər dəyişmir, MAC-lar isə hər addımda dəyişir.",
                    "Router şəhərlərarası avtovağzaldır: hər sərnişinə hansı yola çıxacağını deyir.",
                    "R1-in Gi0/0 interfeysi 192.168.10.1 (ofis), Gi0/1 interfeysi 192.168.20.1 (serverlər)."),
            Section("Default gateway",
                    "Kompüter hədəfin öz şəbəkəsində olub-olmadığını mask ilə yoxlayır. Başqa şəbəkədədirsə, paketi default gateway-ə "
                    "(router-in ofisdəki interfeysinə) göndərir. Gateway yoxdursa və ya səhvdirsə, kompüter yalnız öz şəbəkəsini görür.",
                    "Gateway binanın çıxış qapısıdır: qapını bilməsəniz, binadan çıxa bilməzsiniz.",
                    "Gateway-i boş olan kompüter qonşu PC-ni ping edir, amma intranet serverini (başqa şəbəkə) yox."),
        )),
        Lesson("subnet", "Subnet mask və CIDR", (
            Section("Network, broadcast, host sayı",
                    "/26 o deməkdir ki, ilk 26 bit şəbəkədir, 6 bit host: 2⁶ = 64 ünvan, istifadə edilən host 64 − 2 = 62. "
                    "Blok ölçüsü 256 − 192 = 64: şəbəkələr .0, .64, .128, .192. 192.168.10.77/26 → network 192.168.10.64, "
                    "broadcast 192.168.10.127, hostlar .65–.126.",
                    "Subnetting böyük torpağı bərabər sahələrə bölməkdir: hər sahənin ilk nömrəsi (network) və son nömrəsi (broadcast) yaşayış üçün deyil.",
                    "/24 = 254 host, /25 = 126, /26 = 62, /27 = 30, /30 = 2 (iki router arası link)."),
        )),
        Lesson("table", "Routing table", (
            Section("Marşrut necə seçilir?",
                    "Routing table-da birbaşa qoşulu (C), statik (S) və dinamik marşrutlar olur. Bir neçə marşrut uyğun gələrsə, "
                    "ən uzun prefiks (ən dəqiq marşrut) qalib gəlir. Heç biri uyğun deyilsə, default route (0.0.0.0/0) işləyir; o da yoxdursa, paket atılır.",
                    "Ən dəqiq ünvan qalib gəlir: “Bakı, Nizami küçəsi 5” “Bakı”dan daha dəqiqdir.",
                    "192.168.20.80 üçün 192.168.20.0/24 marşrutu 0.0.0.0/0-dan üstündür."),
        )),
    ),
    questions=(
        Question("q1", "Kompüter başqa şəbəkədəki hədəfə paketi kimə göndərir?",
                 ("DNS server-ə", "Default gateway-ə", "DHCP server-ə", "Switch-ə broadcast kimi"), 1,
                 "Başqa şəbəkəyə gedən hər paket default gateway-ə (router-ə) verilir."),
        Question("q2", "/27 şəbəkədə neçə istifadə edilə bilən host var?", ("32", "30", "62", "14"), 1, "2⁵ − 2 = 30."),
        Question("q3", "192.168.10.130/26 hansı şəbəkəyə aiddir?", ("192.168.10.64", "192.168.10.128", "192.168.10.192", "192.168.10.0"), 1,
                 "Bloklar .0, .64, .128, .192: 130 → .128 bloku."),
        Question("q4", "Router-dən keçəndə nə dəyişir?", ("Source/Destination IP", "Source/Destination MAC", "Port nömrələri", "Heç nə"), 1,
                 "IP ünvanları uçdan-uca eyni qalır, Ethernet başlığı (MAC-lar) hər hop-da yenidən yazılır."),
        Question("q5", "Routing table-da heç bir uyğun marşrut və default route yoxdursa?", ("Paket flood olunur", "Paket atılır", "DNS-ə göndərilir", "Gateway-ə qayıdır"), 1,
                 "Uyğun marşrut yoxdursa router paketi atır (və ICMP “unreachable” qaytara bilər)."),
    ),
    tasks=(
        Task("t1", "subnet", "192.168.10.77/26 — network ünvanı nədir?", accept=("192.168.10.64",), hint="Subnet kalkulyatorunda yoxlayın",
             explanation="Blok ölçüsü 64: .64–.127 bloku. Network = 192.168.10.64."),
        Task("t2", "subnet", "Eyni şəbəkənin broadcast ünvanı nədir?", accept=("192.168.10.127",),
             explanation="Növbəti blok .128-dən başlayır, deməli broadcast .127-dir."),
        Task("t3", "subnet", "172.16.5.0/28 şəbəkəsində neçə istifadə edilə bilən host var?", accept=("14",),
             explanation="/28 → 4 host biti: 2⁴ − 2 = 14."),
        Task("t4", "terminal", "tracert 192.168.20.80 — birinci addımda (hop 1) hansı IP görünür?", accept=("192.168.10.1",),
             hint="Terminalda: tracert 192.168.20.80",
             explanation="Birinci hop həmişə default gateway-dir (R1, 192.168.10.1)."),
        Task("t5", "evidence", "“Yeni kompüter yalnız öz otağını görür.” Səbəb nədir?", kind="choice",
             options=("DNS server səhvdir", "Default gateway yazılmayıb", "Kabel qırılıb", "MAC ünvanı səhvdir"), correct=1,
             evidence="C:\\> ipconfig\n   IPv4 Address. . . . . . . . . . . : 192.168.10.44\n   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
                      "   Default Gateway . . . . . . . . . :\n\nC:\\> ping 192.168.10.31  → Reply from 192.168.10.31: TTL=128\n"
                      "C:\\> ping 192.168.20.80  → PING: transmit failed. General failure.",
             explanation="Öz şəbəkəsini görür (192.168.10.31 cavab verir), amma gateway boşdur — başqa şəbəkəyə çıxa bilmir. Həll: gateway 192.168.10.1."),
    ),
    packet_tracer=(
        "2911 router, 2 switch və hər switch-ə 1 PC qoyun.",
        "Router: interface g0/0 → ip address 192.168.10.1 255.255.255.0 → no shutdown; g0/1 → 192.168.20.1/24 → no shutdown.",
        "PC0: 192.168.10.10/24, gateway 192.168.10.1. PC1: 192.168.20.10/24, gateway 192.168.20.1.",
        "PC0-dan ping 192.168.20.10 — uğurlu olmalıdır.",
        "Simulation rejimində ICMP-ni router-dən keçərkən açın: Inbound və Outbound PDU-da MAC-ların dəyişdiyini, IP-lərin qaldığını görün.",
        "PC0-da gateway-i silin və ping-i təkrarlayın — nəticəni müqayisə edin.",
    ),
    real_tools=(
        ("Windows CMD", "route print", "Kompüterin routing table-ı və default route"),
        ("Windows CMD", "tracert 192.168.1.1", "Gateway-ə qədər yol"),
        ("Cisco CLI", "show ip route", "Router-in marşrutları (C, S, default)"),
        ("Cisco CLI", "show ip interface brief", "İnterfeyslər, IP-lər və status"),
    ),
    platform=(("Log Explorer — firewall logları", "/logs"),),
)

MODULES_A = (FOUNDATIONS, SWITCHING, ROUTING)

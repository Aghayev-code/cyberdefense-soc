"""Module 5: IPv4 addressing and ARP (from the artifact topic 1, sub-topics 4-10, and more)."""
from __future__ import annotations

from app.training.networking.content_a import FOUNDATIONS as _V1
from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.track import Soc, TrackModule

IP_BASICS = L(
    "ip", "IP ünvanı — məntiqi ünvan",
    "IP — cihazın şəbəkədəki məntiqi ünvanıdır (IPv4: 32 bit, 4 oktet). Subnet mask ünvanın hansı hissəsinin şəbəkə, hansının host olduğunu göstərir.",
    [
        S("IP ünvanı nədir?",
          "IP (Internet Protocol) ünvanı cihazın şəbəkədəki məntiqi ünvanıdır. IPv4 ünvanı 32 bitdir və nöqtələrlə ayrılmış 4 ədəd kimi yazılır. Hər ədəd bir oktetdir: 8 bit, dəyəri 0–255.\n"
          "192.168.1.10 ünvanı ikilik sistemdə belədir: 11000000.10101000.00000001.00001010.",
          "IP ünvanı evin poçt ünvanıdır: məktubun hansı evə çatacağını o müəyyən edir.",
          "Telefonunuz evdəki Wi-Fi-a qoşulanda 192.168.1.x kimi bir ünvan alır, universitetdə isə başqa bir ünvan. Cihaz eynidir, ünvan isə harada olduğunuza görə dəyişir.",
          code="192.168.1.10  =  11000000.10101000.00000001.00001010"),
        S("Şəbəkə hissəsi və host hissəsi",
          "IP ünvanının iki hissəsi var:\n"
          "• Network (şəbəkə) hissəsi — \"hansı küçə?\". Eyni şəbəkədəki bütün cihazlarda eynidir.\n"
          "• Host hissəsi — \"hansı ev?\". Hər cihazda unikaldır.\n"
          "Hansı bitlərin şəbəkəyə, hansının host-a aid olduğunu Subnet Mask göstərir. 255.255.255.0, qısa yazılışda /24, o deməkdir ki, ilk 24 bit (ilk 3 oktet) şəbəkə, son 8 bit host hissəsidir. "
          "192.168.1.10/24 ünvanında şəbəkə 192.168.1.0, host isə .10-dur. Subnetting 6-cı modulda ətraflı hesablanır.",
          "Mask cetvəl kimidir: ünvanın neçə rəqəminin \"küçə adı\", neçəsinin \"ev nömrəsi\" olduğunu göstərir.",
          "192.168.1.10 və 192.168.1.20 eyni küçədədir (192.168.1), bir-birini birbaşa görür. 192.168.2.20 isə başqa küçədədir — ora getmək üçün router (\"küçələrarası körpü\") lazımdır.",
          note="Mask-ı yanlış yazmaq ən çox rast gəlinən konfiqurasiya səhvlərindən biridir: iki cihaz eyni şəbəkədə olsa belə, səhv mask-la bir-birini \"başqa şəbəkədə\" sanır.", kind="warn"),
    ],
    [
        Q("q1", "IPv4 ünvanı neçə bitdir?", ["16", "32", "48", "128"], 1, "IPv4 ünvanı 32 bitdir: 4 oktet × 8 bit. 48 bit MAC ünvanının, 128 bit IPv6-nın uzunluğudur."),
        Q("q2", "192.168.1.10/24 ünvanında şəbəkə ünvanı hansıdır?", ["192.168.0.0", "192.168.1.0", "192.168.1.10", "192.168.1.255"], 1, "/24 ilk 3 okteti şəbəkə edir: 192.168.1, host hissəsi sıfırlananda 192.168.1.0 alınır."),
        Q("q3", "PC0 192.168.1.10/24, PC1 192.168.2.20/24-dür, router yoxdur. Ping nəticəsi necə olar?", ["Uğurlu olar", "Uğursuz olar, çünki onlar fərqli şəbəkələrdədir", "Uğurlu olar, çünki eyni switch-ə qoşulublar", "Yalnız broadcast keçər"], 1, "Mask /24 ilə 192.168.1.x və 192.168.2.x fərqli şəbəkələrdir. Şəbəkələr arası trafik router tələb edir."),
    ],
    [PT("t1-d", "IP ver və eyni şəbəkəni yoxla", "ok", [
        ("do", "PC0 → Desktop → IP Configuration → Static → IPv4: 192.168.1.10. Subnet Mask xanasına klikləyin — 255.255.255.0 avtomatik dolur."),
        ("do", "PC1 üçün: 192.168.1.20 / 255.255.255.0."),
        ("cmd", "PC0 > Command Prompt: ipconfig"),
        ("look", "Çıxışda IPv4 Address və Subnet Mask sətirlərini tapın."),
        ("cmd", "PC0 > Command Prompt: ping 192.168.1.20"),
        ("do", "İndi PC1-in IP-sini 192.168.2.20 edin və ping-i təkrarlayın."),
    ], "Birinci ping uğurlu olur (Reply), ikincisi uğursuz (Request timed out): 192.168.2.20 başqa şəbəkədir və router yoxdur. Sonda PC1-i yenidən 192.168.1.20 edin.")],
)

IPV6_FIRST = L(
    "ipv4-v6", "IPv4 və IPv6 — ilkin müqayisə",
    "IPv4 32 bitdir (192.168.1.10), IPv6 128 bit (2001:db8::10). IPv6-da broadcast yoxdur, ünvan sayı praktiki olaraq tükənməzdir.",
    [
        S("İki versiya yan-yana",
          "IPv4-ün ünvan sayı (~4.3 milyard) bütün cihazlara çatmır. IPv6 bu problemi 128 bitlik ünvanla həll edir. IPv6 17-ci modulda ətraflı öyrənilir, burada yalnız fərqlər verilir.",
          "IPv4 köhnə telefon nömrəsi sistemidir, nömrələr qurtarıb. IPv6 isə rəqəm sayı xeyli artırılmış yeni sistemdir.",
          "Mobil operatorların çoxu telefonlara artıq IPv6 ünvanı verir. Telefonun Wi-Fi ayarlarında həm IPv4, həm də 2a02:… kimi başlayan IPv6 ünvanı görə bilərsiniz.",
          table=[["Xüsusiyyət", "IPv4", "IPv6"],
                 ["Uzunluq", "32 bit", "128 bit"],
                 ["Yazılış", "Onluq, nöqtəli: 192.168.1.10", "Onaltılıq, iki nöqtəli: 2001:db8:acad:1::10"],
                 ["Ünvan sayı", "~4.3 milyard (çatmır)", "~3.4 × 10³⁸ (praktiki olaraq tükənməz)"],
                 ["Ünvan çatışmazlığının həlli", "NAT/PAT + private ünvanlar", "NAT-a ehtiyac azdır, hər cihaz qlobal ünvan ala bilər"],
                 ["Avtomatik konfiqurasiya", "DHCP", "SLAAC və/və ya DHCPv6"],
                 ["Broadcast", "Var", "Yoxdur (multicast istifadə olunur)"],
                 ["Loopback", "127.0.0.1", "::1"]]),
        S("IPv6 qısaltma qaydası",
          "IPv6-da ardıcıl sıfır qrupları :: ilə qısaldılır (bir ünvanda yalnız bir dəfə), hər qrupun öndəki sıfırları isə atıla bilər.\n"
          "2001:0db8:0000:0000:0000:0000:0000:0010 → öndəki sıfırları at → 2001:db8:0:0:0:0:0:10 → ardıcıl sıfır qruplarını bir dəfə :: et → 2001:db8::10.",
          "Uzun rəqəmdəki \"boş\" sıfırları yazmırıq, amma harada olduqlarını :: ilə bir dəfə işarələyirik.",
          "Telefon nömrəsini 050 000 00 10 yerinə \"050 … 10\" kimi qısa demək kimi, amma qaydası dəqiqdir.",
          code="2001:0db8:0000:0000:0000:0000:0000:0010\n2001:db8:0:0:0:0:0:10\n2001:db8::10"),
    ],
    [
        Q("q1", "IPv6 ünvanı neçə bitdir?", ["32", "64", "128", "256"], 2, "IPv6 ünvanı 128 bitdir."),
        Q("q2", "2001:0db8:0000:0000:0000:0000:0000:0010 ünvanının düzgün qısa yazılışı hansıdır?", ["2001:db8::10", "2001:db8:::10", "2001::db8::10", "21:db8::1"], 0, "Öndəki sıfırlar atılır və ardıcıl sıfır qrupları yalnız bir dəfə :: ilə əvəz olunur."),
        Q("q3", "IPv6-da IPv4-dəki broadcast-ın yerinə nə istifadə olunur?", ["Unicast", "Multicast", "Anycast-ın özü broadcast-dır", "Heç nə, IPv6 yalnız unicast işlədir"], 1, "IPv6-da broadcast yoxdur, onun işini multicast görür (məsələn, Neighbor Solicitation)."),
    ],
    [PT("t1-e", "PC-yə IPv6 ünvanı ver və ping et", "ok", [
        ("do", "PC0 → Desktop → IP Configuration → IPv6 Configuration bölməsində Static seçin → 2001:db8:1::10 / prefix 64."),
        ("do", "PC1 → 2001:db8:1::20 / 64."),
        ("cmd", "PC0 > Command Prompt: ipconfig"),
        ("look", "Çıxışda həm IPv4, həm IPv6 ünvanı, həmçinin FE80:: ilə başlayan Link-local IPv6 Address görünür."),
        ("cmd", "PC0 > Command Prompt: ping 2001:db8:1::20"),
    ], "IPv6 ping uğurlu olur. Simulation Mode-da bu dəfə ARP əvəzinə ICMPv6 (Neighbor Solicitation) görəcəksiniz — PT versiyasından asılı olaraq ad fərqli göstərilə bilər.")],
)

PUBLIC_PRIVATE = L(
    "public-private", "Public IP, private IP və xüsusi ünvanlar",
    "Private ünvanlar (10.x, 172.16–31.x, 192.168.x) yalnız daxili şəbəkədə işləyir, public ünvan internetdə unikaldır. 169.254.x.x (APIPA) görürsünüzsə, DHCP problemi var.",
    [
        S("Private (şəxsi) IP — RFC 1918",
          "Private ünvanlar yalnız lokal şəbəkələrdə istifadə olunur və internetdə marşrutlaşdırılmır. Hər kəs onları öz evində və ya ofisində təkrar istifadə edə bilər.",
          "Private ünvan mənzildəki otaq nömrəsidir: hər binada \"otaq 5\" var, amma binadan kənarda heç kim onu ünvan kimi istifadə etmir.",
          "Sizin evdəki router də, qonşunun routeri də çox güman ki 192.168.1.1-dir. Bu problem yaratmır, çünki bu ünvanlar internetə çıxmır.",
          table=[["Sinif (tarixi)", "Private aralıq", "CIDR", "Tipik istifadə"],
                 ["A", "10.0.0.0 – 10.255.255.255", "10.0.0.0/8", "Böyük şirkətlər, bulud (VPC)"],
                 ["B", "172.16.0.0 – 172.31.255.255", "172.16.0.0/12", "Orta şəbəkələr, Docker"],
                 ["C", "192.168.0.0 – 192.168.255.255", "192.168.0.0/16", "Ev routerləri"]]),
        S("Public (ictimai) IP və NAT",
          "Public IP internetdə unikal olan ünvandır, onu provayder (ISP) verir. Ev routeriniz internetə bir public IP ilə çıxır, evdəki bütün cihazlar isə private ünvan işlədir. Aradakı tərcüməni NAT/PAT edir (12-ci modul).",
          "Public IP binanın küçə ünvanıdır, private IP isə binanın içindəki otaq nömrələri.",
          "\"What is my IP\" saytı sizə 192.168.x göstərmir, provayderin verdiyi public ünvanı göstərir: bütün ev o bir ünvanla internetə çıxır."),
        S("Xüsusi ünvanlar",
          "• 127.0.0.1 — loopback, cihazın \"özü\". ping 127.0.0.1 TCP/IP stack-in işlədiyini yoxlayır.\n"
          "• 169.254.x.x — APIPA (Automatic Private IP Addressing). Windows DHCP serverdən cavab ala bilməyəndə özünə bu ünvanı verir. Bu ünvanı görürsünüzsə, DHCP problemi var.\n"
          "• 0.0.0.0 — \"hələ ünvanım yoxdur\" (DHCP Discover-də) və ya routing-də \"istənilən şəbəkə\" (default route).\n"
          "• 255.255.255.255 — lokal broadcast (\"hamıya\").",
          "169.254 ünvanı cihazın \"mənə heç kim ünvan vermədi, özümə müvəqqəti nömrə yazdım\" deməsidir.",
          "Sürətli test: 10.5.5.5 → private · 172.20.1.1 → private · 172.40.1.1 → public (172.16–172.31 xaricindədir) · 192.168.0.1 → private · 8.8.8.8 → public · 169.254.10.3 → APIPA (DHCP cavab vermədi).",
          note="SOC baxışı: daxili kompüterin loglarında 169.254.x.x görünməsi DHCP nasazlığına, gözlənilməz private aralıq (məsələn ofisdə 192.168.0.x əvəzinə 10.0.0.x) isə icazəsiz qoşulmuş routerə işarə ola bilər.", kind="soc"),
    ],
    [
        Q("q1", "Hansı ünvan private deyil?", ["10.20.30.40", "172.20.1.1", "172.40.1.1", "192.168.0.1"], 2, "172 aralığında yalnız 172.16.0.0–172.31.255.255 private-dir. 172.40.1.1 public ünvandır."),
        Q("q2", "Kompüter 169.254.12.7 ünvanı alıb. Ən ehtimal olunan səbəb nədir?", ["DNS server işləmir", "DHCP server cavab vermədi (APIPA)", "Kompüter internetə birbaşa qoşulub", "Gateway səhv yazılıb"], 1, "169.254.x.x APIPA ünvanıdır: Windows DHCP-dən cavab almayanda özünə bunu verir."),
        Q("q3", "ping 127.0.0.1 nəyi yoxlayır?", ["İnternet bağlantısını", "Routerin işlədiyini", "Kompüterin öz TCP/IP stack-ini", "DNS-i"], 2, "127.0.0.1 loopback-dir, paket kompüterdən heç çıxmır. Bu, TCP/IP stack-in işlədiyini yoxlayır."),
    ],
    [PT("t1-f", "APIPA-nı öz gözünlə gör", "ok", [
        ("do", "Topologiyaya yeni PC əlavə edin və switch-ə qoşun (DHCP server yoxdur)."),
        ("do", "Yeni PC → Desktop → IP Configuration → DHCP radio düyməsini seçin."),
        ("look", "Bir neçə saniyə gözləyin: \"DHCP request failed\" mesajı və IPv4 xanasında 169.254.x.x ünvanı görünür."),
        ("cmd", "PC2 > Command Prompt: ipconfig"),
    ], "PC-nin 169.254.x.x / 255.255.0.0 aldığını görürsünüz. Bu APIPA-dır və \"DHCP server tapılmadı\" deməkdir (DHCP 9-cu modulda).")],
)

STATIC_DYNAMIC = L(
    "static-dynamic", "Static IP və Dynamic IP",
    "Static IP-ni admin əl ilə yazır və o dəyişmir (server, router). Dynamic IP-ni DHCP avtomatik və müvəqqəti verir (istifadəçi cihazları).",
    [
        S("İki üsul",
          "• Static IP admin tərəfindən əl ilə yazılır və dəyişmir. Serverlər, router-lər, printerlər və kameralar üçün lazımdır, çünki digər cihazlar onları həmişə eyni ünvanda tapmalıdır.\n"
          "• Dynamic IP DHCP server tərəfindən avtomatik və müvəqqəti (lease müddətinə) verilir. İstifadəçi cihazları üçün rahatdır: səhv və konflikt riski azdır.",
          "Static IP evinizin daimi ünvanıdır. Dynamic IP isə oteldə verilən otaq nömrəsidir: qaldığınız müddətdə sizindir, çıxandan sonra başqasına verilə bilər.",
          "Ofisdəki printerin ünvanı həmişə 192.168.1.50-dir ki, hamı ona çap göndərə bilsin. Sizin laptopunuz isə hər gün fərqli ünvan ala bilər."),
        S("Dynamic IP necə gəlir? (qısa baxış — DORA)",
          "Kompüter şəbəkəyə qoşulanda dörd mesaj mübadiləsi olur:\n"
          "• Discover — \"IP lazımdır!\" (broadcast)\n"
          "• Offer — server: \"192.168.1.101 götür\"\n"
          "• Request — kompüter: \"Qəbul edirəm\"\n"
          "• ACK — server: \"Təsdiqləndi\". Kompüter artıq dynamic IP-yə malikdir.\n"
          "DORA 9-cu modulda (DHCP) paket səviyyəsində öyrənilir.",
          "Yeni işçi resepsiyaya gəlir, \"mənə masa lazımdır\" deyir, ona masa təklif edilir, o razılaşır, resepsiya qeydə alır.",
          "Kafeyə girib Wi-Fi-a qoşulanda telefonunuz bir saniyə ərzində bu dörd mesajı göndərib-alır."),
    ],
    [
        Q("q1", "Hansı cihaza static IP vermək daha düzgündür?", ["Tələbənin laptopuna", "Ofis printerinə", "Qonaq telefonuna", "Planşetə"], 1, "Printer, server və router kimi cihazları başqaları həmişə eyni ünvanda tapmalıdır, ona görə onlara static IP verilir."),
        Q("q2", "DORA ardıcıllığında ikinci mesaj hansıdır?", ["Discover", "Offer", "Request", "ACK"], 1, "Sıra belədir: Discover → Offer → Request → ACK."),
        Q("q3", "Dynamic IP-nin əsas üstünlüyü nədir?", ["Heç vaxt dəyişmir", "İnternetdə unikal olur", "Avtomatik verilir, əl ilə səhv və konflikt riski azdır", "Daha sürətlidir"], 2, "DHCP ünvanları mərkəzdən paylayır, əl ilə yazma səhvləri və təkrar ünvanlar azalır."),
    ],
    [PT("t1-g", "Static və Dynamic IP-ni yan-yana qur", "ok", [
        ("do", "Server0 (192.168.1.100, static) → Services → DHCP → Service On → Default Gateway 0.0.0.0 saxlayın, Start IP Address 192.168.1.101 → Save."),
        ("do", "PC2 (APIPA almışdı) → IP Configuration → DHCP seçin."),
        ("look", "\"DHCP request successful\" və IP 192.168.1.101 görünür."),
        ("cmd", "PC2 > Command Prompt: ipconfig /all"),
    ], "PC0 və Server0 static (əl ilə), PC2 isə dynamic (DHCP-dən) ünvana malikdir. ipconfig /all çıxışında DHCP Server ünvanı 192.168.1.100 göstərilir.")],
)

MAC = L(
    "mac", "MAC ünvanı — fiziki ünvan",
    "MAC şəbəkə kartının 48 bitlik fiziki ünvanıdır (0001.6400.000A). İlk yarısı istehsalçı kodudur (OUI), FFFF.FFFF.FFFF isə broadcast-dır.",
    [
        S("MAC nədir və necə yazılır?",
          "MAC (Media Access Control) ünvanı şəbəkə kartına (NIC — Network Interface Card) istehsal zamanı yazılmış 48 bitlik ünvandır. 12 onaltılıq (hex) rəqəmlə yazılır:\n"
          "• Windows: 00-01-64-00-00-0A\n• Linux: 00:01:64:00:00:0a\n• Cisco: 0001.6400.000A\n"
          "Bu üç yazılış eyni ünvandır, sadəcə formatı fərqlidir.",
          "MAC ünvanı qapının üstündəki nömrə lövhəsidir: binaya, yəni şəbəkə kartına bərkidilib.",
          "Telefonunuzun Ayarlar → Haqqında → Wi-Fi MAC ünvanı bölməsində 12 simvollu bu ünvanı görə bilərsiniz."),
        S("Quruluşu: OUI və seriya nömrəsi",
          "İlk 24 bit OUI-dir (Organizationally Unique Identifier). Bu, IEEE-nin istehsalçıya verdiyi koddur. Son 24 bit isə istehsalçının həmin karta verdiyi seriya nömrəsidir. "
          "Xüsusi MAC FFFF.FFFF.FFFF broadcast-dır: lokal şəbəkədəki hamıya ünvanlanır.",
          "OUI avtomobil nömrəsindəki region koduna bənzəyir: ilk hissəyə baxıb haradan gəldiyini bilirsən.",
          "00-0C-29 ilə başlayan MAC ünvanı VMware virtual maşınına aiddir. SOC analitiki OUI-yə baxıb cihazın növünü təxmin edə bilir."),
        S("MAC həmişə etibarlıdırmı?",
          "MAC \"dəyişməz\" sayılsa da, proqram yolu ilə dəyişdirilə bilər (MAC spoofing). Müasir smartfonlar məxfilik üçün hər Wi-Fi şəbəkəsində təsadüfi (randomized) MAC istifadə edir. "
          "Buna görə MAC ünvanı tək başına etibarlı identifikasiya vasitəsi deyil.",
          "Qapı lövhəsini söküb başqasını vurmaq olar. Lövhəyə baxıb \"bu mütləq həmin evdir\" demək olmaz.",
          "Telefonunuzu iki fərqli kafenin Wi-Fi-na qoşsanız, hər kafenin routeri sizin fərqli MAC ünvanınızı görə bilər.",
          note="SOC analitiki MAC-a əsaslanan hər qərarı (məsələn \"bu cihaz tanışdır\") başqa sübutla — hostname, DHCP logu, istifadəçi girişi — təsdiqləməlidir.", kind="soc"),
    ],
    [
        Q("q1", "MAC ünvanı neçə bitdir?", ["32", "48", "64", "128"], 1, "MAC ünvanı 48 bitdir, 12 hex rəqəmlə yazılır."),
        Q("q2", "00-01-64-00-00-0A ünvanının Cisco formatı hansıdır?", ["0001.6400.000A", "00:01:64:00:00:0A:00", "0001:6400:000A", "01.64.0A"], 0, "Cisco MAC-ı 4 hex rəqəmlik 3 qrupa bölür və nöqtə ilə ayırır."),
        Q("q3", "MAC ünvanının ilk 24 biti nəyi göstərir?", ["Şəbəkə ünvanını", "İstehsalçını (OUI)", "VLAN nömrəsini", "Cihazın IP-sini"], 1, "İlk 24 bit OUI-dir, yəni IEEE-nin istehsalçıya verdiyi kod."),
        Q("q4", "Niyə MAC ünvanı tək başına etibarlı identifikasiya deyil?", ["Çünki hər gün avtomatik dəyişir", "Çünki proqramla dəyişdirilə (spoof) və təsadüfi edilə bilər", "Çünki IP-dən qısadır", "Çünki router onu silir"], 1, "MAC spoofing və təsadüfi MAC (randomization) mümkündür, ona görə MAC başqa sübutla təsdiqlənməlidir."),
    ],
    [PT("t1-h", "Cihazların MAC ünvanını tap", "ok", [
        ("cmd", "PC0 > Command Prompt: ipconfig /all"),
        ("look", "Physical Address sətrindəki MAC-ı qeyd edin (PT-də hər cihaz təsadüfi MAC alır — sizinki fərqli olacaq)."),
        ("do", "PC0 → Config → FastEthernet0 pəncərəsində MAC Address xanasına baxın — eyni ünvandır."),
        ("do", "Siçanı PC0-ın üzərində saxlayın — tooltip-də də port, IP və MAC görünür."),
    ], "Hər cihazın fərqli MAC-ı var. Bu MAC-ları yazın — növbəti tapşırıqda ARP cədvəlində görəcəksiniz.")],
)

PHYS_LOGICAL = L(
    "mac-vs-ip", "Fiziki (MAC) və məntiqi (IP) ünvan fərqi",
    "MAC kartla birlikdə gəlir və lokal seqmentdə işləyir (Layer 2). IP-ni admin və ya DHCP verir və o, şəbəkələr arası işləyir (Layer 3). ARP ikisini birləşdirir.",
    [
        S("Müqayisə",
          "IP \"haraya getmək lazımdır\" sualına (son hədəf), MAC isə \"növbəti addımda kimə vermək lazımdır\" sualına (növbəti hop) cavab verir.",
          "Pasport nömrəsi (MAC) şəxsə bağlıdır, poçt ünvanı (IP) isə yaşadığınız yerə. Köçəndə ünvan dəyişir, pasport yox.",
          "Poçt məktubunda son ünvan (IP) dəyişmir, amma məktub hər poçt şöbəsində növbəti kuryerə (MAC) verilir.",
          table=[["", "MAC (Physical / fiziki)", "IP (Logical / məntiqi)"],
                 ["OSI layer", "Layer 2 — Data Link", "Layer 3 — Network"],
                 ["Uzunluq", "48 bit", "32 bit (IPv4), 128 bit (IPv6)"],
                 ["Kim verir?", "İstehsalçı (NIC-ə yazılır)", "Admin (static) və ya DHCP (dynamic)"],
                 ["Dəyişirmi?", "Adətən dəyişmir", "Şəbəkəyə görə dəyişir"],
                 ["Əhatəsi", "Yalnız lokal seqment (bir \"hop\")", "Uçdan-uca (bütün yol boyu)"],
                 ["Hansı cihaz istifadə edir?", "Switch", "Router"],
                 ["Bənzətmə", "Pasport nömrəsi (şəxsə bağlıdır)", "Poçt ünvanı (yaşadığınız yerə bağlıdır)"]]),
    ],
    [
        Q("q1", "Switch frame-i yönləndirmək üçün hansı ünvana baxır?", ["Destination IP", "Destination MAC", "Source port", "TTL"], 1, "Switch Layer 2 cihazıdır, MAC ünvanları ilə işləyir."),
        Q("q2", "Hansı ünvan bütün yol boyu (uçdan-uca) dəyişmir (NAT olmadıqda)?", ["Source MAC", "Destination MAC", "Destination IP", "Hamısı dəyişir"], 2, "IP ünvanları uçdan-uca sabit qalır, MAC isə hər hop-da yenidən yazılır."),
        Q("q3", "MAC hansı OSI qatına aiddir?", ["Layer 1", "Layer 2", "Layer 3", "Layer 4"], 1, "MAC Data Link (Layer 2) ünvanıdır."),
    ],
    [PT("t1-i", "ARP cədvəlində IP ↔ MAC uyğunluğunu gör", "ok", [
        ("cmd", "PC0 > Command Prompt: arp -a"),
        ("look", "Əvvəl \"No ARP Entries Found\" görünməlidir (boşdursa)."),
        ("cmd", "PC0 > Command Prompt: ping 192.168.1.20"),
        ("cmd", "PC0 > Command Prompt: arp -a"),
        ("look", "İndi 192.168.1.20 → PC1-in MAC ünvanı (Physical Address) sətri görünür. Əvvəlki tapşırıqda yazdığınız MAC ilə müqayisə edin."),
    ], "IP (məntiqi) və MAC (fiziki) ünvan ARP vasitəsilə uyğunlaşdırıldı.")],
)

SRC_DST = L(
    "src-dst", "Source və Destination: IP sabit, MAC dəyişir",
    "Hər paketdə göndərənin (Source) və alanın (Destination) ünvanı var. Router-dən keçəndə IP-lər eyni qalır, MAC-lar isə hər hop-da dəyişir.",
    [
        S("Paketdəki dörd ünvan",
          "• Source IP paketi yaradan cihazdır, Destination IP isə son hədəf. Bu ikisi yol boyu dəyişmir (NAT istisnadır).\n"
          "• Source MAC frame-i bu seqmentdə göndərən interfeysdir, Destination MAC isə bu seqmentdə frame-i qəbul edəcək interfeys. Bunlar hər router keçidində yenidən yazılır.",
          "Bağlamanın üstündə iki etiket var. Biri dəyişməyən \"Kimdən–Kimə\" etiketidir (IP). O biri hər anbarda yenidən yapışdırılan \"bu anbardan növbəti anbara\" etiketidir (MAC).",
          "Bakıdan Gəncəyə bağlama göndərəndə alıcının ünvanı yol boyu eynidir, amma bağlama hər anbarda başqa maşına yüklənir."),
        S("Router-dən keçid addım-addım",
          "PC0 (192.168.1.10) → R1 → PC1 (192.168.2.20):\n"
          "• Frame 1, PC0 → R1: Src IP .1.10, Dst IP .2.20 · Src MAC = PC0, Dst MAC = R1-in G0/0 interfeysi.\n"
          "• R1 köhnə Ethernet başlığını atır və yenisini yaradır.\n"
          "• Frame 2, R1 → PC1: IP-lər eynidir (.1.10 → .2.20) · Src MAC = R1-in G0/1 interfeysi, Dst MAC = PC1.",
          "Router hər dəfə köhnə \"anbar etiketini\" (MAC) qoparıb yenisini yapışdırır, \"Kimdən–Kimə\" etiketinə (IP) isə toxunmur.",
          "Kompüterinizdən Google-a gedən paketin Destination MAC-ı Google-un deyil, sizin evdəki routerin MAC-ıdır.",
          note="SOC baxışı: firewall logunda görünən MAC ünvanı adətən son hop-dakı cihazındır (çox vaxt router). Uzaq hücumçunun MAC-ını loglarda heç vaxt görməyəcəksiniz.", kind="soc"),
    ],
    [
        Q("q1", "PC0 başqa şəbəkədəki PC1-ə paket göndərir. Birinci seqmentdə Destination MAC kimindir?", ["PC1-in", "Router-in (gateway-in)", "Switch-in", "FFFF.FFFF.FFFF"], 1, "Başqa şəbəkəyə gedən frame-in Destination MAC-ı default gateway-in (router-in) MAC-ıdır."),
        Q("q2", "Router-dən keçəndə nə dəyişir?", ["Yalnız IP-lər", "Yalnız MAC-lar (Ethernet başlığı)", "Həm IP, həm MAC", "Heç nə"], 1, "Router Layer 2 başlığını yenidən yazır, IP ünvanları isə (NAT olmadıqda) dəyişmir."),
        Q("q3", "ARP Request-də Destination MAC nədir?", ["Router-in MAC-ı", "00-00-00-00-00-00", "FFFF.FFFF.FFFF (broadcast)", "Hədəfin MAC-ı"], 2, "ARP Request hədəfin MAC-ını hələ bilmir, ona görə hamıya (broadcast) göndərilir."),
    ],
    [PT("t1-j", "Simulation Mode-da Source/Destination sahələrini oxu", "ok", [
        ("do", "PC0 Command Prompt-da arp -d edin (cache-i təmizləyin; dəstəklənmirsə keçin)."),
        ("sim", "Sağ aşağıda Simulation rejiminə keçin → Edit Filters → yalnız ICMP və ARP işarələyin."),
        ("cmd", "PC0 > Command Prompt: ping 192.168.1.20"),
        ("sim", "Capture/Forward (▶|) düyməsini bir-bir basın. Event List-də ICMP sətrini tapın və zərfə (rəngli kvadrat) klikləyin."),
        ("look", "OSI Model tabında Layer 3: Src. IP: 192.168.1.10, Dest. IP: 192.168.1.20; Layer 2: Src MAC və Dest MAC sahələri. Outbound PDU Details tabında Ethernet II və IP başlıqlarını görün."),
    ], "ICMP paketində Source = PC0, Destination = PC1 (həm IP, həm MAC). ARP Request-də isə Dest MAC = FFFF.FFFF.FFFF.")],
)

CASTS = L(
    "unicast-broadcast-multicast", "Unicast, broadcast, multicast",
    "Unicast bir cihaza, broadcast hamıya, multicast isə qoşulmuş qrupa göndərilir.",
    [
        S("Üç növ ötürmə",
          "• Unicast — bir göndərən → bir qəbul edən. Normal veb trafik, ping cavabı, faylın yüklənməsi. Hədəf MAC konkret cihazındır.\n"
          "• Broadcast — bir göndərən → şəbəkədəki hamı. ARP Request (\"192.168.1.20 kimdir?\"), DHCP Discover. MAC FF:FF:FF:FF:FF:FF, IP isə subnetin son ünvanı (məs. 192.168.1.255) və ya 255.255.255.255. Router broadcast-ı başqa şəbəkəyə ötürmür — broadcast domain router-də bitir.\n"
          "• Multicast — bir göndərən → maraqlanan qrup. IPv4-də 224.0.0.0/4 diapazonu. Məsələn, OSPF router-ləri bir-biri ilə 224.0.0.5 vasitəsilə danışır, IPTV və video konfranslar da multicast istifadə edir.",
          "Unicast şəxsi məktubdur, broadcast meydanda megafonla elan, multicast isə yalnız qrup üzvlərinin aldığı WhatsApp qrup mesajı.",
          "ARP-də sorğu broadcast-dır (hamı eşidir), amma cavab unicast-dır (yalnız soruşana göndərilir).",
          table=[["Növ", "Kimə?", "Hədəf MAC nümunəsi", "Hədəf IP nümunəsi", "Nümunə protokol"],
                 ["Unicast", "Bir cihaza", "AA:BB:CC:11:22:33", "192.168.1.20", "HTTP, ICMP reply"],
                 ["Broadcast", "Hamıya (eyni subnet)", "FF:FF:FF:FF:FF:FF", "192.168.1.255 / 255.255.255.255", "ARP request, DHCP Discover"],
                 ["Multicast", "Qrupa", "01:00:5E:xx:xx:xx", "224.0.0.5", "OSPF, mDNS (224.0.0.251)"]],
          note="SOC baxışı: bir hostdan saniyədə yüzlərlə broadcast (xüsusilə ARP) çıxması ARP scan və ya broadcast storm (döngü) əlaməti ola bilər. Wireshark filtri: eth.dst == ff:ff:ff:ff:ff:ff", kind="soc"),
    ],
    [
        Q("q1", "ARP Request hansı növ ötürmədir?", ["Unicast", "Broadcast", "Multicast", "Anycast"], 1, "ARP sorğusu FF:FF:FF:FF:FF:FF ünvanına, yəni hamıya göndərilir."),
        Q("q2", "224.0.0.5 hansı diapazona aiddir?", ["Private unicast", "Multicast", "Broadcast", "Loopback"], 1, "224.0.0.0/4 IPv4 multicast diapazonudur. 224.0.0.5 OSPF router-lərinin ünvanıdır."),
        Q("q3", "Broadcast trafik router-dən keçirmi?", ["Bəli, həmişə", "Xeyr, router broadcast domain-i bitirir", "Yalnız gecə", "Yalnız UDP olsa"], 1, "Router broadcast-ları başqa şəbəkəyə ötürmür."),
    ],
)

CASTS = L(CASTS.key, CASTS.title, CASTS.short,
          CASTS.sections + (S("Eyni protokol — fərqli növ",
                              "ARP Request → broadcast · ARP Reply → unicast · ping (ICMP) → unicast · DHCP Discover → broadcast · OSPF Hello (224.0.0.5) → multicast.\n"
                              "Switch default olaraq multicast-ı broadcast kimi flood edir (IGMP Snooping aktiv deyilsə). IPv4 multicast MAC ünvanları 01-00-5E ilə başlayır (Cisco yazılışı ilə 0100.5Exx.xxxx).",
                              "Eyni şəxs zalda sual verəndə hamıya (broadcast), cavabı isə yalnız soruşana (unicast) deyir."),),
          CASTS.questions,
          (PT("t2-f", "ARP Request və ARP Reply-in növünü PDU-da oxu", "ok", [
              ("sim", "Simulation → filter ARP. PC-dən qonşu PC-yə ping. ARP Request zərfinə klik → OSI Model → Layer 2: Dest MAC FFFF.FFFF.FFFF → broadcast."),
              ("sim", "Capture/Forward ilə ARP Reply görünənə qədər irəliləyin və klikləyin."),
              ("look", "ARP Reply-də Dest MAC = soruşan PC-nin konkret MAC-ı → unicast. Outbound PDU Details-də ARP bölməsində OPCODE: 0x2 (Reply) — Request-də 0x1."),
          ], "Eyni protokolun (ARP) sorğusu broadcast, cavabı unicast-dır."),))

ARP = L(
    "arp", "ARP — IP-dən MAC-a",
    "ARP IP-ni bilib MAC-ı tapmaq üçündür: Request (broadcast) \"Bu IP kimindir?\" → Reply (unicast) \"Mənimdir, MAC-ım budur\". Nəticə ARP cache-ə yazılır. ARP autentifikasiyasızdır — ARP spoofing məhz bundan istifadə edir.",
    [
        S("ARP necə işləyir?",
          "ARP (Address Resolution Protocol) IP ünvanını bilib MAC ünvanını öyrənmək üçündür. Ardıcıllıq:\n"
          "1. Host hədəfin (hədəf başqa şəbəkədədirsə — gateway-in) MAC-ını öz ARP cache-ində axtarır.\n"
          "2. Yoxdursa — ARP Request (broadcast): \"Who has 192.168.1.13? Tell 192.168.1.11\".\n"
          "3. Hədəf ARP Reply (unicast) göndərir: \"192.168.1.13 is at 0001.6400.000C\".\n"
          "4. Hər iki tərəf cache-i yeniləyir.\n"
          "ARP-da IP başlığı yoxdur — ARP birbaşa Ethernet içində gedir (EtherType 0x0806). IP ünvanları ARP-ın öz sahələrindədir (Sender IP, Target IP). Windows-da ARP qeydləri təxminən 15–45 saniyə (istifadə olunduqca daha uzun), Cisco router-lərdə isə default 4 saat saxlanılır.",
          "ARP zalda bağırılan sualdır: \"192.168.1.13 kimdir?\" — yalnız sahibi cavab verir, qalanlar susur.",
          "Kompüter səhər açılanda ilk göndərdiyi paketlərdən biri gateway üçün ARP Request-dir: internetə çıxmaq üçün router-in MAC-ı lazımdır.",
          code="ARP Request / Reply\n1. PC3 → Switch0 → PC4 + PC5   ARP Req: \"192.168.1.50 kimdir?\" — hamıya.\n2. PC5 ✕                       PC5: \"Mən deyiləm\" — atır.\n3. PC4 → Switch0 → PC3         ARP Reply: \"Mənəm, MAC-ım bu\" — yalnız PC3-ə.\n\nC:\\>arp -a\nInterface: 192.168.1.40 --- 0x4\n  Internet Address      Physical Address      Type\n  192.168.1.50          0001.6400.0050        dynamic"),
        S("Gratuitous ARP",
          "Gratuitous ARP cihazın heç kim soruşmadan öz IP/MAC-ını elan etməsidir. Faydalı istifadələr: IP konfliktini yoxlamaq (kompüter IP alanda), failover-dən sonra digərlərini yeniləmək (məs. HSRP/VRRP gateway-i dəyişəndə), şəbəkə kartı dəyişəndə. Bu faydalı mexanizm həm də ARP spoofing hücumunda istifadə olunur.",
          "Gratuitous ARP yeni qonşunun qapı-qapı gəzib \"Mən 13 nömrəli mənzildə yaşayıram\" deməsidir. Amma yalançı qonşu da eyni şeyi deyə bilər.",
          table=[["", "Normal vəziyyət", "Şübhəli və ya xətalı vəziyyət"],
                 ["ARP", "Hər host gateway-i və qonşularını arabir soruşur; bir IP → həmişə bir MAC", "Bir IP üçün iki fərqli MAC; heç kim soruşmadan gələn çoxlu ARP Reply (gratuitous ARP axını); bir hostdan bütün subnet-ə ardıcıl ARP sorğuları (ARP scan)"]]),
        S("MITM və ARP spoofing",
          "Necə işləyir? Hücumçu iki tərəf (məs. istifadəçi və gateway/server) arasına gizlicə daxil olur: trafiki ələ keçirir, oxuyur, dəyişdirir və ötürür. Tərəflər bir-biri ilə birbaşa danışdıqlarını düşünürlər. Üsullar: ARP Spoofing (bu dərs), saxta DHCP (Modul 9), DNS Spoofing (Modul 10), Evil Twin Wi-Fi (Modul 12), ələ keçirilmiş router. "
          "ARP spoofing-də hücumçu qurbana \"gateway-in IP-si (192.168.1.1) mənim MAC-ımdadır\" deyən saxta ARP Reply-lər göndərir; qurbanın ARP cache-i yenilənir və onun bütün internet trafiki hücumçunun kompüterindən keçir.\n"
          "Hansı zəiflikdən istifadə edir? Lokal şəbəkə protokollarında (ARP, DHCP) autentifikasiyanın olmaması; şifrələnməmiş protokollar (HTTP, FTP, Telnet, POP3); istifadəçinin sertifikat xəbərdarlıqlarına məhəl qoymaması.\n"
          "Şəbəkədə görünən əlamətlər:\n• Eyni IP üçün MAC ünvanının dəyişməsi (gateway-in MAC-ı birdən başqa olur).\n• Sertifikat xəbərdarlıqları (\"Your connection is not private\"), HTTPS əvəzinə HTTP-yə yönləndirmə (SSL stripping).\n• Gecikmənin (latency) qəfil artması, tracert-də gözlənilməz əlavə hop.\n• Şəbəkədə çoxlu gratuitous ARP paketləri.\n"
          "SOC analitiki nəyə baxmalıdır?\n• Switch logları: DHCP Snooping / Dynamic ARP Inspection pozuntuları (%SW_DAI-4-INVALID_ARP).\n• EDR/endpoint: ARP cache dəyişiklikləri, sertifikat xətaları.\n• IDS (Snort/Suricata/Zeek) alertləri: \"ARP spoof\", \"duplicate IP\".\n• Proxy/web gateway: daxili istifadəçilərdə sertifikat xətalarının artması.\n"
          "Müdafiə tədbirləri:\n• Hər yerdə şifrələmə: HTTPS, SSH, SFTP, IMAPS/POP3S, VPN; HSTS.\n• Switch-də DHCP Snooping, Dynamic ARP Inspection, Port Security.\n• 802.1X ilə portlara giriş nəzarəti, WPA2/WPA3-Enterprise.\n• İstifadəçi maarifləndirilməsi: sertifikat xəbərdarlığını keçməmək.\n"
          "İlkin araşdırma (Incident Response) addımları:\n1. Təsirlənən host və gateway-in ARP cədvəllərini müqayisə edin (arp -a, show ip arp).\n2. Switch-də şübhəli MAC-ın hansı portda olduğunu tapın (show mac address-table address <mac>).\n"
          "3. Portu karantinə alın (shutdown və ya karantin VLAN), sübutları (pcap, loglar) saxlayın.\n4. Ələ keçirilmiş ola biləcək hesabların şifrələrini dəyişdirin, sessiyaları ləğv edin.\n5. Kök səbəbi aradan qaldırın (DAI/Snooping aktivləşdirin) və hadisəni sənədləşdirin.",
          "ARP spoofing poçt şöbəsinə \"bu ünvanın məktublarını mənə verin\" deyən yalançı kimidir.",
          code="Nümunə log (tədris üçün hazırlanıb, real sistemdən götürülməyib):\n[IDS] 2026-12-10 09:21:03 ARP DUPLICATE-IP ip=192.168.1.1 mac1=0060.5c01.0100 mac2=00d0.ba00.7777\n%SW_DAI-4-INVALID_ARP: 1 Invalid ARPs (Res) on Fa0/7, vlan 1.([00d0.ba00.7777/192.168.1.1/0001.6400.000a/192.168.1.11])",
          note="Eyni IP üçün iki MAC görsəniz, bu artıq troubleshooting deyil — ARP spoofing şübhəsidir. Düzəltməzdən əvvəl arp -a və switch MAC cədvəlinin çıxışını sübut kimi saxlayın. Konfiqurasiya səhvi (IP konflikti) ilə fərq: spoofing-də dəyişən MAC adətən gateway-in IP-sinə aiddir, naməlum cihazdan gəlir və davamlıdır.", kind="soc"),
    ],
    [
        Q("q1", "ARP Reply hansı növ ötürmədir?", ["Broadcast", "Unicast", "Multicast", "Anycast"], 1, "Cavab yalnız soruşana göndərilir."),
        Q("q2", "ARP Request-də Target MAC sahəsi nədir?", ["FFFF.FFFF.FFFF", "0000.0000.0000 (hələ bilinmir)", "Gateway-in MAC-ı", "Öz MAC-ı"], 1, "ARP paketinin daxilində Target MAC sıfırdır; Ethernet başlığında isə hədəf FFFF.FFFF.FFFF-dir."),
        Q("q3", "Hədəf başqa şəbəkədədirsə, PC kimin MAC-ını ARP ilə soruşur?", ["Hədəfin", "Default gateway-in", "DNS serverin", "Heç kimin"], 1, "Frame əvvəlcə gateway-ə çatmalıdır, ona görə gateway-in MAC-ı soruşulur."),
        Q("q4", "ARP spoofing-in ən güclü şəbəkə əlaməti hansıdır?", ["Ping TTL 128-dir", "Gateway-in IP-si üçün MAC-ın dəyişməsi / iki MAC", "DNS cavabı gecikir", "Port 443 açıqdır"], 1, "Hücumçu gateway IP-sini öz MAC-ı ilə elan edir."),
        Q("q5", "Switch-də ARP spoofing-ə qarşı hansı funksiya istifadə olunur?", ["PortFast", "Dynamic ARP Inspection (DAI)", "CDP", "NTP"], 1, "DAI ARP paketlərini DHCP Snooping cədvəli ilə müqayisə edib saxta olanları atır."),
    ],
    [PT("t2-i", "ARP paketinin sahələrini oxu", "ok", [
        ("sim", "Simulation → filter ARP. PC-lərin ARP cache-i boş olsun (yeni fayl və ya arp -d). PC3-dən ping 192.168.1.50."),
        ("sim", "ARP Request zərfinə klik → Outbound PDU Details."),
        ("look", "ARP bölməsi: OPCODE 0x1, SOURCE MAC (PC3), SOURCE IP 192.168.1.40, TARGET MAC 0000.0000.0000 (hələ bilinmir), TARGET IP 192.168.1.50."),
        ("look", "ARP Reply zərfində: OPCODE 0x2, SOURCE MAC = PC4-ün MAC-ı."),
        ("cmd", "PC3> arp -a"),
    ], "ARP cache-də 192.168.1.50 → PC4 MAC, tip dynamic. Qeyd: ARP-da IP başlığı yoxdur — ARP birbaşa Ethernet içində gedir.")],
)

CLASSFUL = L(
    "classful", "Classful ünvanlama — tarixi baxış (A, B, C, D, E)",
    "1981–1993-cü illərdə IPv4 ünvanları sinif (class) üzrə bölünürdü: A (/8), B (/16), C (/24). Bu sistem ünvanları israf etdiyi üçün CIDR ilə əvəz olundu. Bu gün yalnız tarix və terminologiya kimi lazımdır.",
    [
        S("Siniflər",
          "Classful sistemdə şəbəkənin ölçüsünü birinci oktet müəyyən edirdi. Mask ayrıca yazılmırdı — sinifdən avtomatik çıxırdı.",
          "Əvvəllər mənzillər yalnız üç ölçüdə satılırdı: 16 milyonluq saray, 65 minlik məhəllə və 254 nəfərlik ev. 300 nəfərə ev lazım olsa, məhəllə almaq məcburiyyətində idiniz.",
          table=[["Sinif", "Birinci oktet", "Default mask", "Şəbəkə / host sayı", "Qeyd"],
                 ["A", "1–126", "255.0.0.0 (/8)", "126 şəbəkə × ~16.7 milyon host", "127.x loopback üçün ayrılıb"],
                 ["B", "128–191", "255.255.0.0 (/16)", "~16 min şəbəkə × 65 534 host", ""],
                 ["C", "192–223", "255.255.255.0 (/24)", "~2 milyon şəbəkə × 254 host", ""],
                 ["D", "224–239", "—", "Multicast", "Məs. 224.0.0.5 (OSPF)"],
                 ["E", "240–255", "—", "Eksperimental", "255.255.255.255 — broadcast"]]),
        S("Niyə tərk edildi və bu gün nə qalıb?",
          "Classful sistem çox israfçı idi: 300 hostluq təşkilat B sinfi alıb 65 min ünvandan 300-nü işlədirdi. 1993-cü ildə CIDR (Classless Inter-Domain Routing) gəldi: mask istənilən uzunluqda ola bilər (/22, /27...). Subnetting və VLSM bunun üzərində qurulub (Modul 6).\n"
          "Bu gün qalanlar: \"C sinfi şəbəkə\" ifadəsi danışıq dilində /24 mənasında işlənir; private aralıqlar (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) köhnə siniflərə uyğun gəlir; bəzi köhnə protokollar (RIPv1) classful işləyirdi.",
          "Classful — hazır paltar ölçüləri (S, M, L); CIDR — dərzidə ölçüyə görə tikmək.",
          note="İmtahanda \"192.168.5.0 hansı sinifdir?\" sualı çıxa bilər (C). Amma real şəbəkədə mask həmişə ayrıca yazılır: 192.168.5.0/26 C sinfinə aid deyil, sadəcə /26 şəbəkədir.", kind="tip"),
    ],
    [
        Q("q1", "10.20.30.40 köhnə classful sistemdə hansı sinifdir?", ["A", "B", "C", "D"], 0, "Birinci oktet 10 → 1–126 aralığı → A sinfi."),
        Q("q2", "172.20.1.1-in default classful mask-ı hansıdır?", ["255.0.0.0", "255.255.0.0", "255.255.255.0", "255.255.255.252"], 1, "172 → B sinfi → /16."),
        Q("q3", "Classful sistemi nə əvəz etdi?", ["NAT", "CIDR", "DHCP", "IPv6"], 1, "1993-cü ildə CIDR mask uzunluğunu sərbəst etdi."),
    ],
)

ICMP = L(
    "icmp", "ICMP, ping, tracert və TTL",
    "ICMP IP-nin \"xidməti\" protokoludur: xəta və diaqnostika mesajları daşıyır. ping Echo Request (type 8) / Echo Reply (type 0) istifadə edir, tracert isə TTL-i 1, 2, 3... edib router-lərdən \"Time Exceeded\" (type 11) cavablarını toplayır.",
    [
        S("ICMP mesaj növləri",
          "ICMP (Internet Control Message Protocol) IP başlığında Protocol = 1 ilə daşınır. Portu yoxdur. Əsas mesajlar:",
          "ICMP poçtun \"ünvan tapılmadı\" və \"çatdırıldı\" bildirişləridir.",
          table=[["Type", "Ad", "Nə vaxt?"],
                 ["8", "Echo Request", "ping göndərəndə"], ["0", "Echo Reply", "ping cavabı"],
                 ["3", "Destination Unreachable", "Hədəfə yol yoxdur (code 0 network, 1 host, 3 port unreachable, 13 administratively prohibited)"],
                 ["11", "Time Exceeded", "TTL 0 oldu — tracert bundan istifadə edir"], ["5", "Redirect", "Router hostu daha yaxşı gateway-ə yönləndirir"]]),
        S("tracert necə işləyir?",
          "tracert (Linux-da traceroute) TTL=1 ilə paket göndərir: birinci router TTL-i 0 edir, paketi atır və \"Time Exceeded\" qaytarır — beləcə birinci hop-un IP-si öyrənilir. Sonra TTL=2, 3... hədəfə çatana qədər. Windows tracert ICMP Echo, Linux traceroute isə default olaraq UDP istifadə edir.\n"
          "* * * sətri o hop-un cavab vermədiyini göstərir (router ICMP-ni bloklayır və ya paket itir) — bu həmişə problem demək deyil.",
          "tracert qatar yolunda hər stansiyaya \"bura hansı stansiyadır?\" deyə zəng etməkdir.",
          code="C:\\>tracert www.example.com\n\nTracing route to www.example.com [203.0.113.10] over a maximum of 30 hops\n\n  1     1 ms     1 ms     1 ms  192.168.10.1\n  2     1 ms     1 ms     1 ms  198.51.100.1\n  3     1 ms     1 ms     1 ms  203.0.113.1\n  4     2 ms     2 ms     2 ms  203.0.113.10\n\nTrace complete."),
        S("TTL və default dəyərlər",
          "Hər router TTL-i 1 azaldır. Default TTL: Windows 128, Linux/macOS 64, Cisco 255. ping cavabındakı TTL-dən OS-u və aradakı hop sayını təxmin etmək olar: TTL=63 → Linux, 1 router; TTL=126 → Windows, 2 router.",
          "TTL paketin \"yanacağı\"dır: hər router bir litr yandırır.",
          "Lab şəbəkəsində ping 192.168.20.80 → TTL=63: Linux server, arada 1 router (R1)."),
        S("ICMP və təhlükəsizlik",
          "• Ping sweep — bir mənbədən bir çox IP-yə ardıcıl Echo Request: canlı hostları tapmaq (kəşfiyyat).\n• ICMP flood — çoxlu Echo Request ilə xətti doldurmaq (DoS).\n• ICMP tunneling — Echo paketlərinin payload-ında məlumat daşımaq (qeyri-adi böyük ICMP payload).\n"
          "• Normal vəziyyət: arabir ping, tracert; Echo Request ↔ Echo Reply sayları təxminən bərabər.\n• Şübhəli: bir mənbədən çox IP-yə ardıcıl Echo (ping sweep); çoxlu cavabsız Echo; qeyri-adi böyük ICMP payload (tunel şübhəsi).\n"
          "Bəzi şirkətlər ICMP-ni tamamilə bloklayır, amma bu troubleshooting-i çətinləşdirir. Daha yaxşı yanaşma: lazım olan növləri (Echo, Time Exceeded, Unreachable, Fragmentation Needed) icazə vermək, həcmi isə limitləmək.",
          "Ping sweep qaranlıq dəhlizdə hər qapını döyüb kimin evdə olduğunu öyrənməkdir.",
          code="NÜMUNƏ LOG — tədris üçün hazırlanıb, real sistemdən götürülməyib\n[IDS] 2026-12-10 09:20:41 ICMP PING SWEEP src=192.168.1.77 targets=192.168.1.1-254 count=254 window=12s",
          note="Wireshark filtrləri: icmp.type == 8 (Echo Request), icmp.type == 11 (Time Exceeded), icmp && frame.len > 200 (böyük ICMP).", kind="soc"),
    ],
    [
        Q("q1", "Echo Reply-in ICMP type dəyəri neçədir?", ["0", "3", "8", "11"], 0, "Echo Request 8, Echo Reply 0."),
        Q("q2", "tracert hansı ICMP mesajından istifadə edərək hop-ları öyrənir?", ["Echo Reply", "Time Exceeded (type 11)", "Redirect", "Source Quench"], 1, "Hər router TTL 0 olanda Time Exceeded qaytarır."),
        Q("q3", "ping cavabında TTL=126. Hədəf ən çox hansı OS-dur və neçə router var?", ["Linux, 2", "Windows, 2", "Cisco, 129", "Windows, 0"], 1, "128 − 126 = 2 router; default 128 Windows-dur."),
        Q("q4", "Bir mənbədən 12 saniyədə 254 IP-yə Echo Request nə adlanır?", ["ARP scan", "Ping sweep", "SYN flood", "DNS tunneling"], 1, "Canlı hostları tapmaq üçün ICMP ilə subnetin skanı — ping sweep."),
    ],
    [PT("t-icmp", "tracert-i Packet Tracer-də izlə", "lim", [
        ("do", "İki router (R1, R2) arasında iki LAN olan topologiya qurun (və ya Modul 7-nin topologiyasından istifadə edin)."),
        ("sim", "Simulation → filter ICMP. PC0> tracert <uzaq PC-nin IP-si>."),
        ("look", "İlk paketin TTL=1 olduğunu və R1-də atıldığını, R1-in ICMP Time Exceeded qaytardığını görün."),
    ], "tracert hər hop üçün bir sətir göstərir.", "Routing hələ öyrənilməyibsə, bu tapşırığı Modul 7-dən sonra təkrarlayın.")],
)

LESSONS = (IP_BASICS, IPV6_FIRST, CLASSFUL, PUBLIC_PRIVATE, STATIC_DYNAMIC, MAC, PHYS_LOGICAL, SRC_DST, CASTS, ARP, ICMP)

FAQ = (
    ("Əgər IP ünvanı var, niyə MAC ünvanı da lazımdır?", "IP ünvanı son hədəfi göstərir, amma lokal şəbəkədə frame-i fiziki olaraq çatdırmaq üçün növbəti cihazın (hədəfin özü və ya router) MAC-ı lazımdır. Ethernet IP-ni \"başa düşmür\" — o yalnız MAC ünvanları ilə işləyir. ARP bu iki dünyanı birləşdirir."),
    ("Mənim kompüterimin IP-si 192.168.1.5-dir, qonşumun da. Bu necə mümkündür?", "Hər ikisi private IP-dir və hər biri öz evinin LAN-ında unikaldır. İnternetə hər ev öz routerinin public IP-si ilə çıxır (NAT). Public IP-lər isə dünyada unikaldır."),
    ("169.254.x.x ünvanı nə deməkdir?", "Bu APIPA ünvanıdır: kompüter DHCP-dən IP almağa çalışıb, cavab ala bilməyib və özünə avtomatik ünvan verib. Belə kompüter yalnız eyni 169.254.0.0/16 şəbəkəsindəki digər APIPA cihazları ilə danışa bilər, internetə çıxa bilməz. Səbəb: DHCP server yoxdur/işləmir, kabel/Wi-Fi problemi, VLAN səhvi."),
    ("MAC ünvanını dəyişmək olarmı?", "Bəli, proqram səviyyəsində (MAC spoofing/randomization). Müasir telefonlar məxfilik üçün hər Wi-Fi şəbəkəsində təsadüfi MAC istifadə edir. Ona görə MAC-a əsaslanan təhlükəsizlik tək başına etibarlı deyil — 802.1X kimi autentifikasiya lazımdır."),
    ("arp -a-da gateway üçün iki fərqli MAC görsəm nə edim?", "Bu, ARP spoofing və ya IP konflikti əlamətidir. Əvvəlcə çıxışı sübut kimi saxlayın (screenshot/fayl), sonra switch-də həmin MAC-ların portlarını tapın (show mac address-table address <MAC>). Gateway-in həqiqi MAC-ını router-dən təsdiqləyin. SOC-a bildirin — özünüz \"düzəltməyə\" tələsməyin."),
    ("ping keçmir — deməli host sönülüdür?", "Mütləq deyil: Windows Firewall və şəbəkə firewall-ları ICMP-ni bloklaya bilər. arp -a-da hostun MAC-ı görünürsə (eyni LAN-da), host canlıdır. TCP port testi (Test-NetConnection -Port) əlavə sübut verir."),
    ("TTL niyə 0-a enəndə paket atılır?", "Routing döngüsündə paketin sonsuza qədər fırlanmaması üçün. TTL hər router-də 1 azalır; 0 olanda router paketi atır və göndərənə ICMP Time Exceeded qaytarır."),
)

LAB = (
    T("i1", "terminal", "PC-ANALYST-in subnet mask-ı nədir?", accept=("255.255.255.0", "/24"), hint="ipconfig",
      explanation="255.255.255.0 (/24) — ilk 3 oktet şəbəkə, sonuncu host hissəsidir."),
    T("i2", "terminal", "PC-ANALYST hansı şəbəkədədir (şəbəkə ünvanı)?", accept=("192.168.10.0", "192.168.10.0/24"), hint="IP AND mask",
      explanation="192.168.10.25 AND 255.255.255.0 = 192.168.10.0."),
    T("i3", "terminal", "IP-ni DHCP-dən alıb? (ipconfig /all → DHCP Enabled)", options=("Bəli", "Xeyr"), correct=0, hint="ipconfig /all",
      explanation="DHCP Enabled: Yes, DHCP Server 192.168.10.5 — dynamic IP."),
    T("i4", "terminal", "ping 192.168.10.1, sonra arp -a. Gateway-in MAC ünvanı nədir?", accept=("00-0c-29-aa-10-01", "00:0c:29:aa:10:01", "000c.29aa.1001"),
      hint="ping 192.168.10.1 → arp -a", explanation="00-0c-29-aa-10-01 — ARP Reply ilə öyrənildi və cache-ə yazıldı."),
    T("i5", "terminal", "ping 192.168.20.25 (mail serveri) — TTL neçədir?", accept=("63",), hint="ping 192.168.20.25",
      explanation="Linux (64) − 1 router = 63."),
    T("i6", "terminal", "tracert 192.168.20.80 — birinci hop hansı IP-dir?", accept=("192.168.10.1",), hint="tracert 192.168.20.80",
      explanation="Başqa şəbəkəyə gedən paket əvvəlcə default gateway-ə (192.168.10.1) çatır."),
    T("i7", "capture", "Paket 2 (ARP Reply)-də Opcode dəyəri nədir?", accept=("2", "reply", "reply (2)"), hint="Paket 2 → ARP",
      explanation="Opcode 2 = Reply; Request-də 1."),
    T("i8", "capture", "Paket 4 (Echo reply)-də TTL neçədir və bu nə deməkdir?", options=("128 — Windows, 0 hop", "63 — Linux server, 1 router arxasında", "255 — Cisco", "64 — Linux, eyni LAN"), correct=1,
      hint="Paket 4 → IPv4 → TTL", explanation="TTL 63: Linux default 64, R1 1 azaldıb."),
    T("i9", "capture", "Paket 3-də Source IP və Destination IP nədir? Destination IP-ni yazın.", accept=("192.168.20.80",), hint="Paket 3 → IPv4",
      explanation="IP hədəfi son hədəfdir (192.168.20.80), Ethernet hədəfi isə R1-in MAC-ı — IP sabit, MAC hop-hop dəyişir."),
    T("i10", "capture", "Hansı paketlər IP konfliktini (və ya ARP spoofing-i) göstərir? İkinci, şübhəli MAC-ı yazın.", accept=("00:1a:2b:77:01:99", "00-1a-2b-77-01-99", "001a.2b77.0199"),
      hint="Paket 7 və 8", explanation="192.168.10.31 üçün həm 00:1a:2b:3c:4d:31, həm də 00:1a:2b:77:01:99 cavab verir."),
    T("i11", "evidence", "Bu ünvanlardan hansı private-dır?", options=("8.8.8.8", "172.20.5.10", "203.0.113.10", "198.51.100.1"), correct=1,
      explanation="172.16.0.0/12 (172.16–172.31) private aralıqdır. 203.0.113.0/24 və 198.51.100.0/24 sənədləşmə (documentation) aralıqlarıdır."),
    T("i12", "evidence", "Kompüterin IP-si 169.254.12.40-dır, gateway boşdur, kabel yaşıl işıq yandırır. Ən ehtimal olunan səbəb?",
      options=("DNS server işləmir", "Kompüter DHCP-dən IP ala bilmir (APIPA)", "IP konflikti", "TTL bitib"), correct=1,
      explanation="L1 qismən işləyir (link var), amma DHCP cavabı yoxdur: switch portu düzgün VLAN-dadırmı, DHCP server işləyirmi, pool doludurmu, port-security pozuntusu varmı — yoxlanılmalıdır."),
)

SOC = Soc(
    "Gateway-in MAC-ı dəyişdi: ARP spoofing şübhəsi",
    "SIEM alerti: \"192.168.10.1 (default gateway) üçün MAC ünvanı dəyişdi\". Eyni vaxtda maliyyə şöbəsindən iki istifadəçi brauzerdə sertifikat xəbərdarlığı gördüyünü bildirib. Sübutları araşdırın, hücumçu cihazı tapın və cavab addımlarını müəyyən edin. Bütün məlumatlar sintetikdir; heç bir real hücum aləti işlədilmir.",
    (
        ("SIEM alert", "2026-12-11 10:14:22 ARP-CHANGE ip=192.168.10.1 old_mac=00:0c:29:aa:10:01 new_mac=00:1a:2b:77:01:99 source=arpwatch"),
        ("PC-MUHASIB (192.168.10.31) — arp -a", "Interface: 192.168.10.31 --- 0x4\n  Internet Address      Physical Address      Type\n  192.168.10.1          00-1a-2b-77-01-99     dynamic\n  192.168.10.53         00-0c-29-aa-10-53     dynamic\n  192.168.10.66         00-1a-2b-77-01-99     dynamic"),
        ("R1 — show interfaces gi0/0 | include address", "Hardware is iGbE, address is 000c.29aa.1001 (bia 000c.29aa.1001)"),
        ("SW1 — show mac address-table address 001a.2b77.0199", "Vlan    Mac Address       Type        Ports\n   1    001a.2b77.0199    DYNAMIC     Fa0/14"),
        ("DHCP lease", "192.168.10.66  00:1a:2b:77:01:99  hostname=LT-TEMP-07  lease_start=2026-12-11 10:02"),
        ("Proxy log", "10:15:03 user=f.aliyeva host=192.168.10.31 url=https://bank-portal.example.com cert_error=UNKNOWN_ISSUER action=user_proceeded"),
    ),
    (
        T("s1", "evidence", "Gateway-in HƏQİQİ MAC ünvanı hansıdır?", accept=("000c.29aa.1001", "00:0c:29:aa:10:01", "00-0c-29-aa-10-01"),
          explanation="R1-in interfeysi (bia — burned-in address) 000c.29aa.1001 göstərir."),
        T("s2", "evidence", "arp -a-da hansı əlamət ARP spoofing-i açıq göstərir?", options=("192.168.10.53-ün MAC-ı", "Bir MAC (00-1a-2b-77-01-99) iki IP üçün görünür: gateway və 192.168.10.66", "Type dynamic-dir", "Interface 0x4"), correct=1,
          explanation="Bir MAC — iki IP: hücumçu həm öz IP-si (.66), həm də gateway IP-si üçün cavab verir."),
        T("s3", "evidence", "Hücumçu cihaz hansı switch portundadır?", accept=("fa0/14", "fastethernet0/14", "f0/14", "fastethernet 0/14"),
          explanation="show mac address-table address 001a.2b77.0199 → Fa0/14."),
        T("s4", "evidence", "Hücumçu cihazın IP-si və hostname-i nədir? IP-ni yazın.", accept=("192.168.10.66",),
          explanation="DHCP lease: 192.168.10.66, hostname LT-TEMP-07, 10:02-də qoşulub — alertdən 12 dəqiqə əvvəl."),
        T("s5", "evidence", "Proxy logu niyə vacibdir?", options=("Əhəmiyyəti yoxdur", "İstifadəçi saxta sertifikat xəbərdarlığını keçib (user_proceeded) — bank portalının məlumatları ələ keçirilmiş ola bilər", "Proxy işləmir", "DNS problemi göstərir"), correct=1,
          explanation="MITM zamanı istifadəçi xəbərdarlığı keçibsə, daxil etdiyi parol/sessiya kompromis sayılmalıdır."),
        T("s6", "evidence", "İlk cavab addımlarının düzgün ardıcıllığı hansıdır?",
          options=("Hücumçu PC-ni söndürüb loqları silmək", "Sübutları saxlamaq (arp -a, MAC cədvəli, pcap) → Fa0/14-ü izolyasiya etmək → qurbanların ARP cache-ini təmizləmək → f.aliyeva-nın parolunu sıfırlamaq və sessiyaları ləğv etmək → DAI/DHCP Snooping",
                   "Yalnız istifadəçiyə brauzeri yeniləməyi demək", "Router-i reload etmək"), correct=1,
          explanation="Sübut → izolyasiya → təmizləmə → hesabların qorunması → kök səbəbin aradan qaldırılması."),
    ),
    "Hücumun necə aşkarlandığını, sübutları (həqiqi və saxta MAC, port, IP, hostname, vaxt), təsiri və ilk cavab addımlarını 4–7 cümlə ilə yazın.",
    "10:14-də arpwatch gateway 192.168.10.1-in MAC-ının 00:0c:29:aa:10:01-dən 00:1a:2b:77:01:99-a dəyişdiyini aşkarladı; R1-in həqiqi MAC-ı 000c.29aa.1001-dir. PC-MUHASIB-in ARP cədvəlində eyni saxta MAC həm gateway, həm də 192.168.10.66 üçün görünür — klassik ARP spoofing (MITM). "
    "Saxta MAC SW1 Fa0/14-dədir; DHCP-ə görə bu, 10:02-də qoşulan LT-TEMP-07 (192.168.10.66) cihazıdır. f.aliyeva sertifikat xəbərdarlığını keçərək bank portalına daxil olub — onun məlumatları kompromis sayılmalıdır. "
    "Addımlar: sübutları saxlamaq, Fa0/14-ü izolyasiya etmək və cihazı fiziki götürmək, qurbanlarda arp -d, f.aliyeva-nın parolunu sıfırlamaq və sessiyaları ləğv etmək, DAI və DHCP Snooping-i aktivləşdirmək, hadisəni sənədləşdirmək.",
    ("Həqiqi MAC 000c.29aa.1001", "Saxta MAC 00:1a:2b:77:01:99", "Bir MAC — iki IP", "Fa0/14", "192.168.10.66 / LT-TEMP-07", "Sertifikat xəbərdarlığı keçilib", "İzolyasiya + parol sıfırlama", "DAI / DHCP Snooping"),
)

MODULE = TrackModule(
    key="ipv4-arp", num=5, category="ip", title="IPv4 Addressing & ARP", title_az="IPv4 ünvanlama və ARP", icon="🧭",
    summary="IP ünvanı və mask, IPv4/IPv6 ilk müqayisə, classful (tarixi), public/private/xüsusi ünvanlar, static/dynamic, MAC, fiziki və məntiqi ünvan, source/destination, unicast/broadcast/multicast, ARP və ARP spoofing, ICMP/ping/tracert/TTL.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=_V1.capture, soc=SOC,
    real_tools=(
        ("Windows CMD", "ipconfig /all", "IP, mask, gateway, DNS, MAC, DHCP"),
        ("Windows CMD", "arp -a", "ARP cədvəli: IP ↔ MAC"),
        ("Windows CMD", "arp -d *", "ARP cədvəlini təmizləmək (admin)"),
        ("Windows CMD", "tracert -d 8.8.8.8", "Hop-lar (ad həlli olmadan, daha sürətli)"),
        ("Linux", "ip addr; ip neigh", "IP-lər və ARP (neighbor) cədvəli"),
        ("Wireshark", "arp.duplicate-address-detected || arp.opcode == 2", "IP konflikti və ARP cavabları"),
        ("Wireshark", "icmp.type == 8 || icmp.type == 0", "ping sorğu və cavabları"),
    ),
    platform=(("Log Explorer — şəbəkə logları", "/logs"),),
)

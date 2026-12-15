"""Module 9: DHCP (artifact topic 4: server/client/pool, DORA, lease, static/dynamic/reservation, relay, DHCP vs DNS, lab 4 with
Server-PT and IOS DHCP, real life, FAQ, rogue DHCP and starvation, snooping, troubleshooting, PDU fields, break/fix, SOC view,
incident and quiz; plus the v1 DHCP module and its capture). All addresses are private or documentation ranges; logs are synthetic."""
from __future__ import annotations

from app.training.networking.content_b import DHCP as _V1
from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.track import Soc, TrackModule

BASICS = L(
    "basics", "DHCP nədir? Server, client və pool",
    "DHCP cihazlara avtomatik IP, mask, gateway və DNS verir (UDP 67/68). Server paylayır, client istəyir, pool — paylanacaq aralıq və parametrlər.",
    [
        S("Bu nədir və nə üçün yaradılıb?",
          "DHCP (Dynamic Host Configuration Protocol) — şəbəkəyə qoşulan cihazlara avtomatik olaraq IP ünvanı, Subnet Mask, Default Gateway, DNS server və digər parametrləri verən protokoldur (UDP 67/68).\n"
          "Nə üçün? Yüzlərlə cihaza əl ilə IP yazmaq yavaşdır, səhvlərə (IP conflict, səhv gateway) yol açır. Laptop və telefonlar isə daim şəbəkədən-şəbəkəyə keçir.\n"
          "Hansı problemi həll edir? Mərkəzləşdirilmiş, avtomatik və müvəqqəti (lease) ünvan paylanmasını: ünvanlar təkrar istifadə olunur, dəyişiklik bir yerdən edilir.\n"
          "Olmasaydı? Kafedə Wi-Fi-a qoşulmaq üçün administratordan IP istəməli olardınız; universitetdə hər tələbənin noutbukunu əl ilə konfiqurasiya etmək lazım olardı.",
          "DHCP = otelin resepsiyası: \"Boş otaq varmı?\" (Discover) → \"312 boşdur, səhər yeməyi 2-ci mərtəbədə, çıxış soldadır\" (Offer — IP, gateway, DNS) → \"312-ni götürürəm\" (Request) → açar və jurnal qeydi \"312 — 3 gecəlik\" (ACK + lease).",
          "Noutbuk ofis Wi-Fi-ına qoşulan kimi bir saniyədə 192.168.10.x ünvanını, gateway-i və DNS-i alır."),
        S("Server, client və pool",
          "• DHCP Server — ünvanları paylayan xidmət: Windows/Linux server, Cisco router (ip dhcp pool), ev routeri, Packet Tracer-də Server-PT (Services → DHCP), firewall.\n"
          "• DHCP Client — IP konfiqurasiyası \"DHCP / Obtain automatically\" olan cihaz. Client UDP 68, server UDP 67 portunu istifadə edir.\n"
          "• DHCP Pool (scope) — paylanacaq ünvanlar aralığı və parametrlər: şəbəkə, aralıq (start–end), mask, default-router, dns-server, domen adı, lease müddəti. Bəzi ünvanlar pool-dan xaric edilir (excluded) — gateway, serverlər, printerlər üçün.\n"
          "Nümunə: pool \"192.168.10.100-dən başla, 50 nəfərə qədər, mask 255.255.255.0, gateway 192.168.10.1, DNS 192.168.10.3\". PC qoşulan kimi bu dörd məlumatın hamısını alır.",
          note="Digər mövzularla əlaqə: DHCP 5–7-ci modullardakı IP/mask/gateway-i avtomatlaşdırır; Discover broadcast-dır və router-dən keçmir — buna görə Relay Agent lazımdır; DHCP client-ə DNS serverin ünvanını verir (10-cu modul); ev routerində DHCP server daxildir (12-ci modul); VLAN-larda hər VLAN üçün ayrıca pool olur (15-ci modul).", kind="tip"),
    ],
    [
        Q("q1", "DHCP client-ə hansı parametrləri verə bilər?", ["Yalnız IP", "IP, mask, gateway, DNS və s.", "Yalnız DNS", "Yalnız MAC"], 1, "DHCP tam IP konfiqurasiyası verir."),
        Q("q2", "DHCP server hansı UDP portunda dinləyir?", ["53", "67", "68", "80"], 1, "Server 67, client 68. (V1 sualı.)"),
        Q("q3", "Pool-dan niyə bəzi ünvanlar xaric edilir?", ["Sürət üçün", "Gateway, server və printerlərin static ünvanları ilə konflikt olmasın", "Lease qısalsın", "DNS üçün"], 1, "Static ünvanlar pool-a düşərsə IP conflict yaranır."),
    ],
    [PT("t4-a", "Server-PT-də ilk DHCP pool-u yarat", "ok", [
        ("do", "1 Server, 1 2960, 2 PC qoyun və Straight-Through ilə qoşun."),
        ("do", "Server0 → Desktop → IP Configuration → Static: 192.168.10.2 / 255.255.255.0 / GW 192.168.10.1 / DNS 192.168.10.3."),
        ("do", "Server0 → Services → DHCP → Service On. serverPool: Default Gateway 192.168.10.1, DNS 192.168.10.3, Start IP 192.168.10.100, Mask 255.255.255.0, Maximum Number of Users 50 → Save."),
        ("do", "PC1 → IP Configuration → DHCP seçin."),
    ], "\"DHCP request successful\" və PC1-də 192.168.10.100, gateway 192.168.10.1, DNS 192.168.10.3. PC2 .101 alacaq.")],
)

DORA = L(
    "dora", "DORA prosesi",
    "Discover (client → hamı) → Offer (server → təklif) → Request (client → \"qəbul edirəm\") → ACK (server → təsdiq). Client UDP 68, server UDP 67.",
    [
        S("Dörd mərhələ",
          "IP-si olmayan kompüter Discover göndərir (broadcast, 0.0.0.0 → 255.255.255.255). Server Offer ilə ünvan təklif edir, kompüter Request ilə qəbul edir, server ACK ilə təsdiqləyir.",
          "DORA oteldə otaq almaq kimidir: \"Otaq var?\" — \"204 boşdur\" — \"Götürürəm\" — \"Açar sizindir\".",
          table=[["Mərhələ", "Kim → kimə", "Source IP : Port", "Destination IP : Port", "Növ", "Məzmun"],
                 ["Discover", "Client → hamı", "0.0.0.0 : 68", "255.255.255.255 : 67", "Broadcast", "\"IP lazımdır\", client MAC (chaddr), Transaction ID"],
                 ["Offer", "Server → client", "Server IP : 67", "255.255.255.255 (və ya təklif olunan IP) : 68", "Broadcast/Unicast", "Təklif olunan IP (yiaddr), mask, gateway, DNS, lease, server-id"],
                 ["Request", "Client → hamı", "0.0.0.0 : 68", "255.255.255.255 : 67", "Broadcast", "\"Bu serverin bu təklifini qəbul edirəm\" (requested IP + server-id)"],
                 ["Acknowledge", "Server → client", "Server IP : 67", "255.255.255.255 (və ya IP) : 68", "Broadcast/Unicast", "Təsdiq, lease müddəti"]]),
        S("Hər mərhələnin məntiqi",
          "• Discover — client-in hələ IP-si yoxdur, serveri də tanımır → yeganə seçim broadcast.\n"
          "• Offer — server pool-dan boş ünvan seçir (bəzən əvvəlcə ping ilə yoxlayır ki, ünvanı başqası istifadə etmir).\n"
          "• Request — niyə broadcast? Şəbəkədə bir neçə DHCP server ola bilər; hamısı client-in hansı təklifi seçdiyini bilməlidir ki, digərləri öz təkliflərini geri götürsün.\n"
          "• ACK — server icarəni qeydə alır; client ünvanı tətbiq edir (çox vaxt əvvəlcə ARP ilə konflikt yoxlayır). Server ünvanı verə bilmirsə NAK göndərir və client prosesə yenidən başlayır.\n"
          "Digər mesajlar: DECLINE (client ünvanın artıq istifadə olunduğunu aşkar edib), RELEASE (ipconfig /release), INFORM (IP-si static olan client yalnız digər parametrləri istəyir).",
          code="Addım-addım (PC1 → SW1 → Server0):\n1. PC1 DHCP rejimində, IP 0.0.0.0\n2. Discover: 0.0.0.0:68 → 255.255.255.255:67, Dst MAC FFFF.FFFF.FFFF — switch flood edir; server qəbul edir, digərləri atır\n"
               "3. Offer:    192.168.10.2:67 → 255.255.255.255:68, təklif 192.168.10.100\n4. Request:  yenə broadcast — \"192.168.10.100-ü 192.168.10.2-dən qəbul edirəm\"\n"
               "5. ACK:      təsdiq; PC1 ünvanı tətbiq edir; server binding cədvəlinə yazır\n6. ARP ilə konflikt yoxlaması\n7. Lease-in 50%-ində unicast yenilənmə\n8. ipconfig /release → RELEASE"),
    ],
    [
        Q("q1", "DORA-nın düzgün ardıcıllığı hansıdır?", ["Discover, Offer, Request, ACK", "Request, Offer, Discover, ACK", "Discover, Request, Offer, ACK", "Offer, Discover, ACK, Request"], 0, "Discover → Offer → Request → ACK. (V1 sualı.)"),
        Q("q2", "DHCP Discover paketinin Source və Destination IP-ləri?", ["192.168.10.100 → 192.168.10.2", "0.0.0.0 → 255.255.255.255", "0.0.0.0 → 192.168.10.1", "255.255.255.255 → 0.0.0.0"], 1, "Client-in IP-si yoxdur və serveri tanımır — məhdud broadcast."),
        Q("q3", "DHCP Request niyə broadcast göndərilir?", ["Client serverin IP-sini bilmir", "Bütün DHCP serverlər client-in hansı təklifi qəbul etdiyini bilsin deyə", "Router-dən keçsin deyə", "Lease-i uzatmaq üçün"], 1, "Client serverin IP-sini Offer-dən artıq bilir; broadcast digər serverlərin təkliflərini geri götürməsi üçündür."),
        Q("q4", "Client ünvanın artıq istifadə olunduğunu aşkar edəndə hansı mesajı göndərir?", ["RELEASE", "INFORM", "DECLINE", "NAK"], 2, "DECLINE — \"bu ünvan məşğuldur\"."),
    ],
    [PT("t4-b", "DORA-nın 4 paketini Simulation-da tut", "ok", [
        ("sim", "Simulation → Edit Filters → yalnız DHCP."),
        ("do", "PC1 → IP Configuration → əvvəl Static, sonra yenidən DHCP seçin (və ya Command Prompt-da ipconfig /renew)."),
        ("sim", "Capture/Forward ilə irəliləyin; Event List-də ardıcıl 4 DHCP sətri yaranır."),
        ("look", "Hər birinə klik → OSI Model → Layer 3: Discover-də Src IP 0.0.0.0, Dst IP 255.255.255.255; Layer 4: UDP, Src Port 68, Dst Port 67."),
        ("look", "Outbound PDU Details → DHCP bölməsi: OP sahəsi (1 = request, 2 = reply), YOUR IP (təklif olunan ünvan)."),
    ], "4 paket: Discover → Offer → Request → ACK. PT-də mesaj adları PDU details-də görünür (versiyaya görə format fərqli ola bilər).")],
)

LEASE = L(
    "lease", "IP Allocation və Lease Time",
    "Ünvan müvəqqəti verilir: lease-in 50%-ində (T1) unicast yeniləmə, 87.5%-ində (T2) broadcast; bitərsə yenidən DORA.",
    [
        S("Üç ayırma üsulu",
          "• Dynamic allocation — pool-dan müvəqqəti (lease) ünvan. Ən geniş yayılmış üsul.\n"
          "• Automatic allocation — pool-dan daimi ünvan (lease sonsuz).\n"
          "• Manual allocation / Reservation — konkret MAC-a həmişə eyni ünvan.",
          "Lease kirayə müqaviləsidir: müddət bitəndə uzadılmasa, otaq başqasına verilir.",
          "ipconfig /all-da \"Lease Obtained\" və \"Lease Expires\" sətirləri görünür."),
        S("Lease Time, T1 və T2",
          "Lease Time — ünvanın client-ə verildiyi müddət (Cisco router-də default 1 gün, Windows Server-də 8 gün, ev routerlərində çox vaxt 24 saat; Packet Tracer Server-PT-də lease parametri GUI-də göstərilmir). Client:\n"
          "• müddətin 50%-ində (T1) serverə unicast Request göndərib uzatmağa çalışır;\n"
          "• alınmasa, 87.5%-ində (T2) broadcast ilə istənilən serverdən uzatmağa çalışır;\n"
          "• lease bitərsə ünvanı istifadə etməyi dayandırır və DORA-ya yenidən başlayır.\n"
          "Qısa lease — tez dəyişən mühitlər (kafe Wi-Fi, konfrans, qonaq şəbəkəsi — məs. 1 saat); uzun lease — sabit ofis kompüterləri.",
          table=[["Lease 24 saat", "Vaxt", "Hadisə"], ["ACK", "0 saat", "Lease başladı"], ["T1", "12 saat", "Unicast Request → ACK: uzadıldı"],
                 ["T2", "21 saat", "T1 alınmayıbsa broadcast Request"], ["Bitmə", "24 saat", "Ünvan buraxılır, yenidən Discover"]],
          note="SOC üçün vacib: IP dinamikdirsə, \"bu IP kim idi?\" sualına cavab vaxtdan asılıdır. Alert vaxtında həmin IP-ni hansı MAC/hostname-in tutduğunu DHCP logundan tapın — bir saat sonra həmin IP başqa cihazda ola bilər.", kind="soc"),
    ],
    [
        Q("q1", "Client lease-i ilk dəfə nə vaxt uzatmağa çalışır?", ["Lease bitəndə", "50%-ində (T1), unicast", "87.5%-ində, unicast", "Hər saat"], 1, "T1 = 50%, unicast serverə."),
        Q("q2", "Qonaq Wi-Fi üçün hansı lease uyğundur?", ["30 gün", "Qısa (məs. 1 saat)", "Sonsuz", "Lease lazım deyil"], 1, "Cihazlar tez gəlib gedir — pool tez boşalmalıdır."),
        Q("q3", "ipconfig /release nə edir?", ["Yeni IP alır", "Ünvanı serverə qaytarır (RELEASE), IP 0.0.0.0 olur", "DNS cache-i təmizləyir", "Kartı söndürür"], 1, "Sonra ipconfig /renew yeni DORA başladır."),
    ],
    [PT("t4-c", "Release və Renew ilə ünvanı burax və geri al", "lim", [
        ("cmd", "PC1 > Command Prompt: ipconfig /release"),
        ("look", "IP 0.0.0.0 olur — ünvan serverə qaytarıldı (Simulation-da DHCP Release paketi görünə bilər)."),
        ("cmd", "PC1 > ipconfig /renew"),
        ("look", "PC1 yenidən IP alır — çox vaxt əvvəlki ünvanı."),
        ("cmd", "PC1 > ipconfig /all"),
    ], "Lease-in buraxılmasını və yenilənməsini əl ilə gördünüz.",
        "PT-də Server-PT DHCP xidmətində lease time sahəsi yoxdur; vaxtın keçməsini real izləmək mümkün deyil. Router (IOS) DHCP-də lease əmri bəzi PT versiyalarında dəstəklənmir.")],
)

RESERVATION = L(
    "static-reservation", "Dynamic IP, Static IP və DHCP Reservation",
    "Dynamic — pool-dan; Static — əl ilə (server, printer); Reservation — DHCP həmişə eyni MAC-a eyni IP verir. Static ünvanlar pool-dan xaric edilməlidir.",
    [
        S("Müqayisə",
          "Reservation həm \"sabit ünvan\", həm də \"mərkəzi idarə\" üstünlüyünü birləşdirir. Cisco IOS-da ip dhcp pool PRINTER → host 192.168.10.50 255.255.255.0 → client-identifier 01xx.xxxx.xxxx.xx (və ya hardware-address) ilə edilir; Packet Tracer Server-PT-nin GUI-sində reservation sahəsi yoxdur.",
          table=[["", "Static IP", "Dynamic IP (DHCP)", "DHCP Reservation"], ["Harada konfiqurasiya olunur?", "Cihazın özündə", "DHCP serverdə (pool)", "DHCP serverdə (MAC → IP)"],
                 ["Ünvan dəyişirmi?", "Xeyr", "Dəyişə bilər", "Xeyr"], ["Mərkəzi idarə", "Yox", "Var", "Var"],
                 ["Tipik istifadə", "Router, switch, əsas serverlər (DHCP serverin özü də!)", "İstifadəçi PC-ləri, telefonlar", "Printerlər, kameralar, kiçik serverlər"]]),
        S("Konflikt riski və excluded-address",
          "Printer static 192.168.10.100, pool da .100-dən başlayır → DHCP eyni ünvanı PC-yə verə bilər → IP conflict. Həll: pool-u .100-dən sonra başlatmaq və ya router DHCP-də ip dhcp excluded-address.",
          code="ip dhcp excluded-address 192.168.20.1 192.168.20.10\nip dhcp pool LAN20\n network 192.168.20.0 255.255.255.0\n default-router 192.168.20.1\n dns-server 192.168.10.3\nend\nshow ip dhcp binding",
          note="Niyə DHCP serverin özünə static IP verilməlidir? Relay agentlər (ip helper-address) və yeniləmə (renew) serverin unicast ünvanını istifadə edir; ünvan dəyişsə, relay və renew pozulur. Server özünə özü ünvan da verə bilməz.", kind="warn"),
    ],
    [
        Q("q1", "Printerə həmişə eyni IP, amma mərkəzi idarə ilə — hansı üsul?", ["Dynamic", "DHCP Reservation", "APIPA", "Static, pool daxilində"], 1, "Reservation MAC → IP bağlayır."),
        Q("q2", "Printer static 192.168.10.100, pool .100-dən başlayır. Nə baş verə bilər?", ["Heç nə", "IP conflict", "Printer daha sürətli olar", "DNS işləməz"], 1, "DHCP eyni ünvanı başqa cihaza verə bilər."),
        Q("q3", "ip dhcp excluded-address 192.168.20.1 192.168.20.10-dan sonra birinci client hansı IP-ni alacaq?", ["192.168.20.1", "192.168.20.10", "192.168.20.11", "192.168.20.100"], 2, ".1–.10 xaric edilib."),
    ],
    [PT("t4-d", "Router-də DHCP qur və static ünvanları xaric et", "lim", [
        ("cmd", "R1(config)# ip dhcp excluded-address 192.168.20.1 192.168.20.10"),
        ("cmd", "R1(config)# ip dhcp pool LAN20"),
        ("cmd", "R1(dhcp-config)# network 192.168.20.0 255.255.255.0"),
        ("cmd", "R1(dhcp-config)# default-router 192.168.20.1"),
        ("cmd", "R1(dhcp-config)# dns-server 192.168.10.3"),
        ("do", "R1 G0/1-ə 192.168.20.1/24 verin, LAN 20-dəki PC-ni DHCP-yə keçirin."),
        ("cmd", "R1# show ip dhcp binding"),
    ], "PC 192.168.20.11 alır (.1–.10 xaric edilib). show ip dhcp binding-də IP ↔ MAC uyğunluğu görünür.",
        "PT IOS-da reservation (host + client-identifier) adətən dəstəklənmir. Alternativ: printerə static IP verib, həmin ünvanı excluded-address ilə pool-dan çıxarmaq.")],
)

RELAY = L(
    "relay", "DHCP Relay Agent (ip helper-address)",
    "Discover broadcast-dır və router-i keçmir. Client tərəfdəki router interfeysində ip helper-address onu unicast ilə serverə ötürür; giaddr-a görə server doğru pool-u seçir.",
    [
        S("Necə işləyir?",
          "Hər VLAN/subnet üçün ayrıca DHCP server qoymaq səmərəsizdir. Həll — DHCP Relay Agent: client-in şəbəkəsindəki router interfeysində ip helper-address 192.168.10.2. "
          "Router həmin interfeysdə tutduğu DHCP broadcast-ını unicast paketə çevirib DHCP serverə göndərir və giaddr sahəsinə öz interfeysinin IP-sini yazır. Server giaddr-a görə doğru pool-u seçir. Cavab da relay vasitəsilə client-ə qaytarılır.",
          "Relay katibə kimidir: zəngi başqa binadakı müdürə yönləndirir və \"3-cü mərtəbədən zəng edirlər\" deyir.",
          "PC2 (LAN 20) Discover göndərir → R1 (ip helper-address 192.168.10.2) onu Server0-a unicast ötürür, GIADDR = 192.168.20.1 → Server LAN 20 pool-undan təklif verir."),
        S("Harada yazılır və nəyi ötürür?",
          "Helper client-lərin olduğu şəbəkəyə baxan interfeysdə (və ya VLAN-ın SVI-sində) yazılır, server tərəfində yox. Məs. PC3 192.168.20.0/24-dədir → interface g0/1 altında.",
          code="R1(config)# interface g0/1\nR1(config-if)# ip helper-address 192.168.10.2",
          note="Cisco-da ip helper-address default olaraq bir neçə UDP xidmətinin broadcast-larını ötürür: DHCP/BOOTP 67/68, TFTP 69, DNS 53, NetBIOS 137/138, TACACS 49, Time 37. Lazımsız olanlar no ip forward-protocol udp <port> ilə söndürülə bilər.", kind="tip"),
    ],
    [
        Q("q1", "DHCP server başqa şəbəkədədir. Router-də nə lazımdır?", ["ip helper-address", "ip route 0.0.0.0", "switchport trunk", "NAT"], 0, "ip helper-address broadcast-ı serverə ötürür. (V1 sualı.)"),
        Q("q2", "Client-lər 192.168.30.0/24-də, server 192.168.10.2-də. Helper harada yazılır?", ["Serverin switch portunda", "Router-in 192.168.10.1 interfeysində", "Router-in 192.168.30.0/24-ə baxan interfeysində", "Client-lərin özündə"], 2, "Relay broadcast-ı client tərəfdə tutmalıdır."),
        Q("q3", "Server relay-dən gələn sorğuda hansı pool-u seçəcəyini nəyə görə bilir?", ["Client MAC", "GIADDR (relay interfeysinin IP-si)", "TTL", "DNS"], 1, "giaddr pool-un şəbəkəsini göstərir."),
    ],
    [PT("t4-e", "ip helper-address ilə başqa LAN-a DHCP ver", "ok", [
        ("do", "Server0-da ikinci pool: Pool Name LAN20, Gateway 192.168.20.1, DNS 192.168.10.3, Start IP 192.168.20.100, Mask 255.255.255.0 → Add. (Router-də əvvəlki LAN20 pool varsa: no ip dhcp pool LAN20.)"),
        ("cmd", "R1(config)# interface g0/1"),
        ("cmd", "R1(config-if)# ip helper-address 192.168.10.2"),
        ("do", "LAN 20-dəki PC-də DHCP-ni yenidən seçin."),
        ("sim", "Simulation → filter DHCP: R1-dən Server0-a gedən paketə klik → Layer 3 Src IP 192.168.20.1, Dst IP 192.168.10.2 (unicast)."),
    ], "PC 192.168.20.100 alır. Server və client fərqli şəbəkələrdədir, amma relay sayəsində DORA işləyir.")],
)

VS_DNS = L(
    "dhcp-vs-dns", "DHCP və DNS fərqi",
    "DHCP — \"mənim ünvanım nədir?\" (UDP 67/68). DNS — \"o saytın ünvanı nədir?\" (UDP/TCP 53). DHCP client-ə DNS serverin ünvanını da verir.",
    [
        S("Müqayisə",
          "Əvvəl DHCP (PC öz IP-sini və DNS server ünvanını alır), sonra DNS (\"www.netlab.local nədir?\" → \"10.10.10.3\").",
          "DHCP: \"mənə ünvan ver\". DNS: \"o adın ünvanını de\". DHCP qoşulanda bir dəfə işləyir; DNS hər yeni sayta girəndə.",
          table=[["", "DHCP", "DNS"], ["Sual", "\"Mənim IP-m nə olsun?\"", "\"Bu adın IP-si nədir?\""], ["Nə verir?", "Cihazın öz konfiqurasiyası (IP, mask, GW, DNS)", "Başqa cihazın (serverin) IP ünvanı"],
                 ["Nə vaxt işləyir?", "Qoşulanda və lease yenilənəndə", "Hər yeni ada müraciətdə (cache-dən kənar)"], ["Port", "UDP 67/68", "UDP/TCP 53"],
                 ["Əlaqə", "Client-ə DNS serverin ünvanını verir", "İşləməsi üçün client-də DNS server ünvanı olmalıdır"]]),
    ],
    [
        Q("q1", "ipconfig /all-da \"DNS Servers\" sətrindəki dəyər haradan gəlib (DHCP client-də)?", ["DNS serverin özündən", "DHCP ACK-dən", "Router-in routing table-ından", "ARP-dan"], 1, "DHCP DNS server ünvanını da paylayır."),
        Q("q2", "Hansı protokol \"www.netlab.local\" adını IP-yə çevirir?", ["DHCP", "DNS", "ARP", "ICMP"], 1, "Ad → IP — DNS."),
    ],
    [PT("t4-f", "DHCP-dən gələn DNS ünvanını yoxla", "ok", [
        ("cmd", "PC1 > Command Prompt: ipconfig /all"),
        ("look", "DNS Servers sətrində pool-da yazdığınız 192.168.10.3 görünür — bu məlumat DHCP ACK ilə gəldi."),
        ("sim", "Simulation → DHCP ACK paketinin PDU Details-ində DNS (və gateway) sahələrini axtarın."),
    ], "DHCP həm IP, həm də DNS serverin ünvanını verdi. DNS sorğusunun özünü 10-cu modulda görəcəksiniz.")],
)

LAB4 = L(
    "lab4", "Laboratoriya 4: DHCP Server, avtomatik IP və DHCP Relay",
    "Server-PT ilə iki pool (LAN 10 və relay ilə LAN 20), alternativ olaraq IOS DHCP server; ipconfig /all, release/renew və Simulation ilə yoxlama.",
    [
        S("Cihazlar, kabellər və IP planı",
          "1 × Router 2911 (və ya 1941), 2 × Switch 2960-24TT, 1 × Server-PT (Server0), 3 × PC-PT (PC1, PC2 — LAN 10, PC3 — LAN 20). Kabellər hamısı Copper Straight-Through: PC1 → SW1 Fa0/1, PC2 → Fa0/2, Server0 → Fa0/3, SW1 Gi0/1 → R1 G0/0, R1 G0/1 → SW2 Gi0/1, SW2 Fa0/1 → PC3.",
          table=[["Cihaz", "IP", "Mask", "Gateway", "DNS", "Üsul"], ["R1 G0/0", "192.168.10.1", "255.255.255.0", "—", "—", "Static (CLI)"], ["R1 G0/1", "192.168.20.1", "255.255.255.0", "—", "—", "Static (CLI)"],
                 ["Server0", "192.168.10.2", "255.255.255.0", "192.168.10.1", "192.168.10.3", "Static — server özü DHCP-dən ünvan almamalıdır"],
                 ["PC1, PC2", "DHCP: 192.168.10.100-dən", "255.255.255.0", "192.168.10.1", "192.168.10.3", "DHCP"], ["PC3", "DHCP: 192.168.20.100-dən", "255.255.255.0", "192.168.20.1", "192.168.10.3", "DHCP (relay ilə)"]],
          note="192.168.10.3 — gələcək DNS server üçün ayrılmış ünvandır; bu laboratoriyada sadəcə parametr kimi paylanır.", kind="pt"),
        S("R1: interfeyslər və relay; Server0: DHCP xidməti",
          "• ip helper-address 192.168.10.2 — DHCP Relay: G0/1-də tutulan DHCP broadcast-larını unicast olaraq 192.168.10.2-yə ötür. Helper client tərəfdəki interfeysdə yazılır.\n"
          "• show running-config — ip helper-address sətrinin G0/1 altında olduğunu yoxlayın.\n"
          "Server0: Desktop → IP Configuration → Static (192.168.10.2/24, GW 192.168.10.1, DNS 192.168.10.3). Services → DHCP: Service On; serverPool: Gateway 192.168.10.1, DNS 192.168.10.3, Start IP 192.168.10.100, Mask 255.255.255.0, Maximum Number of Users 100 (→ .100–.199) → Save. "
          "LAN 20 üçün yeni pool: LAN20, Gateway 192.168.20.1, DNS 192.168.10.3, Start IP 192.168.20.100, Mask 255.255.255.0, Max users 50 → Add.\n"
          "Client-lər: PC1, PC2, PC3 → IP Configuration → DHCP. \"DHCP request successful.\" çıxmalıdır. \"DHCP failed. APIPA is being used.\" çıxarsa — troubleshooting dərsinə baxın.",
          code="enable\nconfigure terminal\nhostname R1\ninterface gigabitEthernet 0/0\n ip address 192.168.10.1 255.255.255.0\n no shutdown\ninterface gigabitEthernet 0/1\n ip address 192.168.20.1 255.255.255.0\n ip helper-address 192.168.10.2\n no shutdown\nend\nshow ip interface brief\nshow running-config",
          note="Relay ilə gələn sorğuda Server-PT giaddr-a (192.168.20.1) uyğun gələn pool-u seçir — buna görə LAN20 pool-unun Default Gateway sahəsi relay interfeysinin IP-si ilə eyni olmalıdır.", kind="pt"),
        S("Alternativ: DHCP-ni router-in özündə qurmaq (IOS)",
          "Server0-ın DHCP xidmətini Off edin və R1-də aşağıdakını yazın.\n"
          "• ip dhcp excluded-address ... — bu aralıq paylanmayacaq (gateway, serverlər, printerlər). Pool-dan əvvəl yazmaq yaxşı təcrübədir.\n"
          "• ip dhcp pool LAN10 — pool yaradır və R1(dhcp-config)# rejiminə keçir.\n"
          "• network — hansı şəbəkənin ünvanları paylanacaq (router pool-u uyğun interfeysə bağlayır).\n"
          "• default-router / dns-server / domain-name — client-lərə veriləcək gateway, DNS və domen suffiksi.\n"
          "• show ip dhcp pool / binding / conflict — pool-lar və istifadə, IP ↔ MAC və lease bitmə vaxtı, konfliktli ünvanlar.",
          code="configure terminal\nip dhcp excluded-address 192.168.10.1 192.168.10.99\nip dhcp excluded-address 192.168.20.1 192.168.20.99\nip dhcp pool LAN10\n network 192.168.10.0 255.255.255.0\n default-router 192.168.10.1\n dns-server 192.168.10.3\n domain-name netlab.local\n exit\n"
               "ip dhcp pool LAN20\n network 192.168.20.0 255.255.255.0\n default-router 192.168.20.1\n dns-server 192.168.10.3\n end\nshow ip dhcp pool\nshow ip dhcp binding\nshow ip dhcp conflict",
          note="IOS DHCP server istifadə edəndə G0/1-dəki ip helper-address artıq lazım deyil — no ip helper-address 192.168.10.2 ilə silin. Real IOS-da pool daxilində lease 7 (7 gün) əmri ilə lease dəyişdirilir; PT-nin bəzi versiyaları bu əmri qəbul etmir.", kind="warn"),
        S("Yoxlama",
          "• ipconfig /all — IP, mask, gateway, DNS və DHCP Server sahəsi (192.168.10.2).\n"
          "• ipconfig /release → /renew — ünvanı qaytarır və DORA-nı yenidən başladır.\n"
          "• ping 192.168.10.1 və ping 192.168.20.100 (PC3-də ipconfig ilə ünvanı yoxlayın).\n"
          "Simulation (filter DHCP): PC3-də ipconfig /renew — Discover R1-ə çatır → R1 onu unicast olaraq Server0-a göndərir (Source 192.168.20.1, Destination 192.168.10.2) → Offer relay-ə → PC3-ə. PC1-də isə DORA router-ə toxunmadan LAN daxilində tamamlanır.\n"
          "Yekun: PC1/PC2 192.168.10.100 və .101, PC3 192.168.20.100; bütün PC-lər bir-birinə ping edir; IOS variantında show ip dhcp binding client-ləri göstərir."),
    ],
    [
        Q("q1", "Server-PT-də Maximum Number of Users 100, Start IP 192.168.10.100. Son paylanacaq ünvan?", ["192.168.10.200", "192.168.10.199", "192.168.10.254", "192.168.10.100"], 1, "100 ünvan: .100–.199."),
        Q("q2", "IOS DHCP-də hansı əmr IP ↔ MAC uyğunluğunu göstərir?", ["show ip dhcp pool", "show ip dhcp binding", "show ip route", "show arp dhcp"], 1, "binding — verilmiş ünvanlar."),
        Q("q3", "Router özü DHCP server olanda G0/1-də ip helper-address lazımdırmı?", ["Bəli, həmişə", "Xeyr — server router-in özüdür; helper-i silmək lazımdır", "Yalnız VLAN-da", "Yalnız DNS üçün"], 1, "Helper qalsa, sorğular köhnə serverə də gedəcək."),
    ],
    [PT("t4-lab", "Laboratoriya 4-ü tam qur", "ok", [
        ("do", "Topologiyanı və kabelləri qurun; R1 konfiqurasiyasını yazın (helper G0/1 altında)."),
        ("do", "Server0: static IP, DHCP On, serverPool və LAN20 pool-ları."),
        ("do", "PC1, PC2, PC3 → DHCP."),
        ("cmd", "PC3 > ipconfig /all"),
        ("sim", "Simulation (DHCP): PC3-də ipconfig /renew — R1 → Server0 unicast paketini açın."),
        ("do", "Alternativ: Server0 DHCP Off, R1-də IOS pool-larını yazın, helper-i silin; show ip dhcp binding."),
        ("check", "PC1 .100, PC2 .101, PC3 192.168.20.100; hamısı bir-birinə ping edir."),
    ], "Bir server iki şəbəkəyə ünvan paylayır; relay sayəsində broadcast router-dən \"keçdi\".")],
)

SEE = L(
    "see-yourself", "Bunu özün gör: DORA paketlərinin içi",
    "DHCP paketləri ən \"danışan\" paketlərdir: IP, mask, gateway və DNS Offer/ACK-in içində açıq yazılıb. Səhv gateway də məhz orada görünür.",
    [
        S("Event List-də nə görəcəksiniz?",
          "PC1 → IP Configuration → Static, sonra Simulation → Edit Filters → yalnız DHCP, sonra yenidən DHCP. \"Requesting IP Address…\" mesajı Simulation-da addımlar bitənə qədər qalır — bu normaldır. "
          "Switch broadcast-ı bütün portlara (R1 və PC2 daxil) flood etdiyi üçün əlavə sətirlər görəcəksiniz: R1 və PC2 həmin DHCP mesajlarını atır.",
          table=[["Sıra", "Type / At Device", "Gözlənilən"], ["1", "DHCP at PC1", "Discover — broadcast, 0.0.0.0 → 255.255.255.255"], ["2", "DHCP at Server0", "Server Discover-i qəbul edir, Offer hazırlayır"],
                 ["3", "DHCP at PC1", "Request — broadcast"], ["4", "DHCP at Server0 → PC1", "ACK — parametrlər təsdiqlənir"]]),
        S("Discover: PC1, Outbound PDU Details",
          "OSI Model tabı: PC1-də Layer 7 — \"The DHCP client sends a DHCP DISCOVER\"; Layer 4 — UDP; Layer 3 — broadcast IP; Layer 2 — broadcast frame.",
          table=[["Sahə", "Bu paketdə nə görəcəksiniz?", "PT-də harada?"], ["Ethernet Header", "DEST ADDR FFFF.FFFF.FFFF, SRC ADDR PC1-in MAC-ı, TYPE 0x0800", "Ethernet II"],
                 ["Source IP", "0.0.0.0 — client-in hələ IP-si yoxdur", "IP → SRC IP"], ["Destination IP", "255.255.255.255 — limited broadcast", "IP → DST IP"],
                 ["IP Header", "PRO 0x11 (17 = UDP), TTL", "IP bölməsi"], ["UDP Header", "SRC PORT 68, DEST PORT 67", "UDP bölməsi"], ["TCP Flags", "Yoxdur — DHCP UDP üzərindədir", "—"],
                 ["DHCP sahələri", "OP 1 (request), CHADDR = client MAC, TRANSACTION ID", "DHCP bölməsi"]]),
        S("Offer / ACK: Server0, Outbound PDU Details",
          "PT DHCP PDU-sunda option-ları real Wireshark-dakı kimi \"Option 3, Option 6\" adları ilə deyil, sadələşdirilmiş sahələr kimi göstərə bilər — dəyərlər eynidir.",
          table=[["Sahə", "Bu paketdə nə görəcəksiniz?", "PT-də harada?"], ["Source IP / Port", "192.168.10.2, UDP 67", "IP, UDP"], ["Destination", "Client-ə (bəzən broadcast, bəzən təklif olunan IP-yə), UDP 68", "IP, UDP"],
                 ["YIADDR", "192.168.10.100 — client-ə təklif olunan IP", "DHCP → YOUR CLIENT ADDRESS"], ["Subnet Mask", "255.255.255.0", "DHCP options"],
                 ["Router (Gateway)", "192.168.10.1 — səhv gateway məhz burada görünür", "DHCP options"], ["DNS", "192.168.10.3", "DHCP options"]]),
        S("Nəticə alınmadıqda",
          "• PC1-də 169.254.x.x → DHCP cavabı gəlməyib: Server0-da DHCP On? Save basılıb?\n"
          "• Server0-un IP-si statikdir və pool ilə eyni şəbəkədədir?\n"
          "• Event List-də Discover Server0-a çatırmı? Çatmırsa — kabel/port.\n"
          "• Pool doludur (Maximum Number of Users) və ya Start IP serverin öz IP-si ilə toqquşur?\n"
          "• Başqa DHCP server varmı (rogue)? İki fərqli Offer görünürsə — SOC dərsinə baxın."),
    ],
    [
        Q("q1", "DHCP Offer-də client-ə təklif olunan IP hansı sahədədir?", ["CHADDR", "YIADDR (Your IP)", "GIADDR", "SIADDR"], 1, "YIADDR — \"your IP address\"."),
        Q("q2", "Discover-in Layer 4 başlığı?", ["TCP 68 → 67", "UDP 68 → 67", "UDP 67 → 68", "TCP 53"], 1, "Client 68-dən serverin 67-sinə."),
    ],
    [PT("t4-see", "DORA paketlərini aç və sahələri müqayisə et", "ok", [
        ("sim", "Simulation → filter DHCP. PC1-də Static → DHCP."),
        ("look", "Discover: Src IP 0.0.0.0, Dst 255.255.255.255, UDP 68 → 67, CHADDR = PC1 MAC."),
        ("look", "Offer: YIADDR 192.168.10.100, Router 192.168.10.1, DNS 192.168.10.3."),
        ("check", "PC1 IP Configuration: DHCP request successful, IP 192.168.10.100, GW 192.168.10.1, DNS 192.168.10.3."),
    ], "Parametrlərin hansı paketdə gəldiyini öz gözünüzlə gördünüz.")],
)

TROUBLE = L(
    "troubleshooting", "Troubleshooting və Mini Break/Fix",
    "169.254.x.x (APIPA) — cavab yoxdur; düzgün IP, amma uzaq şəbəkə yox — pool-da səhv gateway; \"IP address conflict\" — static ünvan pool daxilindədir.",
    [
        S("Problem 1: Client 169.254.x.x alır",
          "Simptom: ipconfig → 169.254.23.11, Gateway boş; PT-də \"DHCP failed. APIPA is being used.\"\n"
          "Mümkün səbəblər: DHCP xidməti söndürülüb və ya saxlanmayıb; server başqa şəbəkədədir və relay yoxdur; pool tükənib; switch portu down/STP; VLAN səhvi; DHCP Snooping legit serverin portunu untrusted saxlayır.\n"
          "Yoxlama: Server → Services → DHCP (On?); R1: show running-config (helper?), show ip dhcp pool/binding; switch: show ip dhcp snooping; Simulation (DHCP filtri) — Discover harada itir?\n"
          "Həll: xidməti açın və Save edin; client tərəfdəki router interfeysinə ip helper-address; pool-u böyüdün və ya lease-i qısaldın; snooping-də server/uplink portunu trust edin. Test: ipconfig /renew → düzgün aralıqdan ünvan; gateway-ə ping.",
          note="APIPA (169.254.0.0/16) ünvanı ilə yalnız eyni vəziyyətdəki cihazlarla danışmaq olar — gateway və internet olmur. Artıq IP almış cihazlar lease bitənə qədər işləməyə davam edir, ona görə DHCP nasazlığı tədricən \"yayılır\".", kind="warn"),
        S("Problem 2: Ünvan alır, başqa şəbəkəyə çıxa bilmir",
          "Simptom: IP 192.168.20.101 (düzgün aralıq), amma ping 192.168.10.1 və internet işləmir.\n"
          "Səbəb: pool-da default-router səhv yazılıb (məs. başqa şəbəkənin gateway-i) və ya ümumiyyətlə yoxdur; və ya rogue DHCP səhv gateway verir.\n"
          "Yoxlama: ipconfig /all — Default Gateway və DHCP Server sahələri; server pool parametrləri. Həll: default-router 192.168.20.1; rogue serveri aradan qaldırın. Test: ipconfig /renew, sonra uzaq şəbəkəyə ping."),
        S("Problem 3: \"IP address conflict\"",
          "Simptom: printer və PC növbə ilə şəbəkəni itirir; Windows \"IP address conflict\" bildirişi; PT-də ping cavabları qeyri-sabitdir.\n"
          "Səbəb: printerə əl ilə pool daxilindən ünvan verilib, DHCP həmin ünvanı PC-yə də verib.\n"
          "Yoxlama: R1: show ip dhcp conflict, show ip dhcp binding; arp -a (eyni IP — iki MAC dəyişir). Həll: static ünvanları ip dhcp excluded-address ilə xaric edin və ya reservation; clear ip dhcp conflict *."),
        S("Mini Break/Fix #4: \"IP alır, öz şəbəkəsində işləyir, başqa şəbəkəyə çıxa bilmir\"",
          "Laboratoriya 4-də serverPool-a \"miras\" dəyər yazın: Default Gateway 192.168.10.254 (qalanı eyni) → Save, PC-lərdə DHCP-ni yeniləyin.\n"
          "Simptom: PC1 → PC2 ✅, PC1 → R1 (192.168.10.1) ✅, PC1 → PC3 (192.168.20.100) ❌ Request timed out.\n"
          "Araşdırma: eyni şəbəkə işləyir, başqa şəbəkə yox → gateway; ipconfig /all-u R1 G0/0 ilə müqayisə; Simulation-da (ARP) PC1 \"Who has 192.168.10.254\" soruşur və cavab yoxdur; bu dəyər DHCP ACK-dən gəlib.\n"
          "Həll: serverPool → Default Gateway 192.168.10.1 → Save; client-də ipconfig /release, /renew, /all; ping 192.168.20.100 (TTL=127), tracert birinci hop 192.168.10.1.",
          note="Eyni şəbəkə trafiki gateway istifadə etmədiyi üçün işləyir — simptomu yanıldıcı edən də budur.", kind="pt"),
    ],
    [
        Q("q1", "Client 169.254.12.7 ünvanı alıb. Bu nə deməkdir?", ["DHCP-dən uğurla IP alıb", "DHCP cavabı gəlməyib — APIPA", "Statik IP-dir", "IPv6-dır"], 1, "Windows DHCP cavabı almayanda özünə 169.254.x.x verir."),
        Q("q2", "Ünvan düzgündür, lokal işləyir, uzaq yox. İlk nəyə baxırsınız?", ["Kabel", "ipconfig /all-da Default Gateway (DHCP-dən gələn)", "MAC", "DNS cache"], 1, "Səhv gateway pool-dan gələ bilər."),
        Q("q3", "Konfliktli ünvanları IOS DHCP-də hansı əmr göstərir?", ["show ip dhcp conflict", "show ip conflict", "show arp", "show ip dhcp pool"], 0, "show ip dhcp conflict."),
    ],
    [PT("t4-fix", "Mini Break/Fix: səhv gateway-i tap", "ok", [
        ("do", "serverPool Default Gateway = 192.168.10.254 → Save; PC1-də Static → DHCP."),
        ("cmd", "PC1 > ping 192.168.20.100"),
        ("cmd", "PC1 > ipconfig /all"),
        ("sim", "Simulation (ARP): PC1-in ARP Target IP-si 192.168.10.254 — cavab yoxdur."),
        ("do", "serverPool → Default Gateway 192.168.10.1 → Save."),
        ("cmd", "PC1 > ipconfig /renew"),
        ("check", "ipconfig /all: Default Gateway 192.168.10.1; ping 192.168.20.100 uğurlu (TTL=127)."),
    ], "Səbəb pool-dakı səhv gateway idi; DHCP onu bütün client-lərə paylayırdı.")],
)

SECURITY = L(
    "security", "SOC: Rogue DHCP, DHCP Starvation və DHCP Snooping",
    "DHCP-də server autentifikasiyası yoxdur — client ilk Offer-ə inanır. Rogue server saxta gateway/DNS verir (MITM); starvation pool-u tükəndirir. Müdafiə: DHCP Snooping, rate limit, Port Security.",
    [
        S("DHCP Spoofing / Rogue DHCP Server",
          "Necə işləyir? Şəbəkədə icazəsiz DHCP server peyda olur — qəsdən (hücumçu laptopunda DHCP xidməti işlədir) və ya təsadüfən (işçi evdən gətirdiyi Wi-Fi routeri LAN portundan qoşur). Client-lər ilk gələn Offer-i qəbul etdiyi üçün bir hissəsi saxta serverdən ünvan alır. "
          "Hücumçu Offer-də Default Gateway və ya DNS server kimi öz IP-sini verir → trafik və DNS sorğuları ondan keçir (MITM, DNS spoofing). Təsadüfi rogue router isə yanlış ünvanlar verib istifadəçiləri internetdən \"kəsir\".\n"
          "Zəiflik: DHCP-də server autentifikasiyası yoxdur; client istənilən Offer-ə inanır; switch istənilən portdan Offer-in keçməsinə icazə verir.\n"
          "Əlamətlər: istifadəçilərin bir qismində gözlənilməz IP aralığı (192.168.0.x əvəzinə 10.0.0.x) və ya fərqli gateway/DNS; ipconfig /all-da \"DHCP Server\" sahəsində tanınmayan IP; gözlənilməz mənbədən DHCP Offer/ACK (UDP 67-dən).\n"
          "SOC nəyə baxır: switch %DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT; Zeek dhcp.log-da Offer göndərən serverlər; DHCP server ünvanı fərqli olan hostlar; legit serverdə pool istifadəsinin qəfil azalması.",
          "Rogue DHCP saxta \"məlumat masası\" qurub qonaqlara səhv xəritə paylamaq kimidir.",
          "İşçi evdən gətirdiyi Wi-Fi router-i ofis rozetkasına qoşur və router 192.168.0.x paylamağa başlayır."),
        S("Rogue DHCP: ilkin araşdırma (IR) addımları",
          "• Təsirlənən client-də ipconfig /all → \"DHCP Server\" IP-sini qeyd edin.\n"
          "• Həmin IP-nin MAC-ını tapın (arp -a və ya switch-də show ip arp), sonra show mac address-table address <MAC> ilə portu müəyyən edin.\n"
          "• Portu bağlayın, cihazı fiziki tapın.\n"
          "• Təsirlənən client-lərdə ipconfig /release + /renew; ipconfig /flushdns.\n"
          "• Rogue gateway/DNS vasitəsilə hansı trafikin ələ keçirilə biləcəyini qiymətləndirin; DHCP Snooping tətbiq edin."),
        S("DHCP Starvation",
          "Necə işləyir? Hücumçu minlərlə saxta MAC ilə Discover/Request göndərir. Legit server bütün pool-u saxta client-lərə paylayır, həqiqi istifadəçilər IP ala bilmir (DoS). Çox vaxt bu, rogue DHCP-nin ilk addımıdır: əsl server \"susdurulur\", sonra hücumçunun serveri yeganə cavab verən olur.\n"
          "Zəiflik: bir portdan gələn DHCP sorğularının sayına limit yoxdur; MAC-lar yoxlanmır.\n"
          "Əlamətlər: pool 100% dolu, show ip dhcp binding-də yüzlərlə naməlum MAC; yeni istifadəçilərdə APIPA; bir portdan qısa müddətdə çoxlu Discover.\n"
          "Loglar: DHCP server (pool exhaustion, Windows Event ID 1020/1063), snooping rate-limit pozuntusu, port-security logları, NetFlow-da UDP 67/68 həcmi.\n"
          "Müdafiə: ip dhcp snooping limit rate 10, Port Security (MAC sayı limiti), 802.1X, pool istifadəsinin monitorinqi.\n"
          "IR: sorğuların gəldiyi portu tapın → portu bağlayın → saxta binding-ləri təmizləyin (clear ip dhcp binding *) → eyni vaxtda rogue DHCP olub-olmadığını yoxlayın → rate-limit və Port Security-ni bütün access portlarına tətbiq edin."),
        S("Müdafiə: DHCP Snooping (2960 — Packet Tracer dəstəkləyir)",
          "• ip dhcp snooping — qlobal aktivləşdirir; ip dhcp snooping vlan 1 — hansı VLAN-larda.\n"
          "• no ip dhcp snooping information option — Option 82 əlavə etməni söndürür (bəzi serverlər option 82-li paketləri rədd edir).\n"
          "• ip dhcp snooping trust — uplink (router) və legit server portu trusted: buradan Offer/ACK-a icazə var. Qalan portlar default olaraq untrusted.\n"
          "• ip dhcp snooping limit rate 10 — istifadəçi portunda saniyədə maksimum 10 DHCP paketi; aşılsa port err-disabled olur.\n"
          "• show ip dhcp snooping binding — IP–MAC–port–VLAN cədvəli (Dynamic ARP Inspection və IP Source Guard üçün əsas).",
          code="configure terminal\nip dhcp snooping\nip dhcp snooping vlan 1\nno ip dhcp snooping information option\ninterface gigabitEthernet 0/1\n ip dhcp snooping trust\n exit\ninterface fastEthernet 0/3\n ip dhcp snooping trust\n exit\n"
               "interface range fastEthernet 0/1 - 2\n ip dhcp snooping limit rate 10\n end\nshow ip dhcp snooping\nshow ip dhcp snooping binding",
          note="Snooping açıb legit serverin portunu trust etməmək ən çox edilən səhvdir — nəticədə heç kim IP ala bilmir.", kind="warn"),
    ],
    [
        Q("q1", "Rogue DHCP-ə qarşı switch-də hansı funksiya istifadə olunur?", ["Port mirroring", "DHCP snooping", "Spanning Tree", "CDP"], 1, "DHCP snooping Offer-ləri yalnız etibarlı portlardan buraxır. (V1 sualı.)"),
        Q("q2", "DHCP Snooping-də hansı portlar trusted olmalıdır?", ["Bütün istifadəçi portları", "Legit DHCP serverə və uplink/router-ə gedən portlar", "Yalnız boş portlar", "Heç biri"], 1, "İstifadəçi portları untrusted qalır."),
        Q("q3", "DHCP Starvation-ın məqsədi nədir?", ["Sürəti artırmaq", "Pool-u saxta MAC-larla tükəndirib legit client-ləri IP-siz qoymaq (və rogue serverə yol açmaq)", "DNS-i dəyişmək", "VLAN-ı dəyişmək"], 1, "DoS və rogue DHCP-nin hazırlığı."),
        Q("q4", "Rogue DHCP cihazının switch portunu necə tapırsınız?", ["ping", "DHCP Server IP → MAC (arp) → show mac address-table address <MAC>", "nslookup", "tracert"], 1, "MAC cədvəli portu göstərir."),
    ],
    [PT("t4-rogue", "Rogue DHCP simulyasiyası və Snooping (öz laboratoriyanızda)", "ok", [
        ("do", "SW1-ə ikinci Server-PT qoşun və orada 10.99.99.0/24 pool-lu DHCP açın."),
        ("cmd", "PC-lərdə ipconfig /renew — kimin hansı ünvanı aldığını müşahidə edin (qarışıq nəticə)."),
        ("cmd", "SW1(config)# ip dhcp snooping → ip dhcp snooping vlan 1 → no ip dhcp snooping information option"),
        ("cmd", "SW1(config)# interface gi0/1 → ip dhcp snooping trust; interface fa0/3 → ip dhcp snooping trust"),
        ("cmd", "PC-lərdə yenidən ipconfig /renew"),
        ("cmd", "SW1# show ip dhcp snooping binding"),
    ], "Snooping-dən sonra rogue serverin Offer-ləri untrusted portda atılır, hamı 192.168.10.x alır.")],
)

SOCVIEW = L(
    "soc-view", "SOC görünüşü: DHCP logları və real həyat",
    "DHCP logları \"bu IP o vaxt kim idi?\" sualının cavabıdır: IP ↔ MAC ↔ hostname ↔ vaxt. Səhv gateway rəsmi serverdən gəlirsə — konfiqurasiya, başqa serverdən — insident.",
    [
        S("Real həyatda",
          "• Ev: ev routeri DHCP serverdir (adətən 192.168.0.100–199 və ya 192.168.1.2–254). Admin panelində \"DHCP Client List\" — evdəki bütün cihazların siyahısı; \"Address Reservation\" — printerə sabit ünvan.\n"
          "• Universitet/şirkət: mərkəzləşdirilmiş Windows Server DHCP və ya Infoblox kimi DDI (DNS-DHCP-IPAM); yüzlərlə VLAN üçün scope-lar; hər VLAN-ın gateway-ində (L3 switch) ip helper-address; DHCP failover (iki server).\n"
          "• Wi-Fi: qonaq şəbəkəsində qısa lease (1 saat).\n"
          "• Bulud: AWS/Azure VPC-də DHCP avtomatikdir (\"DHCP options set\"), istifadəçi yalnız DNS və domen adını dəyişir.\n"
          "• SOC: firewall alert-i \"192.168.10.105 zərərli sayta qoşuldu\" deyirsə, analitik DHCP logundan həmin vaxtda bu IP-nin hansı MAC/hostname-ə verildiyini tapır.\n"
          "PT və real: PT-də DHCP dərhal işləyir, lease/renew vaxtları müşahidə edilmir, Server-PT-də reservation yoxdur. Real şəbəkədə DHCP Snooping, failover, option 82, IPv6 üçün DHCPv6/SLAAC var (17-ci modul)."),
        S("Normal və şübhəli",
          "DHCP logları SOC-un \"bu IP o vaxt kim idi?\" sualına cavab verən əsas mənbədir.",
          table=[["", "Normal", "Şübhəli və ya xətalı"], ["Serverlər", "Yalnız tanınmış DHCP server(lər)dən Offer", "İkinci, tanınmayan serverdən Offer (rogue DHCP)"],
                 ["Parametrlər", "Gateway və DNS standart dəyərlərdir", "Gateway/DNS qəfil dəyişib — səhv pool və ya hücumçu"],
                 ["Həcm", "Səhər girişlərdə kiçik pik", "Saniyədə yüzlərlə Discover, hər biri fərqli MAC ilə (starvation); pool tükənir"],
                 ["Client-lər", "Tanış hostname-lər (PC-MUHASIB-01)", "Tanınmayan hostname/OUI, gecə vaxtı yeni lease"]],
          code="2026-12-10 08:01:13 DHCPACK on 192.168.10.100 to 00:01:64:00:0a:01 (PC-MUHASIB-01) via 192.168.10.2 router=192.168.10.254 dns=192.168.10.3\n"
               "2026-12-10 08:01:40 DHCPACK on 192.168.10.101 to 00:01:64:00:0a:02 (PC-MUHASIB-02) via 192.168.10.2 router=192.168.10.254 dns=192.168.10.3\n"
               "2026-12-10 08:15:02 HELPDESK ticket #4471: \"Mühasibatlıq internetə çıxa bilmir\"\n"
               "2026-12-10 13:22:57 SW1 %DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: DHCP_SNOOPING drop message on untrusted port, message type: DHCPOFFER, MAC sa: 00d0.ba66.6666, interface Fa0/14\n"
               "2026-12-10 13:22:58 DHCPOFFER from 192.168.10.66 (unknown server) router=192.168.10.66 dns=192.168.10.66"),
        S("Yanlış konfiqurasiya, yoxsa insident?",
          "SOC-un ilk yoxlaması: 1) Qeyri-adi gateway/DNS hansı serverdən gəlir? Rəsmi server → konfiqurasiya; tanınmayan → insident. 2) Rəsmi serverdə son dəyişiklik kim tərəfindən, nə vaxt? 3) Hansı MAC-lar yanlış parametr alıb, \"saxta\" gateway/DNS-ə trafik göndəriblərmi? 4) Snooping drop varsa — hansı port, hansı cihaz?",
          table=[["Yanlış konfiqurasiya", "Təhlükəsizlik insidenti"], ["Səhv dəyər rəsmi DHCP serverdən gəlir, dəyişiklik tarixçəsində görünür", "Offer başqa MAC/IP-dən gəlir, gateway/DNS = həmin cihazın özü"],
                 ["Gateway mövcud olmayan ünvandır → trafik sadəcə itir", "Gateway mövcuddur və trafiki ötürür → istifadəçilər problem hiss etmir, amma trafik dinlənilir (MITM)"],
                 ["Helpdesk şikayətləri \"internet yoxdur\"", "Şikayət az, amma DNS/proxy loglarında qəribə yönləndirmələr"]],
          note="Səhv gateway iki üzlüdür: rəsmi pool-da səhvdirsə — konfiqurasiya problemi (trafik itir); rogue server verirsə — insident (trafik hücumçudan keçir, çox vaxt heç kim şikayət etmir).", kind="soc"),
    ],
    [
        Q("q1", "Alert: 10:42-də 192.168.10.105 zərərli domenə qoşulub. Cihazı necə tapırsınız?", ["IP-dən birbaşa", "DHCP logunda 10:42-də 192.168.10.105-in hansı MAC/hostname-ə verildiyinə baxmaqla", "DNS cache ilə", "ping ilə"], 1, "Dinamik IP — vaxt mütləqdir."),
        Q("q2", "Gateway rəsmi serverin ACK-lərində səhvdir və change tarixçəsində görünür. Bu nədir?", ["Rogue DHCP", "Yanlış konfiqurasiya", "Starvation", "ARP spoofing"], 1, "Rəsmi mənbə + dəyişiklik qeydi → konfiqurasiya."),
        Q("q3", "Hansı halda rogue DHCP daha təhlükəlidir?", ["Gateway mövcud deyil — trafik itir", "Gateway mövcuddur və trafiki ötürür — istifadəçi heç nə hiss etmir", "Pool kiçikdir", "Lease qısadır"], 1, "Səssiz MITM aşkarlanması çətindir."),
    ],
    [PT("t4-ex", "Exclusion: static printer və DHCP client-lər", "ok", [
        ("cmd", "R1(config)# ip dhcp excluded-address 192.168.10.1 192.168.10.20"),
        ("do", "R1-də IOS DHCP ilə LAN 10 pool-unu qurun. Printer-PT əlavə edib ona static 192.168.10.15 verin."),
        ("do", "5 PC-ni DHCP-yə keçirin."),
        ("cmd", "R1# show ip dhcp binding"),
    ], "Heç bir PC .1–.20 aralığına düşmür; printerlə konflikt yoxdur.")],
)

LESSONS = (BASICS, DORA, LEASE, RESERVATION, RELAY, VS_DNS, LAB4, SEE, TROUBLE, SECURITY, SOCVIEW)

FAQ = (
    ("DHCP işləməsə nə baş verər?", "Yeni qoşulan və lease-i bitən cihazlar IP ala bilməz. Windows özünə 169.254.x.x (APIPA) verir — yalnız eyni vəziyyətdəki cihazlarla danışmaq olar, gateway və internet olmur. Artıq IP almış cihazlar lease bitənə qədər işləyir, ona görə problem tədricən \"yayılır\"."),
    ("Niyə DHCP serverin özünə static IP verilməlidir?", "Relay agentlər və renew serverin unicast ünvanını istifadə edir. Server ünvanı dəyişsə, relay və renew pozulur. Server özünə özü ünvan da verə bilməz."),
    ("Bir şəbəkədə iki DHCP server ola bilərmi?", "Bəli, pool-ları üst-üstə düşmürsə (split-scope 80/20) və ya failover konfiqurasiya edilibsə. Client ilk gələn Offer-i qəbul edir. İcazəsiz ikinci server (rogue DHCP) isə ciddi problem və təhlükədir."),
    ("DHCP-də Default Gateway səhv verilərsə nə olur?", "Client IP alır, lokal şəbəkədə işləyir, amma başqa şəbəkələrə və internetə çıxa bilmir. Bu, rogue DHCP hücumunun da əlamətidir."),
    ("ip helper-address hansı interfeysdə yazılır?", "Client-lərin olduğu şəbəkəyə baxan router interfeysində (və ya VLAN-ın SVI-sində), server tərəfində yox."),
    ("DHCP və DNS-i qarışdırıram. Ən qısa fərq?", "DHCP: \"mənə ünvan ver\". DNS: \"o adın ünvanını de\". DHCP qoşulanda bir dəfə işləyir; DNS hər yeni sayta girəndə."),
    ("PT-də \"DHCP failed. APIPA is being used.\" çıxır. Nə yoxlamalıyam?", "Server-də DHCP On və Save; serverin static IP-si pool-un şəbəkəsindədirmi; kabel/port yaşıldırmı; client başqa şəbəkədədirsə helper və uyğun pool (gateway = relay interfeysi) varmı; switch portu STP səbəbindən hələ narıncıdırmı (bir az gözləyin)."),
    ("Ən çox edilən səhvlər hansılardır?", "DHCP serverin özünü DHCP client etmək; helper-i server tərəfdə yazmaq; pool-da default-router və ya dns-server unutmaq; static ünvanları excluded etməmək; Server-PT-də Save basmamaq; snooping açıb legit serverin portunu trust etməmək."),
)

LAB = (
    T("d1", "terminal", "Analitik kompüterinə ünvanı hansı DHCP server verib?", "ipconfig /all → \"DHCP Server . . . : 192.168.10.5\".", accept=("192.168.10.5",), hint="Terminalda: ipconfig /all"),
    T("d2", "terminal", "ipconfig /all: DHCP-dən gələn DNS server ünvanı nədir?", "DNS Servers sətri DHCP ACK-dən gəlir: 192.168.10.53.", accept=("192.168.10.53",), hint="Terminalda: ipconfig /all → DNS Servers"),
    T("d3", "terminal", "ipconfig /all: lease neçə saatlıqdır? (Lease Obtained və Lease Expires fərqi, rəqəmlə)", "08:02 → 16:02 = 8 saat; capture-dakı ACK-də də Lease time: 8 hours.", accept=("8", "8 saat", "8 hours"), hint="Lease Obtained / Lease Expires"),
    T("d4", "capture", "DORA-nın üçüncü paketi hansıdır?", "Discover → Offer → Request (3-cü) → ACK.", options=("DHCP Discover", "DHCP Offer", "DHCP Request", "DHCP ACK"), correct=2, hint="Filtr: dhcp"),
    T("d5", "capture", "Capture-da ikinci (saxta) Offer hansı IP-dən gəlir?", "Rəsmi server 192.168.10.5-dir. 192.168.10.99 da Offer göndərir və gateway kimi özünü təklif edir — rogue DHCP.",
      accept=("192.168.10.99",), hint="Filtr: dhcp — Offer paketlərini müqayisə edin"),
    T("d6", "capture", "Saxta Offer-də lease müddəti nədir və bu niyə şübhəlidir?", "Rogue server 30 günlük lease verir — client-lər uzun müddət saxta gateway/DNS-də qalsın deyə. Rəsmi server 8 saat verir.",
      options=("8 saat — normal", "30 gün — client-lər uzun müddət saxta parametrlərdə qalır", "1 saat — qonaq şəbəkəsi", "Lease yoxdur"), correct=1, hint="Paket 3 → DHCP"),
    T("d7", "capture", "Client (paket 4 — Request) hansı serverin təklifini qəbul edib? Server identifier-i yazın.", "Request-də Server identifier 192.168.10.5 — client rəsmi serveri seçib (bu dəfə şanslı idi).",
      accept=("192.168.10.5",), hint="Paket 4 → DHCP → Server identifier"),
    T("d8", "evidence", "\"İşçilər səhv gateway alır və internet yavaşdır.\" Ən düzgün addım hansıdır?",
      "İşçi ünvanı saxta serverdən alıb. Cihaz switch MAC cədvəli ilə tapılır və ayrılır, təkrarlanmasın deyə DHCP snooping qurulur.",
      options=("Bütün kompüterlərə static IP vermək", "192.168.10.99 cihazının fiziki portunu tapıb ayırmaq və DHCP snooping qurmaq", "DNS serveri dəyişmək", "Router-i yenidən başlatmaq"), correct=1,
      evidence="ipconfig /all (işçi PC-si):\n   IPv4 Address . . . : 192.168.10.143\n   Default Gateway . . : 192.168.10.99\n   DHCP Server . . . . : 192.168.10.99"),
    T("d9", "evidence", "Break/Fix: PC1 lokal şəbəkədə işləyir, PC3-ə (192.168.20.100) çata bilmir. Kök səbəb?",
      "serverPool-un Default Gateway sahəsində 192.168.10.254 yazılıb; bu IP-də cihaz yoxdur, ARP cavabsız qalır.",
      options=("R1 G0/1 söndürülüb", "DHCP pool-da Default Gateway səhvdir — client-lər mövcud olmayan gateway alır", "PC3-ün IP-si səhvdir", "Switch broadcast-ları bloklayır"), correct=1,
      evidence="PC1> ipconfig /all\n   IPv4 Address. . . : 192.168.10.100\n   Subnet Mask . . . : 255.255.255.0\n   Default Gateway . : 192.168.10.254\n   DHCP Server . . . : 192.168.10.2\nPC1> ping 192.168.10.1   → Reply from 192.168.10.1\n"
               "PC1> ping 192.168.20.100 → Request timed out.\nR1# show ip interface brief\nGigabitEthernet0/0  192.168.10.1  YES manual up  up\nGigabitEthernet0/1  192.168.20.1  YES manual up  up"),
    T("d10", "evidence", "Incident: rogue cihaz hansı switch portundadır?", "192.168.0.1 (MAC 00D0.BA44.91F0) Fa0/18-dən Offer və ACK göndərir. Gi0/1 rəsmi server tərəfidir.",
      options=("Gi0/1", "Fa0/18", "Fa0/1", "Müəyyən etmək olmur"), correct=1,
      evidence="Problemli PC — ipconfig /all\n   IPv4 Address. . . . . : 192.168.0.103\n   Default Gateway . . . : 192.168.0.1\n   DHCP Server . . . . . : 192.168.0.1\n   DNS Servers . . . . . : 192.168.0.1\n\n"
               "10:58:12 DHCPOFFER from 192.168.10.2 (MAC 0002.1600.0A02) on Gi0/1 -> yiaddr 192.168.10.117\n10:58:12 DHCPOFFER from 192.168.0.1  (MAC 00D0.BA44.91F0) on Fa0/18 -> yiaddr 192.168.0.103\n"
               "10:58:13 DHCPACK   from 192.168.0.1  (MAC 00D0.BA44.91F0) on Fa0/18 -> client 0060.3E11.2B07"),
    T("d11", "evidence", "Bir neçə yeni istifadəçi IP ala bilmir. Bu nədir?", "Bir portdan (Fa0/9) saniyələr içində yüzlərlə fərqli MAC ilə Discover, pool 100% — DHCP starvation.",
      options=("Normal səhər piki", "DHCP Starvation — Fa0/9-dan saxta MAC-larla pool tükəndirilib", "Rogue DHCP", "DNS problemi"), correct=1,
      evidence="R1# show ip dhcp pool\nPool LAN10 :\n Total addresses: 154   Leased addresses: 154   Excluded addresses: 99\n\n"
               "SW1 %PM-4-ERR_DISABLE: dhcp-rate-limit error detected on Fa0/9, putting Fa0/9 in err-disable state\n"
               "DHCP log 09:14:02–09:14:05: 312 DHCPDISCOVER, 312 unikal MAC (OUI-lər təsadüfi), hamısı SW1 Fa0/9"),
    T("d12", "cli", "Cisco CLI-də SW1-də show ip dhcp snooping yazın. Hansı port trusted-dir?", "Snooping yalnız uplink-i (router-ə gedən Gi0/1) trusted saxlayır; istifadəçi portları untrusted-dir.",
      accept=("gi0/1", "gigabitethernet0/1", "gig0/1"), hint="Cisco CLI: enable → show ip dhcp snooping"),
)

SOC = Soc(
    "Səhər IP-siz istifadəçilər və ikinci DHCP server",
    "Bazar ertəsi 09:20-də Helpdesk-ə 3-cü mərtəbədən şikayətlər gəlir: bir qrup istifadəçi \"şəbəkə yoxdur\" (169.254.x.x), digər qrup isə \"internet var, amma bank saytı sertifikat xətası verir\". SIEM-də DHCP və switch xəbərdarlıqları var. "
    "Sübutlara baxın, hadisələri ardıcıllığa düzün və nə baş verdiyini müəyyənləşdirin.",
    (
        ("Rəsmi DHCP server logu (sintetik)",
         "09:14:02 DHCPDISCOVER from 3a:91:0c:11:7e:01 via 192.168.30.1\n09:14:02 DHCPDISCOVER from c6:22:5f:a0:13:9b via 192.168.30.1\n... (09:14:02–09:14:06 arası 250 Discover, hamısı fərqli MAC)\n"
         "09:14:06 WARNING: pool FLOOR3 (192.168.30.0/24) has no free leases\n09:15:40 DHCPDISCOVER from 00:1a:2b:3c:30:44 (PC-FIN-07): no free leases"),
        ("Switch SW-FL3 (sintetik)",
         "09:14:01 %LINK-3-UPDOWN: Interface FastEthernet0/22, changed state to up\n"
         "09:17:12 DHCP snooping: disabled on VLAN 30 (feature not configured)\n"
         "show mac address-table interface fa0/22 | count  →  251 dynamic entries"),
        ("Zeek dhcp.log (sintetik)",
         "ts        client_mac          assigned_ip     server_addr     router          dns\n"
         "09:18:31  00:1a:2b:3c:30:51   192.168.30.140  192.168.30.250  192.168.30.250  192.168.30.250\n"
         "09:19:02  00:1a:2b:3c:30:52   192.168.30.141  192.168.30.250  192.168.30.250  192.168.30.250\n"
         "Rəsmi: server 10.0.0.10 (relay 192.168.30.1), router 192.168.30.1, dns 10.0.0.53"),
        ("ARP / MAC (sintetik)", "192.168.30.250  →  b8:27:eb:5a:01:22  (OUI: Raspberry Pi)  →  SW-FL3 Fa0/22"),
        ("Proxy logu (sintetik)", "09:21:44 192.168.30.140 CONNECT bank.example:443  cert_issuer=\"Fl3 Local CA\"  (gözlənilən: public CA)"),
    ),
    (
        T("q1", "evidence", "09:14-də rəsmi pool niyə tükəndi?", "4 saniyədə 250 Discover, hamısı fərqli (təsadüfi) MAC, hamısı eyni portdan (Fa0/22-də 251 MAC) — DHCP starvation.",
          options=("Səhər piki — hamı eyni anda gəldi", "DHCP starvation — bir portdan saxta MAC-larla Discover seli", "Lease çox uzundur", "Relay işləmir"), correct=1),
        T("q2", "evidence", "192.168.30.250 kimdir?", "Rəsmi server 10.0.0.10-dur; .250 Fa0/22-dəki Raspberry Pi-dir və özünü həm gateway, həm DNS kimi verir — rogue DHCP.",
          options=("Rəsmi DHCP server", "Fa0/22-dəki rogue DHCP server (Raspberry Pi) — özünü gateway və DNS kimi verir", "Router", "Printer"), correct=1),
        T("q3", "evidence", "Hücum cihazı hansı switch portundadır?", "ARP/MAC cədvəli və 251 MAC hesabı: SW-FL3 Fa0/22.", accept=("fa0/22", "fastethernet0/22", "f0/22")),
        T("q4", "evidence", "Bank saytında sertifikat xətası nəyi göstərir?", "Trafik rogue gateway/DNS üzərindən keçir və TLS ələ keçirilməyə çalışılır (saxta CA) — MITM.",
          options=("Bankın sertifikatı vaxtı keçib", "Trafik rogue gateway/DNS-dən keçir və TLS ələ keçirilməyə cəhd var (MITM)", "Brauzer köhnədir", "DNS cache"), correct=1),
        T("q5", "evidence", "Ən düzgün ilk addımlar?", "Portu bağlamaq, sübutları saxlamaq, təsirlənənləri tapmaq və yeniləmək, snooping + rate limit qurmaq, eskalasiya.",
          options=("Rəsmi DHCP serveri yenidən başlatmaq", "Fa0/22-ni bağlamaq, cihazı təcrid edib sübutları saxlamaq, .250-dən lease alan client-ləri tapıb renew/flushdns, VLAN 30-da DHCP snooping və rate limit, Tier 2-yə eskalasiya",
                   "Bütün istifadəçilərə static IP vermək", "Yalnız istifadəçilərə sertifikat xəbərdarlığını qəbul etməməyi demək"), correct=1),
    ),
    "Hadisələri zaman ardıcıllığı ilə yazın (port qalxdı → starvation → rogue Offer-lər → MITM əlaməti), cihazı və portu göstərin, təsiri və 4–5 ilk addımı yazın.",
    "09:14:01-də SW-FL3 Fa0/22 qalxdı və 4 saniyə ərzində 250 təsadüfi MAC ilə DHCP Discover göndərildi — rəsmi pool FLOOR3 tükəndi (DHCP starvation); ona görə sonradan gələn istifadəçilər (PC-FIN-07) 169.254.x.x aldı. "
    "Eyni cihaz (192.168.30.250, b8:27:eb… Raspberry Pi, Fa0/22) özü DHCP server kimi cavab verməyə başladı və client-lərə gateway və DNS olaraq özünü verdi (rogue DHCP). VLAN 30-da snooping konfiqurasiya olunmayıb.\n"
    "Təsir: .250-dən lease alan client-lərin trafiki hücumçu cihazından keçir; bank saytında \"Fl3 Local CA\" sertifikatı TLS-in ələ keçirilməyə çalışıldığını göstərir — MITM, potensial parol oğurluğu.\n"
    "Addımlar: 1) Fa0/22-ni bağlamaq, cihazı fiziki tapıb təcrid etmək və sübut kimi saxlamaq; 2) Zeek/DHCP loglarından server_addr=192.168.30.250 olan bütün client-ləri tapmaq, onlarda ipconfig /release, /renew, /flushdns; "
    "3) həmin istifadəçilərin bu müddətdə daxil olduğu saytlarda parolların dəyişdirilməsi; 4) VLAN 30-da DHCP snooping (uplink trust), limit rate və Port Security; 5) saxta binding-ləri təmizləmək və Tier 2-yə eskalasiya.",
    ("Bir portdan 250 təsadüfi MAC — starvation", "192.168.30.250 rogue DHCP, gateway və DNS özüdür", "Saxta sertifikat — MITM", "Portu bağla, təsirlənənləri tap, snooping + rate limit"),
)

MODULE = TrackModule(
    key="dhcp", num=9, category="services", title="DHCP", title_az="DHCP", icon="🏷️",
    summary="DHCP server, client və pool; DORA; lease, T1/T2; static, dynamic və reservation; relay agent (ip helper-address); DHCP və DNS fərqi; Server-PT və IOS DHCP laboratoriyası; "
            "PDU sahələri; troubleshooting və break/fix; rogue DHCP, starvation, DHCP Snooping; SOC-da DHCP logları.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=_V1.capture, cli="sw1",
    real_tools=(("Windows CMD", "ipconfig /all", "DHCP server, lease vaxtı, gateway, DNS"), ("Windows CMD", "ipconfig /release  |  ipconfig /renew", "Yeni DORA (yalnız öz cihazında və icazəli şəbəkədə)"),
                ("Cisco CLI", "show ip dhcp binding", "Verilmiş ünvanlar (IP ↔ MAC)"), ("Cisco CLI", "show ip dhcp snooping", "Snooping vəziyyəti və trusted portlar"),
                ("Wireshark", "dhcp", "Discover, Offer, Request, ACK"), ("Zeek", "dhcp.log", "Hansı server kimə hansı IP-ni verib")),
    soc=SOC, platform=(("Log Explorer — şəbəkə logları", "/logs"), ("Alert Queue", "/alerts")),
)

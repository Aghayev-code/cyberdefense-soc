"""Module 10: DNS (artifact topic 5, DNS half: domain hierarchy, resolution and cache, records, query/response, lab 5 DNS part,
real life, FAQ, DNS spoofing, troubleshooting, PDU fields, break/fix, SOC view, incident and quiz; plus the v1 DNS lesson and its
DNS packets, and new material on DGA, tunneling and DoH). All names and addresses are synthetic lab or documentation values."""
from __future__ import annotations

from app.training.networking.content_b import DNS_WEB as _V1
from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.track import Soc, TrackModule

INTRO = L(
    "intro", "DNS nədir və domen iyerarxiyası",
    "DNS adları (www.netlab.local) IP ünvanlarına (10.10.10.3) çevirən paylanmış \"telefon kitabçası\"dır. Ad sağdan sola oxunur: root (.) → TLD → domen → host.",
    [
        S("Bu nədir və nə üçün yaradılıb?",
          "DNS (Domain Name System) — insanların yadda saxladığı adları kompüterlərin istifadə etdiyi IP ünvanlarına çevirən paylanmış sistemdir.\n"
          "Nə üçün? İnsan üçün 142.250.x.x kimi rəqəmləri yadda saxlamaq çətindir, serverlərin IP-ləri isə dəyişə bilər. Ad sabit qalır, arxasındakı IP dəyişə bilər.\n"
          "Hansı problemi həll edir? Adlandırma və axtarış problemini — milyardlarla adı bir mərkəzi cədvəldə deyil, iyerarxik və paylanmış sistemdə saxlamaqla.\n"
          "Olmasaydı? Saytlara yalnız IP ilə girərdiniz; server başqa IP-yə köçəndə hamı yeni rəqəmi öyrənməli olardı; e-poçt (MX) işləməzdi.",
          "DNS = telefonunuzdakı \"Kontaktlar\": \"Ana\"ya basırsınız, telefon arxada nömrəni yığır. Kontaktda olmayan adı \"məlumat xidmətindən\" (DNS server) soruşursunuz; o da bilmirsə, daha böyük kataloqlara (root → .az → domen sahibi) müraciət edir.",
          "nslookup intranet.netlab.local → 192.168.20.80"),
        S("Domen adı və iyerarxiya",
          "Domen adı iyerarxikdir və sağdan sola oxunur: www.netlab.example.com. → . (root) → com (TLD) → example (ikinci səviyyə domen, sahibi qeydiyyatdan keçirib) → netlab (subdomen) → www (host adı).\n"
          "• TLD növləri: gTLD (.com, .org, .net), ccTLD — ölkə kodu (.az, .tr, .uk).\n"
          "• FQDN (Fully Qualified Domain Name) — tam ad, sonunda root nöqtəsi ilə: www.example.com.\n"
          "• Zone — bir DNS serverin authoritative olduğu ad sahəsi (məs. netlab.local zonası).\n"
          "Nümunə: mail.bdu.edu.az → az (ölkə TLD) → edu → bdu (təşkilat) → mail (host). Hər nöqtə iyerarxiyada bir pillədir.",
          note="Digər mövzularla əlaqə: DNS serverin ünvanını client-ə DHCP verir (9-cu modul); DNS sorğusu UDP 53 ilə, gateway vasitəsilə gedir; e-poçt MX record-una əsaslanır (13-cü modul); ev routerləri çox vaxt DNS proxy rolunu oynayır (12-ci modul).", kind="tip"),
    ],
    [
        Q("q1", "DNS-in əsas vəzifəsi nədir?", ["IP paylamaq", "Adı IP ünvanına çevirmək", "Paketi marşrutlamaq", "MAC öyrənmək"], 1, "Ad → IP."),
        Q("q2", "mail.bdu.edu.az adında TLD hansıdır?", ["mail", "bdu", "edu", "az"], 3, "Ən sağdakı pillə (root-dan sonra) TLD-dir."),
        Q("q3", "IP ilə sayt açılır, adla açılmır. Problem harada ola bilər?", ["Kabeldə", "DNS-də", "Gateway-də", "Web serverdə"], 1, "IP ilə işləməsi şəbəkənin və serverin sağlam olduğunu göstərir. (V1 sualı.)"),
    ],
    [PT("t5-a", "DNS Server-də ilk domen adını yarat", "ok", [
        ("do", "Laboratoriya topologiyası: PC1 (192.168.1.10) — R1 — DNS-Server (10.10.10.2) və Web-Server (10.10.10.3)."),
        ("do", "DNS-Server → Services → DNS → DNS Service On."),
        ("do", "Name www.netlab.local, Type A Record, Address 10.10.10.3 → Add."),
        ("look", "Cədvəldə yeni sətir: www.netlab.local | A Record | 10.10.10.3."),
    ], "İlk domen adınız hazırdır. PT-də root/TLD serverləri yoxdur — bir lokal DNS serverə bütün adları yazırıq.")],
)

RESOLUTION = L(
    "resolution", "DNS Resolution: resolver, server və cache",
    "Stub resolver (PC) → recursive resolver → root → TLD → authoritative. Nəticə TTL müddətinə cache-də saxlanır; hosts faylı cache-dən də əvvəl yoxlanır.",
    [
        S("İştirakçılar",
          "• Stub resolver — kompüterinizdəki DNS client (OS xidməti). Özü axtarış etmir, konfiqurasiya edilmiş DNS serverə soruşur.\n"
          "• Recursive resolver (caching DNS server) — provayderin DNS-i, korporativ DNS və ya 1.1.1.1 / 8.8.8.8 / 9.9.9.9 kimi ictimai resolver-lər. Client adından bütün axtarışı edir və nəticəni cache-də saxlayır.\n"
          "• Root serverlər (13 məntiqi ad: a–m.root-servers.net, yüzlərlə fiziki nüsxə) — TLD serverlərinin harada olduğunu bilir.\n"
          "• TLD serverləri — həmin TLD-dəki domenlərin authoritative serverlərini bilir.\n"
          "• Authoritative server — zonanın sahibi; son, rəsmi cavabı verir.\n"
          "Rekursiv və iterativ: client → resolver sorğusu rekursivdir (\"son cavabı gətir\"); resolver → root/TLD/authoritative sorğuları iterativdir (\"bilmirsənsə, kimə müraciət edim?\" — cavab referral olur).",
          "Resolver kitabxanaçıdır: siz bir dəfə soruşursunuz, o isə kataloqdan-kataloqa gəzib kitabı gətirir və növbəti dəfə üçün rəfə qoyur (cache)."),
        S("Cache səviyyələri və TTL",
          "Cache bir neçə səviyyədə var: brauzer cache → OS cache (ipconfig /displaydns, təmizləmə — ipconfig /flushdns) → hosts faylı (Windows: C:\\Windows\\System32\\drivers\\etc\\hosts — cache-dən də əvvəl yoxlanır) → resolver cache. "
          "Hər cavabın TTL-i (Time To Live, saniyə) var: o bitənə qədər cache-dəki qeyd istifadə olunur.\n"
          "Birinci sorğu: cache boşdur → \"www.netlab.local?\" sorğusu gedir → \"10.10.10.3\" → PC1 cache-ə yazır. İkinci dəfə: cavab cache-dən — şəbəkəyə heç nə getmir.",
          table=[["Səviyyə", "Harada?", "Necə baxmaq / təmizləmək?"], ["Brauzer", "Brauzerin öz cache-i", "Brauzer parametrləri / yenidən başlatma"],
                 ["hosts faylı", "C:\\Windows\\System32\\drivers\\etc\\hosts, /etc/hosts", "Mətn redaktoru (admin)"], ["OS cache", "Windows DNS Client xidməti", "ipconfig /displaydns | ipconfig /flushdns"],
                 ["Resolver cache", "Korporativ/ISP DNS server", "Server admin"]],
          note="SOC: zərərli proqram hosts faylına \"bank.example 203.0.113.66\" yazaraq DNS-i bütünlüklə yan keçə bilər — şəbəkədə DNS sorğusu belə görünməz. hosts faylı dəyişikliyi EDR/FIM ilə izlənməlidir.", kind="soc"),
    ],
    [
        Q("q1", "Kompüter DNS sorğusu göndərməzdən əvvəl ilk olaraq harada axtarır?", ["Root serverdə", "Authoritative serverdə", "Lokal cache-də (brauzer/OS cache və hosts faylı)", "DHCP serverdə"], 2, "Cache-də varsa, şəbəkəyə DNS paketi getmir."),
        Q("q2", "Client → resolver sorğusu hansı növdür?", ["İterativ", "Rekursiv", "Reverse", "Zone transfer"], 1, "Client son cavabı istəyir."),
        Q("q3", "Saytın IP-si dəyişib, bəzi istifadəçilər köhnə IP-yə gedir. Səbəb?", ["DHCP", "DNS cache və TTL", "ARP", "Gateway"], 1, "Köhnə cavab TTL bitənə qədər saxlanır."),
    ],
    [PT("t5-b", "DNS sorğusunu və cache-i gör", "lim", [
        ("do", "PC1 → IP Configuration → DNS Server 10.10.10.2."),
        ("sim", "Simulation → filter DNS. PC1 → Command Prompt → nslookup www.netlab.local."),
        ("look", "Event List-də 2 DNS sətri: Query (PC1 → DNS) və Response (DNS → PC1). Query zərfi: Layer 4 UDP, Dst Port 53."),
        ("cmd", "PC1 > nslookup www.netlab.local"),
    ], "Server: [10.10.10.2], Name: www.netlab.local, Address: 10.10.10.3.",
        "PT PC-lərində ipconfig /displaydns və /flushdns adətən yoxdur. Cache-in təsirini yalnız Simulation-da ikinci sorğunun getməməsi ilə görmək olar.")],
)

RECORDS = L(
    "records", "DNS Records: A, AAAA, CNAME, MX, NS, SOA, PTR, TXT",
    "A — ad → IPv4; AAAA — ad → IPv6; CNAME — ləqəb; MX — mail server; NS — domenin DNS serveri; SOA — zona parametrləri; PTR — IP → ad; TXT — SPF/DKIM/DMARC.",
    [
        S("Qeyd növləri",
          "Bir domenin \"kartı\": www.netlab.local A 10.10.10.3 · web.netlab.local CNAME www.netlab.local · netlab.local MX mail.netlab.local · mail.netlab.local A 10.10.10.5.",
          table=[["Record", "Mənası", "Nümunə", "İstifadə"], ["A", "Ad → IPv4", "www.netlab.local. A 10.10.10.3", "Veb sayt, istənilən host"],
                 ["AAAA", "Ad → IPv6", "www.example.com. AAAA 2001:db8::80", "IPv6 əlaqə"], ["CNAME", "Ad → başqa ad (alias)", "portal.netlab.local. CNAME www.netlab.local.", "Bir serverin bir neçə adı; CDN"],
                 ["MX", "Domenin mail serveri (+ prioritet)", "netlab.local. MX 10 mail.netlab.local.", "E-poçt çatdırılması"], ["NS", "Zonanın authoritative serverləri", "netlab.local. NS dns.netlab.local.", "Delegasiya"],
                 ["SOA", "Zonanın əsas parametrləri", "serial, refresh, TTL", "Zona idarəsi"], ["PTR", "IP → ad (reverse DNS)", "3.10.10.10.in-addr.arpa. PTR www.netlab.local.", "Loglarda ad göstərmək, mail yoxlaması"],
                 ["TXT", "Sərbəst mətn", "v=spf1 ip4:203.0.113.25 -all", "SPF, DKIM, DMARC, domen təsdiqi"]]),
        S("A və CNAME fərqi",
          "A record adı birbaşa IP-yə bağlayır. CNAME adı başqa ada bağlayır, sonra həmin ad həll olunur. CNAME rahatdır: server IP-si dəyişəndə yalnız bir A record yenilənir. Zonanın kökündə (example.com) CNAME qoyulmamalıdır.",
          "CNAME ləqəbdir: \"Bakı Dövlət Universiteti\" və \"BDU\" eyni binadır — ünvan yalnız bir yerdə yazılıb.",
          code="C:\\> nslookup portal.netlab.local\nServer:  dns.netlab.local\nAddress:  10.10.10.2\n\nName:    www.netlab.local\nAddress:  10.10.10.3\nAliases:  portal.netlab.local"),
    ],
    [
        Q("q1", "Hansı DNS qeydi mail serveri göstərir?", ["A", "CNAME", "MX", "PTR"], 2, "MX — Mail eXchanger. (V1 sualı.)"),
        Q("q2", "IP-dən ada (reverse) çevirmə hansı qeyddir?", ["A", "PTR", "NS", "TXT"], 1, "PTR — in-addr.arpa zonasında."),
        Q("q3", "SPF qaydası hansı record növündə saxlanır?", ["MX", "TXT", "SOA", "CNAME"], 1, "SPF/DKIM/DMARC — TXT."),
        Q("q4", "Ad → IPv6 qeydi?", ["A", "AAAA", "A6", "PTR"], 1, "AAAA."),
    ],
    [PT("t5-c", "A, CNAME və MX qeydləri əlavə et", "lim", [
        ("do", "DNS-Server → Services → DNS: Name web.netlab.local, Type CNAME, Host Name www.netlab.local → Add."),
        ("do", "Type siyahısını açın — hansı növlərin olduğuna baxın (MX varsa: Name netlab.local, Mail Server mail.netlab.local)."),
        ("cmd", "PC1 > nslookup web.netlab.local"),
        ("do", "PC1 → Web Browser → http://web.netlab.local."),
    ], "CNAME vasitəsilə web.netlab.local da 10.10.10.3-ə gedir və eyni sayt açılır.",
        "PT DNS xidməti A, AAAA, CNAME, NS, SOA qeydlərini dəstəkləyir; MX versiyadan asılıdır; PTR adətən yoxdur.")],
)

QUERY = L(
    "query-response", "DNS Query və Response",
    "Query — \"bu adın IP-si nədir?\" (adətən UDP 53); Response — cavab qeydləri. Ad yoxdursa NXDOMAIN, server cavab vermirsə timeout.",
    [
        S("Mesajın quruluşu",
          "DNS mesajı UDP 53 ilə gedir (cavab 512 baytdan böyükdürsə EDNS ilə daha böyük UDP və ya TCP 53; zone transfer — TCP 53). Mesajda: Transaction ID (sorğu-cavab uyğunlaşdırması), bayraqlar (QR — sorğu/cavab, RD — recursion desired, RA — recursion available, AA — authoritative answer), Question, Answer, Authority, Additional bölmələri.",
          table=[["Cavab kodu", "Mənası", "Tipik səbəb"], ["NOERROR", "Uğurlu", "—"], ["NXDOMAIN", "Belə ad yoxdur", "Yazı səhvi, silinmiş qeyd, DGA zərərli proqramı"],
                 ["SERVFAIL", "Server cavab verə bilmədi", "Upstream problemi, DNSSEC xətası"], ["REFUSED", "Server imtina etdi", "Rekursiyaya icazə yoxdur (ACL)"]]),
        S("Timeout və NXDOMAIN fərqi",
          "Timeout — server cavab vermir (xidmət söndürülüb, səhv server, firewall). NXDOMAIN — server cavab verir, amma belə ad yoxdur (qeyd yoxdur və ya yazı səhvi).",
          code="C:\\> nslookup wwww.netlab.local\nServer:  dns.netlab.local\nAddress:  10.10.10.2\n*** dns.netlab.local can't find wwww.netlab.local: Non-existent domain\n\n"
               "C:\\> nslookup www.netlab.local\nServer: [10.10.10.2]\nAddress: 10.10.10.2\nDNS request timed out.\n    timeout was 15000 milli seconds.",
          note="Bu fərq diaqnozu yarıya bölür: NXDOMAIN → qeydə/ada baxın; timeout → serverə, xidmətə, firewall-a baxın.", kind="tip"),
    ],
    [
        Q("q1", "DNS sorğusu adətən hansı protokol və portla gedir?", ["TCP 80", "UDP 53", "TCP 443", "UDP 67"], 1, "Böyük cavablar və zone transfer TCP 53."),
        Q("q2", "\"Non-existent domain\" nə deməkdir?", ["Server cavab vermir", "Server cavab verir, amma belə ad yoxdur (NXDOMAIN)", "Şəbəkə kəsilib", "TTL bitib"], 1, "NXDOMAIN."),
        Q("q3", "Zone transfer hansı transportla gedir?", ["UDP 53", "TCP 53", "UDP 853", "TCP 443"], 1, "AXFR/IXFR — TCP 53."),
    ],
    [PT("t5-d", "DNS paketinin içini aç və səhv adı test et", "ok", [
        ("sim", "Simulation → filter DNS → PC1 brauzerində http://www.netlab.local."),
        ("sim", "DNS Response zərfinə klik → Inbound PDU Details → DNS bölməsi: sorğu adı, cavab (10.10.10.3)."),
        ("do", "Realtime-a qayıdın, brauzerdə http://wwww.netlab.local (4 w) yazın."),
        ("look", "Brauzer \"Host Name Unresolved\" (və ya oxşar) mesajı göstərir."),
    ], "Düzgün ad IP-yə çevrildi; səhv adın cavabı yoxdur. Bu, \"sayt açılmır\" şikayətinin ən çox yayılmış DNS səbəbidir.")],
)

LAB5 = L(
    "lab5", "Laboratoriya 5 (DNS hissəsi): DNS Server qurmaq və adla giriş",
    "R1 iki şəbəkəni birləşdirir; DNS-Server-də A və CNAME qeydləri; PC1-də DNS Server = 10.10.10.2; nslookup, ad ilə ping və Simulation.",
    [
        S("Topologiya və IP planı",
          "1 × Router 2911/1941, 2 × Switch 2960, 2 × Server-PT (DNS-Server, Web-Server), 1 × PC-PT. Kabellər (Straight-Through): PC1 → SW1 Fa0/1; SW1 Gi0/1 → R1 G0/0; R1 G0/1 → SW2 Gi0/1; DNS-Server → SW2 Fa0/1; Web-Server → SW2 Fa0/2.",
          table=[["Cihaz", "IP", "Mask", "Gateway", "DNS Server"], ["R1 G0/0", "192.168.1.1", "255.255.255.0", "—", "—"], ["R1 G0/1", "10.10.10.1", "255.255.255.0", "—", "—"],
                 ["PC1", "192.168.1.10", "255.255.255.0", "192.168.1.1", "10.10.10.2"], ["DNS-Server", "10.10.10.2", "255.255.255.0", "10.10.10.1", "10.10.10.2"], ["Web-Server", "10.10.10.3", "255.255.255.0", "10.10.10.1", "10.10.10.2"]],
          note="PC1-də DNS Server sahəsi mütləq doldurulmalıdır — əks halda PC adı heç kimdən soruşa bilməz. DHCP istifadə etsəniz, pool-a dns-server 10.10.10.2 yazılır.", kind="warn"),
        S("R1 və DNS-Server konfiqurasiyası",
          "R1: iki interfeys (192.168.1.1/24 və 10.10.10.1/24), show ip route-da iki C marşrutu. DNS-Server: Desktop → IP Configuration → Static; Services → DNS → On; qeydlər:\n"
          "• www.netlab.local — A Record — 10.10.10.3\n"
          "• dns.netlab.local — A Record — 10.10.10.2\n"
          "• portal.netlab.local — CNAME — www.netlab.local",
          code="enable\nconfigure terminal\nhostname R1\ninterface gigabitEthernet 0/0\n ip address 192.168.1.1 255.255.255.0\n no shutdown\ninterface gigabitEthernet 0/1\n ip address 10.10.10.1 255.255.255.0\n no shutdown\nend\nshow ip route",
          note="PT DNS-də record tipləri versiyadan asılıdır (adətən A, CNAME, SOA, NS). AAAA, MX, PTR, TXT olmaya bilər. PT DNS rekursiv axtarış etmir; yalnız öz qeydlərinə cavab verir.", kind="pt"),
        S("Yoxlama",
          "• ipconfig /all — DNS Server sahəsi 10.10.10.2.\n"
          "• ping 10.10.10.3 — əvvəlcə IP ilə əlaqə (DNS-dən asılı deyil).\n"
          "• nslookup www.netlab.local — \"Server: 10.10.10.2 … Name: www.netlab.local Address: 10.10.10.3\".\n"
          "• nslookup portal.netlab.local — CNAME həlli: alias → www.netlab.local → 10.10.10.3.\n"
          "• ping www.netlab.local — əvvəlcə DNS, sonra ICMP; \"Pinging 10.10.10.3 …\" sətri DNS-in işlədiyini sübut edir.\n"
          "Simulation (DNS): DNS zərfi PC1 → R1 → DNS-Server, cavab geri. İkinci dəfə DNS paketi görünmür — ad cache-dən götürülür."),
        S("PDU: DNS Query",
          "DNS Query-də diqqət: Destination IP DNS serverdir (10.10.10.2), amma Destination MAC R1 G0/0-dır — server başqa şəbəkədədir.",
          table=[["Sahə", "Bu paketdə nə görəcəksiniz?", "PT-də harada?"], ["Source/Destination IP", "192.168.1.10 → 10.10.10.2 (DNS server — gateway deyil!)", "IP"],
                 ["Source/Destination MAC", "PC1 → R1 G0/0 (server başqa şəbəkədədir)", "Ethernet II"], ["UDP Header", "SRC PORT təsadüfi (məs. 1025), DEST PORT 53", "UDP"],
                 ["TCP Flags", "Yoxdur: DNS sorğusu UDP-dir", "—"], ["DNS sahələri", "Name www.netlab.local, Type A", "DNS"]]),
    ],
    [
        Q("q1", "DNS sorğusunda Destination MAC kimindir (server başqa şəbəkədədir)?", ["DNS serverin", "Gateway-in (R1 G0/0)", "Broadcast", "Web serverin"], 1, "Uzaq hədəf → gateway MAC."),
        Q("q2", "ping www.netlab.local çıxışında \"Pinging 10.10.10.3\" nəyi sübut edir?", ["ICMP-nin işlədiyini", "Adın DNS ilə IP-yə çevrildiyini", "Gateway-in düzgün olduğunu", "HTTP-nin işlədiyini"], 1, "Ad həll olunmasa \"could not find host\" olardı."),
    ],
    [PT("t5-lab", "Laboratoriya 5-in DNS hissəsini qur", "ok", [
        ("do", "Topologiya və IP planı; R1 konfiqurasiyası."),
        ("do", "DNS-Server: DNS On; www, dns (A) və portal (CNAME) qeydləri."),
        ("cmd", "PC1 > ipconfig /all"),
        ("cmd", "PC1 > nslookup www.netlab.local"),
        ("cmd", "PC1 > nslookup portal.netlab.local"),
        ("cmd", "PC1 > ping www.netlab.local"),
        ("check", "nslookup 10.10.10.3 qaytarır; ad ilə ping uğurludur."),
    ], "Başlanğıcda PC1 serverlərə yalnız IP ilə çatırdı; DNS-dən sonra ad ilə çatır.")],
)

TROUBLE = L(
    "troubleshooting", "Troubleshooting və Mini Break/Fix",
    "\"IP ilə açılır, adla yox\" — DNS. nslookup-un birinci sətri hansı serverin soruşulduğunu, nəticə isə timeout və ya NXDOMAIN olduğunu göstərir.",
    [
        S("Problem 1: \"Host Name Unresolved\"",
          "Simptom: PT Web Browser \"Host Name Unresolved\"; IP ilə (http://10.10.10.3) səhifə açılır.\n"
          "Səbəblər: PC-də DNS Server yazılmayıb/səhvdir; DNS Service Off; qeyd səhv yazılıb (www unudulub, netlab.lokal kimi yazı səhvi); DNS serverə routing yoxdur.\n"
          "Yoxlama: ipconfig /all; ping 10.10.10.2; nslookup www.netlab.local; DNS-Server → Services → DNS cədvəli. Həll: DNS ünvanını düzəldin, xidməti On edin, qeydi düzgün əlavə edin."),
        S("Problem 2: Ad köhnə IP-yə həll olunur",
          "Simptom: server 10.10.10.3-dən 10.10.10.30-a köçürülüb, DNS yenilənib, amma bəzi PC-lər köhnə ünvana gedir.\n"
          "Səbəb: client DNS cache-i (TTL bitməyib); brauzer cache-i; hosts faylında köhnə qeyd.\n"
          "Yoxlama: ipconfig /displaydns; nslookup (serverin cavabı) ilə ping (client-in istifadə etdiyi) nəticəsini müqayisə; hosts faylı. Həll: ipconfig /flushdns, brauzer cache, hosts qeydini silmək; gələcəkdə köçürmədən əvvəl TTL-i azaltmaq."),
        S("Mini Break/Fix #5: \"IP ilə açılır, adla açılmır\"",
          "PC1-in \"miras\" konfiqurasiyası: IP 192.168.1.10/24, GW 192.168.1.1, DNS Server 10.10.10.3.\n"
          "Simptom: http://10.10.10.3 ✅; http://www.netlab.local → Host Name Unresolved; ping 10.10.10.2 ✅.\n"
          "Araşdırma: IP işləyirsə — routing, kabel və HTTP qaydasındadır; nslookup-un birinci sətri hansı serveri göstərir? Simulation-da DNS Query-nin DST IP-si 10.10.10.3 — orada DNS xidməti yoxdur.\n"
          "Həll: PC1 → IP Configuration → DNS Server 10.10.10.2 (DHCP istifadə olunursa — pool-un DNS sahəsi). Test: nslookup → Server 10.10.10.2, Address 10.10.10.3; ping www.netlab.local.",
          note="Ping IP ✅ + ping ad ❌ = DNS. nslookup nəticəsi problemi daha da daraldır: timeout (server/xidmət/firewall) və ya NXDOMAIN (record yoxdur / ad səhvdir).", kind="pt"),
    ],
    [
        Q("q1", "Ping IP ilə işləyir, ping www.netlab.local \"could not find host\". Problem?", ["Kabel", "Default Gateway", "DNS", "Web server"], 2, "Adın IP-yə çevrilməsi alınmır."),
        Q("q2", "PC1-in DNS Server sahəsində Web-Server-in IP-si yazılıb. Nəticə?", ["Hər şey işləyir", "Sorğular cavabsız qalır — adlar həll olunmur", "Yalnız HTTPS işləmir", "DHCP pozulur"], 1, "Web serverdə DNS xidməti yoxdur."),
        Q("q3", "Köçürmədən əvvəl TTL-i niyə azaldırlar?", ["Sürət üçün", "Köhnə cavab cache-lərdə qısa müddət qalsın", "Təhlükəsizlik üçün", "DHCP üçün"], 1, "Kiçik TTL — tez yenilənmə."),
    ],
    [PT("t5-fix", "Mini Break/Fix: səhv DNS server", "ok", [
        ("do", "PC1 DNS Server = 10.10.10.3."),
        ("do", "Brauzer: http://10.10.10.3 və http://www.netlab.local."),
        ("cmd", "PC1 > nslookup www.netlab.local"),
        ("sim", "Simulation (DNS): Query DST IP 10.10.10.3, cavab yoxdur."),
        ("do", "DNS Server = 10.10.10.2."),
        ("check", "nslookup → Server 10.10.10.2, Address 10.10.10.3; brauzerdə ad ilə sayt açılır."),
    ], "Səbəb client-in DNS ayarı idi: sorğu DNS xidməti olmayan serverə gedirdi.")],
)

REAL = L(
    "real-life", "Real həyatda DNS: split-horizon, CDN, DoH/DoT",
    "Hər səhifə onlarla DNS sorğusu edir; ev routeri DNS forwarder-dir; şirkətdə daxili DNS (AD) və split-horizon; bulud DNS (Route 53); DoH/DoT məxfilik verir, amma monitorinqi çətinləşdirir.",
    [
        S("Harada qarşılaşırıq?",
          "• İnternetdə: hər veb səhifə açılışında onlarla DNS sorğusu olur (reklam, CDN, analitika domenləri). DNS dayananda \"internet yoxdur\" kimi görünür, halbuki IP əlaqəsi işləyir. Böyük saytlar DNS ilə yük balanslaşdırır və istifadəçini ən yaxın serverə (CDN) yönləndirir.\n"
          "• Ev: ev routeri çox vaxt öz IP-sini (192.168.0.1) DNS kimi verir və sorğuları provayderin resolver-inə ötürür (DNS proxy/forwarder).\n"
          "• Universitet/şirkət: daxili DNS serverlər (Active Directory DNS) kafedra.uni.local kimi daxili adları həll edir, xarici adları forwarder vasitəsilə internetə yönləndirir (split-horizon DNS).\n"
          "• Bulud: AWS Route 53, Cloudflare DNS — authoritative DNS xidmətləri.\n"
          "• Şifrəli DNS: DoH (DNS over HTTPS, 443) və DoT (DNS over TLS, 853) sorğuları gizlədir — məxfiliyi artırır, amma korporativ monitorinqi çətinləşdirir.\n"
          "PT və real: PT-də DNS yalnız lokal qeydlərə cavab verir (rekursiya, root/TLD yoxdur), TTL görünmür."),
        S("Real alətlər (öz kompüterinizdə)",
          "nslookup Windows-da, dig Linux/macOS-da. dig daha ətraflıdır: bayraqları, TTL-i və hansı serverin cavab verdiyini göstərir.",
          code="C:\\> nslookup example.com\nC:\\> nslookup -type=mx example.com\nC:\\> ipconfig /displaydns\nC:\\> ipconfig /flushdns\n\n$ dig example.com A +noall +answer\nexample.com.     3600   IN   A   93.184.215.14\n$ dig -x 8.8.8.8 +short          # reverse (PTR)\n$ dig @1.1.1.1 example.com MX",
          note="Bu əmrləri yalnız öz kompüterinizdə və icazəli şəbəkədə işlədin. Bizim platformanın terminalı sintetik lab şəbəkəsini simulyasiya edir.", kind="tip"),
    ],
    [
        Q("q1", "DoH hansı portdan istifadə edir?", ["53", "853", "443", "8080"], 2, "DoH — HTTPS üzərindən, 443."),
        Q("q2", "Split-horizon DNS nədir?", ["İki DNS serverin eyni zonası", "Daxili və xarici istifadəçilərə eyni ada fərqli cavab verilməsi", "DNS-in iki porta bölünməsi", "Reverse DNS"], 1, "Daxildə daxili IP, xaricdə public IP."),
    ],
    [PT("t5-two", "İkinci sayt və DNS-siz diaqnostika", "ok", [
        ("do", "DNS-də intranet.netlab.local A 10.10.10.3 əlavə edin. Sonra ikinci Server-PT (10.10.10.4) qurub fərqli index.html yaradın və intranet qeydini ona yönəldin."),
        ("do", "PC1 brauzerində www və intranet — iki fərqli sayt açılmalıdır."),
        ("do", "PC1-in DNS sahəsini silin: adla və IP ilə girişi yoxlayın, nslookup çıxışını yazın."),
        ("sim", "DNS-i bərpa edin; Simulation-da birinci və ikinci girişdə DNS paketlərinin sayını müqayisə edin."),
    ], "DNS olmadan yalnız IP ilə giriş işləyir; ikinci girişdə DNS paketi yoxdur (cache).")],
)

SECURITY = L(
    "security", "SOC: DNS spoofing, DGA, DNS tunneling",
    "DNS logları SOC-un ən zəngin mənbələrindəndir: phishing, C2 və sızma çox vaxt domen sorğusu ilə başlayır. Saxta cavab (spoofing), NXDOMAIN seriyası (DGA), uzun təsadüfi subdomenlər (tunneling).",
    [
        S("DNS Spoofing / Cache Poisoning",
          "Necə işləyir? Hücumçu client-ə və ya resolver-ə saxta DNS cavabı çatdırır: bank.example → hücumçunun IP-si. Üsullar: lokal MITM (ARP spoofing) və ya rogue DHCP ilə saxta DNS server vermək; resolver-ə \"yarışan\" saxta cavablar göndərib cache-i zəhərləmək (Transaction ID və port təxmini — Kaminsky hücumu); hosts faylını zərərli proqramla dəyişmək; ev routerinin DNS parametrlərini dəyişmək.\n"
          "Zəiflik: klassik DNS-də cavabların kriptoqrafik təsdiqi yoxdur; DNSSEC yoxdur; client-lər istənilən DNS serverə sorğu göndərə bilir; HTTPS/HSTS yoxdur.\n"
          "Əlamətlər: bilinən domenin IP-sinin qəfil dəyişməsi; sertifikat xəbərdarlıqları; client-lərdə gözlənilməz DNS server; eyni sorğuya bir neçə fərqli cavab.\n"
          "SOC: resolver logları, Zeek dns.log, daxili hostlardan kənar DNS serverlərə (53, 853) birbaşa trafik, hosts faylı dəyişiklikləri (EDR/FIM), proxy-də sertifikat xətaları, TI reputasiyası.\n"
          "Müdafiə: DNSSEC, source port randomization, client-lərin yalnız korporativ resolver-dən istifadəsi (kənar 53/853-ü bloklamaq), DHCP Snooping + DAI, HTTPS + HSTS, hosts faylı monitorinqi.\n"
          "IR: nslookup <domen> və ipconfig /displaydns → hansı IP? ipconfig /all → DNS server kimdir? hosts faylı; resolver cache; saxta IP-yə gedən bağlantılar (kimlər təsirləndi?); saxta sayta daxil edilmiş hesabların parolları."),
        S("DGA və DNS tunneling",
          "• DGA (Domain Generation Algorithm): zərərli proqram hər gün minlərlə təsadüfi domen yaradır və onları soruşur; hücumçu yalnız birini qeydiyyatdan keçirir. Görünüş: bir hostdan qısa müddətdə çoxlu NXDOMAIN, təsadüfi görünüşlü adlar (q8f2k1x0zv3t.badexample.test).\n"
          "• DNS tunneling: məlumat subdomen adlarına kodlanır (dGhpcyBpcyBzZWNyZXQ.exfil.example) və ya TXT cavablarında qaytarılır. Görünüş: çox uzun subdomenlər, yüksək entropiya, bir domenə çoxlu unikal subdomen, qeyri-adi TXT/NULL sorğuları, böyük həcm.\n"
          "• Beaconing: host hər 60 saniyədə eyni qeyri-adi domenə sorğu göndərir — C2 \"nəbzi\".",
          code="10-Dec-2026 11:03:55 client 192.168.1.44#53211: query: q8f2k1x0zv3t.badexample.test IN A -> NXDOMAIN\n10-Dec-2026 11:03:56 client 192.168.1.44#53212: query: 7hd0aq2mmz91.badexample.test IN A -> NXDOMAIN\n"
               "10-Dec-2026 11:03:56 client 192.168.1.44#53213: query: x0p4ls8c2ne7.badexample.test IN A -> NXDOMAIN\n"
               "PROXY 2026-12-10 11:05:02 192.168.1.44 \"POST http://198.51.100.200/upload.php\" 200 bytes_out=4823112 ua=\"python-requests/2.x\"",
          note="Bu nümunə loglar tədris üçün hazırlanıb, real sistemdən götürülməyib.", kind="soc"),
        S("Normal və şübhəli; konfiqurasiya, yoxsa insident?",
          "SOC-un əsas sualı: client DNS sorğusunu kimə göndərir və cavab kimdən gəlir? Rəsmi DNS siyasətindən kənar hər UDP/TCP 53 trafiki araşdırılmalıdır.",
          table=[["", "Normal", "Şübhəli və ya xətalı"], ["DNS server", "Bütün client-lər yalnız daxili DNS-ə soruşur", "Client birbaşa xarici DNS-ə (8.8.8.8) və ya qəribə IP-yə UDP 53 göndərir — səhv ayar və ya zərərli proqram"],
                 ["DNS cavabları", "Tanış domenlər, normal uzunluq", "NXDOMAIN seriyası (DGA), uzun təsadüfi subdomenlər (tunneling), yeni qeydiyyatlı domenlər"],
                 ["Yanlış konfiqurasiya", "Sorğular daxili, amma səhv serverə — cavab yoxdur, istifadəçi şikayət edir", "İnsident: sorğular xarici/tanınmayan DNS-ə gedir və cavab gəlir — istifadəçi heç nə hiss etmir"],
                 ["Təsir", "Bütün domenlər uğursuz", "Yalnız müəyyən domenlər başqa IP-yə həll olunur (spoofing)"]]),
    ],
    [
        Q("q1", "Bir hostdan saniyələr içində yüzlərlə təsadüfi ada NXDOMAIN. Ən ehtimal?", ["Yazı səhvi", "DGA zərərli proqramı C2 axtarır", "DNS server xarabdır", "Normal brauzer"], 1, "DGA əlaməti."),
        Q("q2", "DNS tunneling-in əlaməti?", ["Qısa adlar", "Çox uzun, yüksək entropiyalı subdomenlər və çoxlu TXT sorğuları", "Yalnız A sorğuları", "NOERROR cavabları"], 1, "Məlumat adın içində gedir."),
        Q("q3", "3 kompüter onlinebank.example-i fərqli IP-yə həll edir, qalanları düzgün. İlk yoxlama?", ["Web server", "Həmin hostlarda DNS server (ipconfig /all), hosts faylı və rogue DHCP", "Kabel", "Gateway"], 1, "DNS spoofing şübhəsi."),
        Q("q4", "Daxili hostdan 8.8.8.8:53-ə birbaşa trafik siyasətə ziddir. Niyə vacibdir?", ["Sürət üçün", "Korporativ DNS monitorinqini və filtrini yan keçir — zərərli proqram və ya səhv ayar", "Heç bir əhəmiyyəti yoxdur", "DHCP-ni pozur"], 1, "DNS görünürlüyü itir."),
    ],
    [PT("t5-spoof", "Saxta DNS cavabını öz laboratoriyanızda göstər", "ok", [
        ("do", "SW2-yə ikinci Server-PT (10.10.10.66) qoşun, DNS On, www.netlab.local A 10.10.10.66 yazın, HTTP səhifəsini \"SAXTA SAYT\" edin."),
        ("do", "PC1-in DNS Server sahəsini 10.10.10.66 edin (rogue DHCP/router dəyişikliyini simulyasiya edir)."),
        ("do", "Brauzer: http://www.netlab.local — saxta səhifə açılır, istifadəçi heç nə hiss etmir."),
        ("cmd", "PC1 > nslookup www.netlab.local"),
        ("do", "DNS Server-i 10.10.10.2-yə qaytarın və nəticəni müqayisə edin."),
    ], "Eyni ad iki fərqli IP-yə həll olundu: DNS-ə kim cavab verirsə, istifadəçi ora gedir.")],
)

LESSONS = (INTRO, RESOLUTION, RECORDS, QUERY, LAB5, TROUBLE, REAL, SECURITY)

FAQ = (
    ("DNS server işləməsə internetə daxil olmaq mümkündürmü?", "IP əlaqəsi tam işləyir — ping 8.8.8.8 və ya IP ilə sayta giriş mümkündür. Amma adlarla heç bir sayt açılmır, e-poçt göndərilmir (MX), əksər tətbiqlər \"internet yoxdur\" deyir."),
    ("Ping IP ilə işləyir, ad ilə işləmir. Nə yoxlamalıyam?", "1) PC-də DNS Server sahəsi (ipconfig /all); 2) DNS serverə ping; 3) nslookup ad — NXDOMAIN (qeyd yoxdur və ya yazı səhvi) yoxsa timeout (server əlçatmazdır/xidmət söndürülüb); 4) PT-də DNS Service On-dur və qeyd düzgün yazılıb (www daxil olmaqla)?"),
    ("A record ilə CNAME arasındakı fərq nədir?", "A record adı birbaşa IP-yə bağlayır. CNAME adı başqa ada bağlayır, sonra həmin ad həll olunur. Server IP-si dəyişəndə yalnız bir A record yenilənir. Zonanın kökündə CNAME qoyulmamalıdır."),
    ("Saytın IP-si dəyişdi, bəzi istifadəçilər köhnə serverə gedir. Niyə?", "DNS cache və TTL: resolver-lər və kompüterlər köhnə cavabı TTL bitənə qədər saxlayır. Köçürmədən əvvəl TTL-i azaltmaq, lazım olsa client-də ipconfig /flushdns etmək lazımdır."),
    ("DNS həmişə UDP istifadə edir?", "Xeyr. Adi sorğular UDP 53, böyük cavablar (EDNS-dən böyük) və zone transfer TCP 53, DoT TCP 853, DoH isə HTTPS 443 üzərindən gedir."),
    ("hosts faylı nə üçündür və niyə təhlükəli ola bilər?", "Lokal \"ad → IP\" cədvəlidir və DNS-dən əvvəl yoxlanır. Zərərli proqram oraya saxta qeyd yazaraq istifadəçini saxta sayta göndərə bilər — şəbəkədə DNS sorğusu belə görünməz."),
    ("Ən çox edilən səhvlər hansılardır?", "PC-də DNS Server sahəsini doldurmamaq (gateway kifayət sanmaq); qeyddə www-ni unutmaq və ya yazı səhvi; DNS-in TCP də istifadə etdiyini unutmaq; problemlərdə cache-i (TTL) nəzərə almamaq."),
)

LAB = (
    T("n1", "terminal", "intranet.netlab.local hansı IP ünvanına uyğundur?", "DNS serveri (192.168.10.53) A qeydini qaytarır: 192.168.20.80.", accept=("192.168.20.80",), hint="Terminalda: nslookup intranet.netlab.local"),
    T("n2", "terminal", "netlab.local domeninin mail serveri (MX) hansı addır?", "nslookup -type=mx netlab.local → mail exchanger = mail.netlab.local.", accept=("mail.netlab.local",), hint="Terminalda: nslookup -type=mx netlab.local"),
    T("n3", "terminal", "192.168.20.21 ünvanının adı nədir? (reverse lookup)", "PTR sorğusu: 192.168.20.21 → ftp.netlab.local.", accept=("ftp.netlab.local",), hint="Terminalda: nslookup 192.168.20.21"),
    T("n4", "terminal", "nslookup çıxışında sorğuya hansı DNS server (IP) cavab verir?", "Server: srv-dns.netlab.local, Address: 192.168.10.53 — DHCP-dən gələn DNS server.", accept=("192.168.10.53",), hint="Terminalda: nslookup intranet.netlab.local — ilk iki sətir"),
    T("n5", "terminal", "nslookup wwww.netlab.local (4 w) hansı nəticəni verir?", "Belə ad yoxdur — NXDOMAIN (\"Non-existent domain\").",
      options=("192.168.20.80", "Non-existent domain (NXDOMAIN)", "DNS request timed out", "Server failure"), correct=1, hint="Terminalda: nslookup wwww.netlab.local"),
    T("n6", "capture", "DNS sorğusu hansı protokol və portla gedir?", "DNS sorğusu UDP, destination port 53.", options=("TCP 80", "UDP 53", "TCP 443", "UDP 67"), correct=1, hint="Filtr: dns — UDP başlığına baxın"),
    T("n7", "capture", "Paket 2-də cavabın TTL-i neçə saniyədir?", "Answer: intranet.netlab.local A 192.168.20.80 (TTL 3600) — 1 saat cache-də qalacaq.", accept=("3600",), hint="Paket 2 → DNS → Answer"),
    T("n8", "capture", "Sorğu və cavabı uyğunlaşdıran Transaction ID nədir?", "Hər iki paketdə 0x1a2b — cavab məhz bu sorğuya aiddir.", accept=("0x1a2b", "1a2b"), hint="Paket 1 və 2 → DNS → Transaction ID"),
    T("n9", "evidence", "\"Intranet saytı adla açılmır.\" Problem nədədir?",
      "Server IP ilə cavab verir (şəbəkə və server sağlamdır), DNS isə NXDOMAIN qaytarır — A qeydi yoxdur. Həll: qeydi bərpa etmək və kimin sildiyini audit logundan yoxlamaq.",
      options=("Web server sönüb", "DNS-də intranet.netlab.local qeydi yoxdur və ya silinib", "Gateway səhvdir", "Brauzer köhnədir"), correct=1,
      evidence="C:\\> ping 192.168.20.80        → Reply from 192.168.20.80: TTL=63\nC:\\> nslookup intranet.netlab.local\nServer:  srv-dns.netlab.local\nAddress: 192.168.10.53\n*** srv-dns.netlab.local can't find intranet.netlab.local: Non-existent domain"),
    T("n10", "evidence", "Incident: \"IP ilə açılır, adla yox — iclas 5 dəqiqə sonra\". Kök səbəb?",
      "nslookup timeout verir (NXDOMAIN deyil), server ping-ə cavab verir, amma DNS xidməti Off-dur.",
      options=("A record səhv IP-yə yönəlir", "DNS serverdə DNS xidməti söndürülüb (Off)", "Web server HTTP Off", "Client-də gateway səhvdir"), correct=1,
      evidence="C:\\> nslookup www.netlab.local\nServer: [10.10.10.2]\nAddress: 10.10.10.2\nDNS request timed out.\n    timeout was 15000 milli seconds.\nC:\\> ping 10.10.10.2\nReply from 10.10.10.2: bytes=32 time=1ms TTL=127\n"
               "C:\\> ping 10.10.10.3\nReply from 10.10.10.3: bytes=32 time=1ms TTL=127\n\nServer      IP          Services (PT)\nDNS-SRV     10.10.10.2  DNS: Off · A record: www.netlab.local → 10.10.10.3\nWEB-SRV     10.10.10.3  HTTP: On"),
    T("n11", "evidence", "Bu DNS logu nəyi göstərir?", "Bir hostdan saniyədə bir neçə təsadüfi, uzun adlı NXDOMAIN və ardınca IP-yə birbaşa böyük POST — DGA və ehtimal olunan məlumat sızması.",
      options=("İstifadəçinin yazı səhvləri", "DGA tipli zərərli proqram fəaliyyəti və ardınca IP-yə birbaşa böyük upload", "DNS serverin nasazlığı", "Normal Windows yeniləməsi"), correct=1,
      evidence="11:03:55 client 192.168.1.44#53211: query: q8f2k1x0zv3t.badexample.test IN A -> NXDOMAIN\n11:03:56 client 192.168.1.44#53212: query: 7hd0aq2mmz91.badexample.test IN A -> NXDOMAIN\n"
               "11:03:56 client 192.168.1.44#53213: query: x0p4ls8c2ne7.badexample.test IN A -> NXDOMAIN\n(... 11:03–11:04 arası 412 NXDOMAIN)\n"
               "PROXY 11:05:02 192.168.1.44 \"POST http://198.51.100.200/upload.php\" 200 bytes_out=4823112 ua=\"python-requests/2.x\""),
    T("n12", "evidence", "Hansı qeyd DNS tunneling-ə ən çox oxşayır?", "Uzun, base32/base64-ə bənzər, yüksək entropiyalı subdomen və TXT sorğusu — məlumat adın içində gedir.",
      options=("www.netlab.local A", "mail.netlab.local MX", "nbswy3dpeb3w64tmmqqq.k5z2a.tunnel.example TXT", "intranet.netlab.local A"), correct=2,
      evidence="Zeek dns.log (sintetik):\n09:00:01 192.168.1.20 www.netlab.local A NOERROR\n09:00:04 192.168.1.20 mail.netlab.local MX NOERROR\n"
               "09:00:05 192.168.1.77 nbswy3dpeb3w64tmmqqq.k5z2a.tunnel.example TXT NOERROR\n09:00:05 192.168.1.77 ozxw6ytbmvsgk3tt.k5z2a.tunnel.example TXT NOERROR\n09:00:06 192.168.1.33 intranet.netlab.local A NOERROR"),
)

SOC = Soc(
    "Mühasibatlıqda bank saytı başqa IP-yə həll olunur",
    "SIEM alert-i: \"Mühasibat şöbəsindəki 3 kompüter onlinebank.example domenini 203.0.113.66-ya həll edir, digər kompüterlər isə 198.51.100.10-a.\" İstifadəçilərdən biri brauzerdə sertifikat xəbərdarlığını \"qəbul etdiyini\" deyir. "
    "Sübutlara baxın: saxta cavab haradan gəlir, kimlər təsirlənib və ilk addımlar nədir?",
    (
        ("Resolver logu (rəsmi DNS 10.0.0.53, sintetik)",
         "10:01:12 client 10.20.5.31 query onlinebank.example A -> 198.51.100.10\n10:01:40 client 10.20.5.12 query onlinebank.example A -> 198.51.100.10\n"
         "(10.20.5.44, 10.20.5.45, 10.20.5.46 üçün son 2 saatda onlinebank.example sorğusu yoxdur)"),
        ("Firewall (sintetik)",
         "10:02:05 ALLOW UDP 10.20.5.44:53122 -> 10.20.5.200:53\n10:02:06 ALLOW UDP 10.20.5.45:61001 -> 10.20.5.200:53\n10:02:30 ALLOW TCP 10.20.5.44:50110 -> 203.0.113.66:443"),
        ("PC-ACC-44 ipconfig /all (sintetik)",
         "   IPv4 Address. . . : 10.20.5.44\n   Default Gateway . : 10.20.5.1\n   DHCP Server . . . : 10.20.5.200\n   DNS Servers . . . : 10.20.5.200"),
        ("DHCP / asset (sintetik)",
         "Rəsmi DHCP: 10.0.0.10 (relay 10.20.5.1), rəsmi DNS: 10.0.0.53\n10.20.5.200 — qeydiyyatda yoxdur; MAC 00:e0:4c:68:aa:01; SW-ACC Fa0/17 (iclas otağı)"),
        ("Proxy (sintetik)",
         "10:02:31 10.20.5.44 CONNECT onlinebank.example:443 -> 203.0.113.66 cert_issuer=\"Self-signed\" user_override=yes\n10:03:10 10.20.5.44 POST https://onlinebank.example/login 302"),
    ),
    (
        T("q1", "evidence", "Təsirlənən 3 host DNS sorğularını kimə göndərir?", "Onların DNS serveri 10.20.5.200-dür (rəsmi 10.0.0.53 yox) — resolver logunda onların sorğusu yoxdur.", accept=("10.20.5.200",)),
        T("q2", "evidence", "Bu hostlar səhv DNS server ünvanını haradan alıb?", "ipconfig /all: DHCP Server 10.20.5.200 — qeydiyyatsız cihaz həm DHCP, həm DNS kimi cavab verir (rogue DHCP + DNS).",
          options=("Statik yazılıb", "Rogue DHCP serverdən (10.20.5.200) — o özünü DNS kimi verir", "Rəsmi DHCP-dən", "hosts faylından"), correct=1),
        T("q3", "evidence", "Hadisənin təsnifatı?", "Saxta DNS cavabı + self-signed sertifikat + istifadəçinin override etməsi + login POST — DNS spoofing ilə phishing/MITM, potensial kredensial oğurluğu.",
          options=("Yanlış konfiqurasiya — heç bir risk yoxdur", "DNS spoofing (rogue DHCP/DNS) ilə MITM və potensial kredensial oğurluğu", "DGA zərərli proqramı", "Bank saytının nasazlığı"), correct=1),
        T("q4", "evidence", "Rogue cihaz harada yerləşir?", "Asset qeydi: 10.20.5.200, MAC 00:e0:4c:68:aa:01, SW-ACC Fa0/17.", accept=("fa0/17", "fastethernet0/17", "f0/17")),
        T("q5", "evidence", "İlk düzgün addımlar?", "Portu bağlamaq, IOC-ni bloklamaq, təsirlənənləri tapıb renew/flushdns, kredensialları sıfırlamaq, banka xəbər vermək, snooping və DNS siyasəti, eskalasiya.",
          options=("Bank saytını bloklamaq", "Fa0/17-ni bağlayıb cihazı təcrid etmək, 203.0.113.66-nı bloklamaq, DHCP loglarından təsirlənənləri tapıb renew/flushdns, 10.20.5.44 istifadəçisinin bank parolunu sıfırlatmaq, DHCP snooping və kənar 53-ü bloklamaq, eskalasiya",
                   "İstifadəçilərə sertifikat xəbərdarlığını qəbul etməməyi demək və işi bağlamaq", "Rəsmi DNS serveri yenidən başlatmaq"), correct=1),
    ),
    "Nə baş verdiyini (hansı hostlar, hansı server, nə vaxt), saxta cavabın mənbəyini, istifadəçiyə təsirini və 4–5 ilk addımı yazın. Bunun niyə konfiqurasiya səhvi olmadığını əsaslandırın.",
    "10:02-də mühasibatlıqdakı 3 host (10.20.5.44–.46) onlinebank.example-i 203.0.113.66-ya həll etdi, digərləri isə rəsmi resolver (10.0.0.53) vasitəsilə 198.51.100.10-a. Səbəb: bu hostlar ünvanı qeydiyyatsız 10.20.5.200-dən (SW-ACC Fa0/17, iclas otağı) alıb — "
    "o, rogue DHCP kimi özünü həm DHCP, həm DNS server kimi verir və bank domeni üçün saxta A cavabı qaytarır. Rəsmi resolver logunda bu hostların sorğusu yoxdur — DNS trafiki rəsmi infrastrukturu yan keçir.\n"
    "Təsir: PC-ACC-44 istifadəçisi self-signed sertifikat xəbərdarlığını keçib (user_override=yes) və login POST göndərib — kredensiallar ələ keçirilmiş sayılmalıdır. Bu, konfiqurasiya səhvi deyil: qeydiyyatsız cihaz, saxta sertifikat və yalnız müəyyən domenin başqa IP-yə həlli MITM/phishing göstəricisidir.\n"
    "Addımlar: 1) Fa0/17-ni bağlamaq, cihazı təcrid edib sübut kimi saxlamaq; 2) 203.0.113.66-nı firewall/proxy-də bloklamaq, IOC-ni SIEM-ə əlavə etmək; 3) DHCP/firewall loglarından 10.20.5.200-ə DNS göndərən bütün hostları tapıb ipconfig /release, /renew, /flushdns; "
    "4) 10.20.5.44 istifadəçisinin bank parolunu sıfırlatmaq və bankın fırıldaq şöbəsinə məlumat vermək; 5) DHCP snooping, kənar 53/853-ü bloklamaq; Tier 2-yə eskalasiya.",
    ("Təsirlənən hostların DNS-i 10.20.5.200 (rogue DHCP/DNS)", "Saxta A cavabı + self-signed sertifikat + login → MITM, kredensial riski", "Fa0/17 — iclas otağı", "Portu bağla, IOC blok, renew/flushdns, parol sıfırla, snooping"),
)

MODULE = TrackModule(
    key="dns-web", num=10, category="services", title="DNS", title_az="DNS", icon="📖",
    summary="Domen iyerarxiyası, resolver/rekursiv/authoritative serverlər, cache və TTL, hosts faylı, A/AAAA/CNAME/MX/NS/SOA/PTR/TXT, query/response və cavab kodları, "
            "DNS server laboratoriyası, troubleshooting və break/fix, split-horizon və DoH/DoT, DNS spoofing, DGA, tunneling və SOC-da DNS logları.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=_V1.capture,
    real_tools=(("Windows CMD", "nslookup example.com", "Domenin IP ünvanı və cavab verən DNS server"), ("Windows CMD", "nslookup -type=mx example.com", "Domenin mail serverləri"),
                ("Windows CMD", "ipconfig /displaydns  |  ipconfig /flushdns", "DNS keşi"), ("Linux/macOS", "dig example.com A +noall +answer", "Cavab, TTL və server"),
                ("Wireshark", "dns", "DNS sorğuları və cavabları"), ("Zeek", "dns.log", "Kim, nə vaxt, hansı adı soruşub və cavab nə olub")),
    soc=SOC, platform=(("Log Explorer — DNS və proxy logları", "/logs"), ("Ssenari SCN-07 — Suspicious Web Activity", "/learning/scenarios/SCN-07")),
)

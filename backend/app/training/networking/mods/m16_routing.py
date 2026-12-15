"""Module 16: Static Routing & OSPF (artifact topic 9, routing half: routing table codes, AD/metric, longest prefix match, ip route syntax,
default and floating routes, lab 9B with /30 and serial variant, static vs dynamic, RIP v2, troubleshooting, break/fix 9B, route hijacking;
the v1 static-routing tasks; and new material on OSPF neighbours, cost, DR/BDR, passive-interface and authentication). The lab router R1
answers the CLI tasks. All data is synthetic."""
from __future__ import annotations

from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.model import P
from app.training.networking.track import Soc, TrackModule

TABLE = L(
    "routing-table", "Routing table: C, L, S, O və [AD/metric]",
    "Router paketi routing table-a baxaraq yönləndirir. Kodlar: C connected, L local, S static, S* default, O OSPF. [AD/metric] — AD kiçik olan mənbə qalib gəlir; eyni hədəf üçün isə həmişə ən uzun uyğun prefiks (longest prefix match) seçilir.",
    [
        S("Bu nədir?",
          "Router yalnız birbaşa qoşulu şəbəkələri özü bilir (interfeysə IP verib no shutdown edəndə C və L qeydləri yaranır). Uzaq şəbəkələri ya admin əl ilə yazır (static), ya da router-lər bir-birindən öyrənir (dynamic: RIP, OSPF, EIGRP, BGP).\n"
          "Olmasaydı? Router-lər uzaq LAN-ları tanımadığı üçün paketləri atardı (\"Destination host unreachable\").",
          "Static route — şəhərlərarası yolda admin tərəfindən qoyulmuş lövhə: \"Gəncə üçün → bu körpüdən\". Lövhə yalnız bir istiqamətə qoyulubsa, gedən maşın çatır, amma geri qayıda bilmir.",
          table=[["Kod", "Mənbə", "Nümunə"], ["C", "Connected — birbaşa qoşulu şəbəkə", "C 192.168.1.0/24 is directly connected, G0/0"], ["L", "Local — interfeysin öz IP-si (/32)", "L 192.168.1.1/32"],
                 ["S", "Static — admin yazıb", "S 192.168.2.0/24 [1/0] via 10.0.0.2"], ["S*", "Static default route", "S* 0.0.0.0/0 [1/0] via 203.0.113.1"], ["R / O / D / B", "RIP / OSPF / EIGRP / BGP", "O 192.168.3.0/24 [110/2] via 10.0.0.6"]]),
        S("AD, metric və longest prefix match",
          "[1/0] = [Administrative Distance / Metric]. AD — mənbənin etibarlılığı: Connected 0, Static 1, eBGP 20, EIGRP 90, OSPF 110, RIP 120, iBGP 200. Eyni prefiks bir neçə mənbədən gələrsə, AD kiçik olan cədvələ düşür. Metric — eyni protokol daxilində yolun \"qiyməti\" (RIP: hop, OSPF: cost).\n"
          "Qərar ardıcıllığı: 1) ən uzun uyğun prefiks (/32 > /24 > /0) — AD-dən asılı olmayaraq; 2) eyni prefiks üçün kiçik AD; 3) eyni AD üçün kiçik metric; 4) bərabər metric → ECMP (yük bölgüsü).\n"
          "192.168.2.10 üçün həm /24, həm 0.0.0.0/0 uyğun gələrsə — /24 seçilir. Hətta connected /24 olsa belə, kimsə eyni şəbəkədəki bir host üçün /32 marşrut yerləşdirsə, həmin host-a trafik /32-nin next-hop-una gedəcək — route hijacking-in əsas mexanizmi.",
          code="R1# show ip route 192.168.20.40\nRouting entry for 192.168.20.40/32\n  Known via \"ospf 1\", distance 110, metric 2, type intra area\n  Last update from 192.168.30.66 on GigabitEthernet0/0.30, 00:14:32 ago\n  Routing Descriptor Blocks:\n  * 192.168.30.66, via GigabitEthernet0/0.30",
          note="Lab R1-də bu çıxışa özünüz baxacaqsınız: serverlər R1-ə birbaşa qoşulu olsa da (C 192.168.20.0/24), 192.168.20.40 üçün /32 marşrut qonaq VLAN-ındakı host-a aparır.", kind="soc"),
    ],
    [
        Q("q1", "S 192.168.2.0/24 [1/0] via 10.0.0.2 qeydində [1/0] nəyi bildirir?", ["VLAN 1, port 0", "Administrative Distance 1, metric 0", "1 hop, 0 xəta", "Prioritet 1, gecikmə 0"], 1, "Static marşrutun default AD-si 1-dir."),
        Q("q2", "192.168.2.10 üçün cədvəldə 192.168.2.0/24 (OSPF, AD 110) və 0.0.0.0/0 (static, AD 1) var. Hansı seçilir?", ["0.0.0.0/0 — AD kiçikdir", "192.168.2.0/24 — daha uzun prefiks", "Hər ikisi", "Heç biri"], 1, "Longest prefix match AD-dən əvvəl gəlir."),
        Q("q3", "Eyni prefiks static (AD 1) və OSPF (AD 110) ilə gəlir. Cədvəldə hansı olur?", ["OSPF", "Static", "Hər ikisi bərabər", "Təsadüfi"], 1, "AD kiçik olan qalib gəlir."),
    ],
    [PT("t16-e", "Uzaq şəbəkə cədvəldə yoxdursa", "ok", [
        ("do", "Laboratoriya 9B topologiyası: R1 (192.168.1.0/24) — 10.0.0.0/30 — R2 (192.168.2.0/24)."),
        ("cmd", "R1# show ip route"), ("look", "Yalnız C və L sətirləri var — R1 192.168.2.0/24 haqqında heç nə bilmir."),
        ("cmd", "PC (LAN 1) > ping 192.168.2.10"),
    ], "Ping uğursuzdur (R1 \"Destination host unreachable\" qaytarır) — uzaq şəbəkə cədvəldə yoxdur.")],
)

STATIC = L(
    "static-route", "Static route: ip route, default və floating route",
    "ip route <hədəf şəbəkə> <mask> <next-hop>. Hər iki istiqamət lazımdır. Default: ip route 0.0.0.0 0.0.0.0 <next-hop>. Floating static — AD-si artırılmış ehtiyat marşrut, əsas marşrut itəndə cədvələ düşür.",
    [
        S("Sintaksis və variantlar",
          "• Next-hop IP: ip route 192.168.2.0 255.255.255.0 10.0.0.2 — Ethernet-də tövsiyə olunan. Next-hop birbaşa qoşulu şəbəkədə olmalıdır.\n"
          "• Exit interface: ip route 192.168.2.0 255.255.255.0 Serial0/0/0 — point-to-point serial üçün uyğun; Ethernet-də ARP problemlərinə görə tövsiyə olunmur.\n"
          "• Default route: ip route 0.0.0.0 0.0.0.0 203.0.113.1 — \"bilmədiyin hər şeyi bura göndər\" (internetə çıxış, stub şəbəkə).\n"
          "• Floating static: ip route 192.168.50.0 255.255.255.0 10.0.0.6 200 — AD 200 OSPF-dən (110) böyükdür; OSPF marşrutu olduqca gizlidir, əsas link düşəndə avtomatik cədvələ girir.\n"
          "• Host route: ip route 192.168.20.40 255.255.255.255 ... — tək host üçün /32.",
          "Static route sürücüyə yazılı yol təsviridir: \"o şəhərə bu körpüdən get\". (V1 bənzətməsi.)",
          "R1(config)# ip route 192.168.40.0 255.255.255.0 10.0.0.2",
          code="R1(config)# ip route 192.168.2.0 255.255.255.0 10.0.0.2\nR2(config)# ip route 192.168.1.0 255.255.255.0 10.0.0.1      ! qayıdış\nR1(config)# ip route 0.0.0.0 0.0.0.0 198.51.100.1\nR1(config)# ip route 192.168.50.0 255.255.255.0 10.0.0.6 200  ! floating\nR1# show ip route static\nR1# show running-config | include ip route"),
        S("İki istiqamət qaydası",
          "PC-A → R1 → R2 → PC-B: R1-də 192.168.2.0 marşrutu varsa, Echo Request çatır. Cavab üçün R2-də də 192.168.1.0 marşrutu lazımdır — yoxdursa, Reply atılır və PC-A \"Request timed out\" görür.\n"
          "Fərqləndirin: \"Destination host unreachable from 192.168.1.1\" — gedən router-də marşrut yoxdur; \"Request timed out\" — paket gedir, cavab qayıtmır (qayıdış marşrutu, firewall və ya hədəf host).",
          note="Bulud VPC route table-ları mahiyyətcə static route-lardır: 0.0.0.0/0 → Internet Gateway, 10.0.0.0/8 → VPN gateway.", kind="tip"),
    ],
    [
        Q("q1", "Default route necə yazılır?", ["ip route 0.0.0.0 0.0.0.0 <next-hop>", "ip default 0.0.0.0", "route add default", "ip route 255.255.255.255 0.0.0.0"], 0, "0.0.0.0/0 — \"qalan bütün şəbəkələr\". (V1 sualı.)"),
        Q("q2", "R1-də ip route 192.168.2.0 255.255.255.0 10.0.0.2 var, R2-də heç bir static marşrut yoxdur. PC1 → PC2 ping?", ["Uğurlu", "Request timed out — paket çatır, cavab qayıtmır", "Destination host unreachable R1-dən", "Kabel xətası"], 1, "Marşrutlar hər iki istiqamətdə lazımdır."),
        Q("q3", "Floating static route-un AD-si niyə 200 yazılır?", ["Daha sürətli olsun", "OSPF (110) marşrutu olduqca cədvələ düşməsin, yalnız ehtiyat olsun", "Default route olsun", "Yalnız IPv6 üçün"], 1, "Böyük AD = aşağı prioritet."),
    ],
    [PT("t9-f", "Bir tərəfli və iki tərəfli static route", "ok", [
        ("cmd", "R1(config)# ip route 192.168.2.0 255.255.255.0 10.0.0.2"), ("cmd", "PC (LAN 1) > ping 192.168.2.10"),
        ("look", "Hələ də uğursuz — amma indi səbəb R2-dədir (cavab geri qayıda bilmir)."),
        ("cmd", "R2(config)# ip route 192.168.1.0 255.255.255.0 10.0.0.1"), ("cmd", "PC (LAN 1) > tracert 192.168.2.10"),
    ], "Ping uğurlu. tracert: 192.168.1.1 → 10.0.0.2 → 192.168.2.10. show ip route-da S ... [1/0] via ....")],
)

LAB9B = L(
    "lab9b", "Laboratoriya 9B: iki router arasında static routing",
    "R1, R2 (2911), SW1, SW2, 2 PC. R1 G0/1 ↔ R2 G0/1 Cross-Over, transit 10.0.0.0/30. Hər router-də qarşı LAN üçün static marşrut. PC1 → PC2 TTL=126, tracert 3 hop.",
    [
        S("Kabellər və IP planı",
          "PC1 → SW1 → R1 G0/0, R2 G0/0 → SW2 → PC2 — Straight-Through. R1 G0/1 ↔ R2 G0/1 — Cross-Over (router↔router eyni qrupdur).\n"
          "/30 transit şəbəkəsi: 10.0.0.0 — network, 10.0.0.1–10.0.0.2 — iki host, 10.0.0.3 — broadcast. Point-to-point link üçün ideal (6-cı modul).",
          table=[["Cihaz / Interfeys", "IP", "Mask", "Gateway"], ["R1 G0/0 (LAN 1)", "192.168.1.1", "255.255.255.0", "—"], ["R1 G0/1 (transit)", "10.0.0.1", "255.255.255.252", "—"],
                 ["R2 G0/1 (transit)", "10.0.0.2", "255.255.255.252", "—"], ["R2 G0/0 (LAN 2)", "192.168.2.1", "255.255.255.0", "—"], ["PC1", "192.168.1.10", "255.255.255.0", "192.168.1.1"], ["PC2", "192.168.2.10", "255.255.255.0", "192.168.2.1"]]),
        S("8. Konfiqurasiya",
          "Serial alternativ (köhnə WAN linki): router-ləri söndürüb HWIC-2T modulu taxın, Serial DCE kabel ilə S0/1/0 ↔ S0/1/0 qoşun (saat işarəli uc DCE-dir). DCE tərəfdə clock rate 64000; DTE tərəfdə yazılmır. do show controllers serial 0/1/0 DCE/DTE göstərir.",
          code="! R1\ninterface g0/0\n ip address 192.168.1.1 255.255.255.0\n no shutdown\ninterface g0/1\n ip address 10.0.0.1 255.255.255.252\n no shutdown\nexit\nip route 192.168.2.0 255.255.255.0 10.0.0.2\n\n"
               "! R2\ninterface g0/0\n ip address 192.168.2.1 255.255.255.0\n no shutdown\ninterface g0/1\n ip address 10.0.0.2 255.255.255.252\n no shutdown\nexit\nip route 192.168.1.0 255.255.255.0 10.0.0.1   ! qayıdış — bu olmasa cavablar qayıtmır!"),
        S("9. Yoxlama və \"Bunu özün gör\"",
          "R1: show ip route → C 192.168.1.0/24, C 10.0.0.0/30, S 192.168.2.0/24 [1/0] via 10.0.0.2; show ip route static; ping 10.0.0.2; ping 192.168.2.10 source 192.168.1.1 (qayıdış yolunu yoxlayır); traceroute.\n"
          "Simulation (ICMP): hər seqmentdə MAC-lar dəyişir, IP-lər dəyişmir, TTL hər router-də 1 azalır.",
          table=[["Seqment", "MAC-lar", "TTL"], ["PC1 → R1", "SRC PC1, DEST R1 G0/0", "128"], ["R1 → R2", "SRC R1 G0/1, DEST R2 G0/1", "127"], ["R2 → PC2", "SRC R2 G0/0, DEST PC2", "126"]],
          code="PC1> ping 192.168.2.10\nReply from 192.168.2.10: bytes=32 time<1ms TTL=126\nPC1> tracert 192.168.2.10\n  1  192.168.1.1\n  2  10.0.0.2\n  3  192.168.2.10"),
    ],
    [
        Q("q1", "/30 şəbəkədə neçə istifadə edilə bilən host var?", ["1", "2", "4", "6"], 1, "4 ünvan − network − broadcast = 2."),
        Q("q2", "PC1-in ping cavabında TTL=126 nəyi göstərir?", ["Bir router keçib", "İki router keçib (128−2)", "Paket itib", "Linux host"], 1, "Windows default TTL 128."),
        Q("q3", "Serial linkdə clock rate harada yazılır?", ["DTE tərəfdə", "DCE tərəfdə", "Hər ikisində", "Heç birində"], 1, "DCE saat siqnalını verir."),
    ],
    [PT("t16-lab", "Laboratoriya 9B-ni tam qur", "ok", [
        ("do", "2 × 2911, 2 × 2960, 2 PC; R1 G0/1 ↔ R2 G0/1 Cross-Over; IP planı."),
        ("cmd", "R1: ip route 192.168.2.0 255.255.255.0 10.0.0.2"), ("cmd", "R2: ip route 192.168.1.0 255.255.255.0 10.0.0.1"),
        ("cmd", "R1# show ip route · show ip route static · ping 192.168.2.10 source 192.168.1.1"),
        ("sim", "Simulation (ICMP): R1 və R2-də Inbound/Outbound PDU-larda MAC və TTL dəyişikliyi."),
        ("do", "Əlavə: R3 əlavə edin (R2 G0/2 ↔ R3 G0/1, 10.0.0.4/30, R3 LAN 192.168.3.0/24) və lazımi marşrutları yazın (R3-də default kifayətdir)."),
    ], "R1 və R2 show ip route-da S qeydləri; PC1 → PC2 TTL=126; tracert 3 hop.")],
)

DYNAMIC = L(
    "dynamic-rip", "Static və dynamic routing, RIP v2",
    "Static — sadə, resurssuz, proqnozlaşdırıla bilən, amma link düşəndə özü düzəlmir. Dynamic (RIP, OSPF) — router-lər marşrutları özləri öyrənir və alternativ yola keçir. RIP v2: distance-vector, metric = hop (maks. 15), 30 s yeniləmə, multicast 224.0.0.9.",
    [
        S("Müqayisə",
          "Kiçik şəbəkədə belə internetə çıxış üçün default static route tipikdir; 2–3 router və bir yol varsa — static; çoxlu router, ehtiyat yollar və dəyişən topologiya — OSPF.",
          table=[["", "Static", "Dynamic (RIP, OSPF, EIGRP, BGP)"], ["Konfiqurasiya", "Hər marşrut əl ilə", "Router-lər bir-birindən öyrənir"], ["Dəyişikliyə uyğunlaşma", "Yoxdur", "Avtomatik (konvergensiya)"],
                 ["Resurs", "CPU/bant yox", "Protokol mesajları, CPU"], ["Təhlükəsizlik", "Proqnozlaşdırıla bilən", "Autentifikasiya olmasa saxta marşrut riski"], ["Uyğun", "Kiçik, stub, default", "Orta/böyük, ehtiyat yollu"]]),
        S("RIP v2",
          "router rip → version 2 (subnet mask daşıyır, classless) → no auto-summary → network 192.168.1.0 → network 10.0.0.0. Nəticə: R 192.168.2.0/24 [120/1] via 10.0.0.2. Əvvəlcə static-i silin (AD 1 RIP-in 120-sindən üstündür). RIP bu gün əsasən tədris və köhnə sistemlərdədir: yavaş konvergensiya, 15 hop limiti.",
          code="R1(config)# no ip route 192.168.2.0 255.255.255.0 10.0.0.2\nR1(config)# router rip\nR1(config-router)# version 2\nR1(config-router)# no auto-summary\nR1(config-router)# network 192.168.1.0\nR1(config-router)# network 10.0.0.0"),
    ],
    [
        Q("q1", "RIP-in metric-i nədir?", ["Bant genişliyi", "Hop sayı", "Gecikmə", "Cost"], 1, "Maks. 15; 16 = əlçatmaz."),
        Q("q2", "R 192.168.3.0/24 [120/2] — nə deməkdir?", ["Static, 2 hop", "RIP, AD 120, 2 hop", "OSPF, cost 2", "Connected"], 1, "R — RIP, 120 — AD, 2 — hop."),
    ],
    [PT("t9-g", "Static route-ları RIP v2 ilə əvəz et", "ok", [
        ("cmd", "R1(config)# no ip route 192.168.2.0 255.255.255.0 10.0.0.2"), ("cmd", "R1(config)# router rip"), ("cmd", "R1(config-router)# version 2"),
        ("cmd", "R1(config-router)# network 192.168.1.0"), ("cmd", "R1(config-router)# network 10.0.0.0"), ("cmd", "R1(config-router)# no auto-summary"),
        ("do", "R2-də də static-i silin və RIP yazın (network 192.168.2.0, network 10.0.0.0)."), ("cmd", "R1# show ip route"),
    ], "R 192.168.2.0/24 [120/1] via 10.0.0.2 görünür, ping yenə işləyir. Simulation-da RIP filtri ilə update-ləri görə bilərsiniz.")],
)

OSPF = L(
    "ospf", "OSPF: link-state, qonşuluq, cost və area 0",
    "OSPF — korporativ standart link-state protokol: Hello (10 s) ilə qonşu tapır, LSA-larla topologiyanı paylaşır, Dijkstra (SPF) ilə ən ucuz yolu hesablayır. Metric = cost (10^8 / bant genişliyi), AD 110, multicast 224.0.0.5/224.0.0.6.",
    [
        S("Necə işləyir?",
          "1) Hello paketləri (224.0.0.5, hər 10 s; dead interval 40 s) — qonşular hello/dead timer, area, subnet, autentifikasiya parametrlərində razılaşmalıdır.\n"
          "2) Qonşuluq vəziyyətləri: Down → Init → 2-Way → ExStart → Exchange → Loading → Full. show ip ospf neighbor-da FULL — LSDB sinxronlaşıb.\n"
          "3) Ethernet-də DR/BDR seçilir (ən yüksək prioritet, sonra ən yüksək router-id) — LSA-lar DR-ə (224.0.0.6) göndərilir. Point-to-point/serial-da DR yoxdur (FULL/ -).\n"
          "4) Hər router eyni LSDB-dən SPF hesablayır. Cost = reference bandwidth (default 100 Mbit/s) / interfeys bant genişliyi: FastEthernet 1, Gigabit də 1 (auto-cost reference-bandwidth artırılmalıdır), Serial T1 (1544 kbit) 64.\n"
          "5) Area 0 — backbone; digər area-lar ona qoşulur. Router-id — əl ilə (router-id 1.1.1.1), yoxsa ən yüksək loopback, sonra ən yüksək aktiv interfeys IP-si.",
          "RIP — qonşudan \"Gəncə 3 dayanacaq uzaqdadır\" eşidib inanmaqdır; OSPF — hər router-in əlində bütün şəhərin xəritəsi var və hər biri ən qısa yolu özü hesablayır.",
          code="R1(config)# router ospf 1\nR1(config-router)# router-id 1.1.1.1\nR1(config-router)# network 192.168.10.0 0.0.0.255 area 0   ! wildcard mask\nR1(config-router)# network 10.0.0.0 0.0.0.3 area 0\nR1(config-router)# passive-interface GigabitEthernet0/0.10  ! istifadəçi seqmentinə Hello göndərmə\n"
               "R1# show ip ospf neighbor\nR1# show ip protocols\nR1# show ip route ospf"),
        S("Təhlükəsizlik: passive-interface və autentifikasiya",
          "Router istifadəçi/qonaq seqmentinə Hello göndərirsə, həmin seqmentdə OSPF danışan istənilən cihaz (virtual maşında quraşdırılmış FRR/Quagga) qonşu olub saxta marşrut elan edə bilər — trafiki özünə yönəldir (MITM) və ya qara dəliyə salır.\n"
          "Müdafiə: istifadəçi seqmentlərinə baxan bütün interfeyslərdə passive-interface (və ya passive-interface default + yalnız transit linklərdə no passive-interface); OSPF autentifikasiyası (ip ospf authentication message-digest + ip ospf message-digest-key 1 md5 ..., müasir IOS-da HMAC-SHA key chain); gözlənilməz qonşu və marşrut dəyişikliklərinin monitorinqi (%OSPF-5-ADJCHG).",
          note="Lab R1-də GUEST subinterfeysi (Gi0/0.30) passive deyil. show ip ospf neighbor-da gözlənilməz qonşu, show ip route-da maaş serveri üçün /32 görəcəksiniz və passive-interface ilə düzəldəcəksiniz.", kind="soc"),
    ],
    [
        Q("q1", "OSPF-in AD-si neçədir?", ["1", "90", "110", "120"], 2, "Connected 0, Static 1, EIGRP 90, OSPF 110, RIP 120."),
        Q("q2", "Hello paketləri hansı multicast ünvana göndərilir?", ["224.0.0.9", "224.0.0.5", "255.255.255.255", "224.0.0.10"], 1, "224.0.0.5 — bütün OSPF router-ləri; 224.0.0.6 — DR/BDR; 224.0.0.9 — RIP v2."),
        Q("q3", "show ip ospf neighbor-da qonşunun FULL olması nəyi göstərir?", ["Qonşu down-dur", "LSDB tam sinxronlaşıb", "Hello timer uyğunsuzdur", "DR seçilməyib"], 1, "FULL — qonşuluq tam qurulub."),
        Q("q4", "Qonaq VLAN-ına baxan interfeysdə OSPF üçün nə edilməlidir?", ["Cost-u artırmaq", "passive-interface", "area 1-ə keçirmək", "Heç nə"], 1, "Passive interfeys şəbəkəni elan edir, amma Hello göndərmir və qonşu qəbul etmir."),
    ],
    [PT("t9-h", "OSPF qur və qonşuluğu yoxla", "ok", [
        ("do", "Laboratoriya 9B-də static və RIP-i silin."),
        ("cmd", "R1(config)# router ospf 1"), ("cmd", "R1(config-router)# router-id 1.1.1.1"), ("cmd", "R1(config-router)# network 192.168.1.0 0.0.0.255 area 0"),
        ("cmd", "R1(config-router)# network 10.0.0.0 0.0.0.3 area 0"), ("cmd", "R1(config-router)# passive-interface g0/0"),
        ("do", "R2-də analoji (router-id 2.2.2.2, network 192.168.2.0 0.0.0.255 area 0, 10.0.0.0 0.0.0.3 area 0)."),
        ("cmd", "R1# show ip ospf neighbor · show ip route ospf · show ip protocols"),
        ("sim", "Simulation → OSPF filtri: Hello paketlərinin 224.0.0.5-ə getdiyini və G0/0-dan (passive) getmədiyini görün."),
    ], "show ip ospf neighbor: 2.2.2.2 FULL; O 192.168.2.0/24 [110/2] via 10.0.0.2.")],
)

TROUBLE = L(
    "troubleshooting", "Routing troubleshooting və Break/Fix #9B",
    "\"Destination host unreachable from <router>\" — həmin router-də marşrut yoxdur. \"Request timed out\" — paket gedir, qayıdış marşrutu yoxdur və ya səhvdir. Simulation-da paketin itdiyi cihazın cədvəlinə baxın.",
    [
        S("Problem: \"Request timed out\" (Destination unreachable deyil)",
          "Simptom: PC1 → 192.168.2.10 Request timed out; R1-də marşrut var.\nSəbəblər: R2-də qayıdış marşrutu yoxdur və ya next-hop/şəbəkə səhvdir; PC2-də gateway yoxdur; R2 G0/0 down.\n"
          "Yoxlama: R2 show ip route (S 192.168.1.0?), ping 192.168.1.10 source 192.168.2.1, PC2 ipconfig, Simulation-da Echo Reply-ın harada itdiyi.\nDigər tez-tez səhvlər: next-hop birbaşa qoşulu deyil; mask səhvdir; interfeys down-dur (static route cədvələ düşmür); /30 maskanı 255.255.255.0 ilə qarışdırmaq; next-hop olaraq uzaq router-in uzaq interfeysini yazmaq."),
        S("Mini Break/Fix #9B: \"Paket gedir, cavab qayıtmır\"",
          "Laboratoriya 9B qurulub, \"miras\" marşrutlar: R1 — ip route 192.168.2.0 255.255.255.0 10.0.0.2; R2 — ip route 192.168.10.0 255.255.255.0 10.0.0.1.\n"
          "Simptom: PC1 → ping 192.168.2.10 → Request timed out. R1-dən ping 10.0.0.2 ✅.\n"
          "Araşdırma: 1) \"Timed out\" və \"unreachable\" fərqi nəyi göstərir? 2) Echo Request PC2-yə çatırmı, Reply harada itir? 3) Reply-ın itdiyi router-in cədvəlində 192.168.1.10 üçün qeyd varmı? 4) Marşrut sətrindəki hədəf şəbəkəni LAN 1-in həqiqi ünvanı ilə rəqəm-rəqəm müqayisə edin.",
          code="show ip route\nshow ip route static\nshow running-config | include ip route\nping 192.168.1.10 source 192.168.2.1",
          note="Düzgün əmri laboratoriyada özünüz yazacaqsınız.", kind="pt"),
        S("OSPF qonşuluğu qurulmur",
          "Yoxlayın: hər iki tərəfdə eyni area, subnet/mask, hello/dead timer-lər, autentifikasiya; interfeys passive deyil; network əmri interfeysi əhatə edir (wildcard!); unikal router-id; MTU uyğunluğu (ExStart-da ilişir). show ip ospf interface brief, show ip protocols, debug ip ospf adj (yalnız lab)."),
    ],
    [
        Q("q1", "\"Destination host unreachable from 192.168.1.1\" — problem haradadır?", ["Qayıdış yolunda", "R1-də (192.168.1.1) hədəfə marşrut yoxdur", "PC2-də", "DNS-də"], 1, "Mesajı göndərən router marşrut tapmayıb."),
        Q("q2", "Static route yazıldı, amma show ip route-da görünmür. Ən ehtimallı səbəb?", ["AD çox kiçikdir", "Next-hop-a aparan interfeys down-dur və ya next-hop qoşulu şəbəkədə deyil", "DNS işləmir", "VLAN səhvdir"], 1, "Rekursiv lookup alınmırsa, marşrut quraşdırılmır."),
        Q("q3", "OSPF qonşuluğu ExStart-da ilişib qalır. Tipik səbəb?", ["MTU uyğunsuzluğu", "Səhv DNS", "Default route yoxdur", "VLAN 1"], 0, "DBD paketləri MTU uyğunsuzluğunda qəbul edilmir."),
    ],
    [PT("t9-fix", "Break/Fix #9B: səhv qayıdış marşrutu", "ok", [
        ("do", "Laboratoriya 9B-ni qurun; R2-də ip route 192.168.10.0 255.255.255.0 10.0.0.1 (səhv) yazın."),
        ("cmd", "PC1 > ping 192.168.2.10"), ("look", "Request timed out; R1-dən ping 10.0.0.2 ✅."),
        ("sim", "Simulation: Reply R2-də itir."), ("cmd", "R2# show ip route static"),
        ("do", "Səhv marşrutu no ip route … ilə silin, düzgününü yazın."), ("check", "PC1 → ping 192.168.2.10 → TTL=126; tracert 3 hop."),
    ], "R2 show ip route: S 192.168.1.0/24 [1/0] via 10.0.0.1.")],
)

REAL = L(
    "real-life", "Real həyatda routing: filial, provayder, bulud",
    "Filiallarda provayderə default static route; korporativ şəbəkə daxilində OSPF; provayderlər və internet arasında BGP. Static marşrutlar ehtiyat (floating) və stub şəbəkələr üçün. Bulud route table-ları static məntiqlə işləyir.",
    [
        S("Tipik dizayn",
          "• Qərargah: core L3 switch-lər OSPF area 0; filiallar MPLS/SD-WAN və ya IPsec VPN üzərindən; internet çıxışı firewall-da default route ilə.\n"
          "• Filial: əsas link (OSPF) + ehtiyat LTE/ikinci provayder (floating static, AD 200) — lab R1-də də belədir: Serial0/0/1 əsas, Serial0/1/0 ehtiyat.\n"
          "• İnternet: BGP — autonom sistemlər (AS) prefiks elan edir; RPKI (ROA) prefiksin kimə məxsus olduğunu kriptoqrafik təsdiqləyir.\n"
          "• Bulud: VPC route table — 0.0.0.0/0 → Internet/NAT Gateway, korporativ şəbəkə → VPN/Direct Connect.",
          code="R1# show ip route\nGateway of last resort is 198.51.100.1 to network 0.0.0.0\nS*       0.0.0.0/0 [1/0] via 198.51.100.1\nO        192.168.50.0/24 [110/65] via 10.0.0.2, 00:14:32, Serial0/0/1\n! ip route 192.168.50.0 255.255.255.0 10.0.0.6 200  — konfiqurasiyada var, cədvəldə yox (floating)"),
        S("SOC üçün",
          "Routing table snapshot-larının müqayisəsi, konfiqurasiya dəyişikliklərinin (AAA accounting, %SYS-5-CONFIG_I) və qonşuluq dəyişikliklərinin (%OSPF-5-ADJCHG, %BGP-5-ADJCHANGE) SIEM-də izlənməsi. tracert yolunun qəfil dəyişməsi və ya daxili server üçün əlavə hop — qırmızı bayraq.",
          note="Lab R1-də ehtiyat linkin işləməsini özünüz yoxlayın: interface s0/0/1 → shutdown → show ip route 192.168.50.10 — marşrut [200/0] via 10.0.0.6-ya keçir.", kind="pt"),
    ],
    [
        Q("q1", "Provayderlər arasında hansı routing protokolu istifadə olunur?", ["RIP", "OSPF", "BGP", "EIGRP"], 2, "BGP — internetin routing protokolu."),
        Q("q2", "Filialın əsas linki düşəndə ehtiyat linkə avtomatik keçid üçün sadə üsul?", ["İkinci default route AD 1 ilə", "Floating static route (AD > dinamik protokolun AD-si)", "VLAN", "NAT"], 1, "AD 200 — yalnız əsas marşrut itəndə."),
    ],
)

SOCVIEW = L(
    "soc-view", "SOC baxışı: route hijacking və saxta marşrut inyeksiyası",
    "İnternetdə — BGP hijacking (daha spesifik prefiks elan edilir). Daxildə — autentifikasiyasız OSPF/RIP-ə qoşulub saxta marşrut göndərmək və ya zəif idarəetmə ilə router-ə static marşrut əlavə etmək. Nəticə: MITM və ya qara dəlik.",
    [
        S("Necə işləyir?",
          "• BGP hijacking: bir AS başqasına məxsus prefiksi səhvən və ya qəsdən elan edir; daha spesifik prefiks (/24 vs /22) longest prefix match sayəsində qalib gəlir — trafik onun şəbəkəsinə yönəlir.\n"
          "• Daxili şəbəkə: autentifikasiyasız OSPF/RIP danışan seqmentə qoşulan hücumçu saxta marşrut göndərir (0.0.0.0/0 və ya server üçün /32) — trafik onun üzərindən keçir.\n"
          "• Router-ə icazəsiz giriş (zəif parol, Telnet, default hesab — 18-ci modul) ilə static marşrut əlavə etmək eyni nəticəni verir.\n"
          "Əlamətlər: cədvəldə gözlənilməz marşrut və ya next-hop dəyişikliyi; tracert yolunun qəfil dəyişməsi; gecikmənin artması; istifadəçi VLAN-ından OSPF Hello/RIP update; BGP monitorinq servislərində prefiksinizin yad AS tərəfindən elanı.",
          "Kimsə yol lövhəsini çevirib bütün maşınları öz həyətindən keçirir."),
        S("Loglar və müdafiə",
          "SOC baxır: %OSPF-5-ADJCHG (yeni qonşu — kim, hansı interfeysdə), %SYS-5-CONFIG_I (kim, haradan), AAA/TACACS+ əmr logları (ip route ... kim yazdı), routing table snapshot müqayisəsi, BGP monitorinq alertləri, NetFlow-da trafikin yeni yola keçməsi.\n"
          "Müdafiə: OSPF/RIP/EIGRP autentifikasiyası, istifadəçi şəbəkələrinə baxan interfeyslərdə passive-interface, BGP-də RPKI (ROV), prefiks filtrləri, max-prefix; router idarəetməsi yalnız SSH + AAA + management şəbəkəsi; konfiqurasiya monitorinqi və backup.\n"
          "IR: 1) saxta marşrutu və mənbəyini (qonşu IP, interfeys, MAC → istifadəçi) müəyyən edin; 2) marşrutu silin / qonşuluğu bağlayın, mənbə portu təcrid edin; 3) konfiqurasiyanı son etibarlı backup ilə müqayisə edin; 4) təsir dövründə yönləndirilmiş trafiki (hansı serverlər, hansı məlumat) qiymətləndirin, şifrəsiz protokollarla gedən etimadnamələri sıfırlayın; 5) BGP hadisəsində provayder/qonşu AS ilə əlaqə, ROA qeydləri.",
          code="*Dec 15 02:13:05.226: %OSPF-5-ADJCHG: Process 1, Nbr 192.168.30.66 on GigabitEthernet0/0.30 from LOADING to FULL, Loading Done\nR1# show ip route ospf\nO        192.168.20.40/32 [110/2] via 192.168.30.66, 00:14:32, GigabitEthernet0/0.30",
          note="Konfiqurasiya səhvlərinin çoxu \"əlaqəni kəsir\" və tez aşkarlanır. Daha təhlükəlisi \"trafikin yolunu dəyişən\" hadisələrdir — istifadəçi heç nə hiss etmir.", kind="soc"),
    ],
    [
        Q("q1", "Hücumçu 192.168.20.40/32 elan edir, router-də C 192.168.20.0/24 var. .40-a gedən trafik hara gedir?", ["Birbaşa serverə — connected AD 0", "Hücumçuya — /32 daha uzun prefiksdir", "Heç yerə", "Hər ikisinə"], 1, "Longest prefix match AD-dən əvvəl gəlir."),
        Q("q2", "Daxili OSPF inyeksiyasına qarşı iki əsas tədbir?", ["DNS və DHCP", "passive-interface və OSPF autentifikasiyası", "VLAN 1 və trunk", "NAT və PAT"], 1, "Hello göndərmə və tanımadığın qonşunu qəbul etmə."),
        Q("q3", "BGP hijacking-ə qarşı internet miqyasında texnologiya?", ["WPA3", "RPKI (Route Origin Validation)", "DHCP snooping", "STP"], 1, "ROA prefiksin sahibini təsdiqləyir."),
    ],
)

LESSONS = (TABLE, STATIC, LAB9B, DYNAMIC, OSPF, TROUBLE, REAL, SOCVIEW)

FAQ = (
    ("Static route yazdım, amma ping yenə alınmır. Niyə?", "Ən çox səbəb: qayıdış marşrutu yoxdur (digər router-də). Digərləri: next-hop IP səhvdir (birbaşa qoşulu şəbəkədə olmalıdır), mask səhvdir, interfeys down-dur (static route cədvələ düşmür), PC-də gateway yazılmayıb. show ip route-da S qeydini yoxlayın."),
    ("Static yoxsa dynamic routing?", "2–3 router və bir yol varsa — static sadə və təhlükəsizdir. Çoxlu router, ehtiyat yollar və tez-tez dəyişən topologiya varsa — OSPF. İnternetə çıxış üçün default static route tipikdir."),
    ("Longest prefix match və AD — hansı əvvəl?", "Əvvəlcə ən uzun uyğun prefiks seçilir. AD yalnız eyni prefiks (eyni şəbəkə və mask) bir neçə mənbədən gəldikdə hansının cədvələ düşəcəyini həll edir."),
    ("Floating static niyə show ip route-da görünmür?", "Çünki eyni prefiks üçün daha kiçik AD-li marşrut (məs. OSPF 110) var. Konfiqurasiyada (show running-config | include ip route) görünür; əsas marşrut itəndə cədvələ düşür."),
    ("OSPF-də wildcard mask necə hesablanır?", "255.255.255.255 − subnet mask: /24 → 0.0.0.255, /30 → 0.0.0.3. network 10.0.0.0 0.0.0.3 area 0 — 10.0.0.0/30-dakı interfeysləri OSPF-ə qoşur."),
    ("Gigabit və 10 Gigabit interfeyslərin OSPF cost-u niyə eynidir?", "Default reference bandwidth 100 Mbit/s-dir; 100 Mbit/s-dən sürətli hər şey cost 1 alır. Bütün router-lərdə auto-cost reference-bandwidth 10000 (və ya daha böyük) yazılır."),
    ("Router-id niyə vacibdir?", "OSPF qonşuluğu və LSA-lar router-id ilə tanınır; iki router-in eyni router-id-si qonşuluğu və SPF-i pozur. Proqnozlaşdırıla bilən olsun deyə router-id əl ilə yazılır."),
    ("Ən çox edilən səhvlər hansılardır?", "Static marşrutu yalnız bir istiqamətdə yazmaq; next-hop olaraq uzaq router-in uzaq interfeysini yazmaq; /30 maskanı 255.255.255.0 ilə qarışdırmaq; PC-lərdə gateway-i unutmaq; OSPF-də wildcard əvəzinə subnet mask yazmaq; istifadəçi seqmentlərində passive-interface unutmaq."),
)

CAPTURE = (
    P(1, "0.000", "10.0.0.2", "224.0.0.5", "OSPF", 94, "Hello Packet — Router ID 2.2.2.2, Area 0.0.0.0",
      ("IPv4", ("Source: 10.0.0.2", "Destination: 224.0.0.5", "TTL: 1", "Protocol: OSPF IGP (89)")),
      ("OSPF", ("Version: 2", "Message Type: Hello Packet (1)", "Source OSPF Router: 2.2.2.2", "Area ID: 0.0.0.0 (Backbone)", "Auth Type: Null (0)",
                "Hello Interval [sec]: 10", "Router Dead Interval [sec]: 40", "Active Neighbor: 1.1.1.1"))),
    P(2, "0.004", "10.0.0.1", "224.0.0.5", "OSPF", 94, "Hello Packet — Router ID 1.1.1.1, Area 0.0.0.0",
      ("IPv4", ("Source: 10.0.0.1", "Destination: 224.0.0.5", "TTL: 1")),
      ("OSPF", ("Message Type: Hello Packet (1)", "Source OSPF Router: 1.1.1.1", "Area ID: 0.0.0.0 (Backbone)", "Auth Type: Null (0)", "Hello Interval [sec]: 10", "Router Dead Interval [sec]: 40", "Active Neighbor: 2.2.2.2"))),
    P(3, "41.200", "192.168.30.1", "224.0.0.5", "OSPF", 90, "Hello Packet — Router ID 1.1.1.1 (GUEST VLAN-ına göndərilir)",
      ("802.1Q Virtual LAN", ("ID: 30",)), ("IPv4", ("Source: 192.168.30.1", "Destination: 224.0.0.5")),
      ("OSPF", ("Message Type: Hello Packet (1)", "Source OSPF Router: 1.1.1.1", "Area ID: 0.0.0.0 (Backbone)", "Auth Type: Null (0)"))),
    P(4, "43.010", "192.168.30.66", "224.0.0.5", "OSPF", 94, "Hello Packet — Router ID 192.168.30.66, Area 0.0.0.0",
      ("Ethernet II", ("Source: 02:42:ac:1e:00:42", "Destination: 01:00:5e:00:00:05")), ("802.1Q Virtual LAN", ("ID: 30",)), ("IPv4", ("Source: 192.168.30.66", "Destination: 224.0.0.5")),
      ("OSPF", ("Message Type: Hello Packet (1)", "Source OSPF Router: 192.168.30.66", "Area ID: 0.0.0.0 (Backbone)", "Auth Type: Null (0)", "Router Priority: 255", "Active Neighbor: 1.1.1.1"))),
    P(5, "48.300", "192.168.30.66", "224.0.0.5", "OSPF", 124, "LS Update — Router-LSA 192.168.30.66, stub 192.168.20.40/32 metric 1",
      ("IPv4", ("Source: 192.168.30.66", "Destination: 224.0.0.5")),
      ("OSPF", ("Message Type: LS Update (4)", "Source OSPF Router: 192.168.30.66", "LSA Type: Router-LSA (1)", "Link: Stub network 192.168.20.40 mask 255.255.255.255 metric 1",
                "Link: Transit network 192.168.30.1 (DR 192.168.30.66)"))),
    P(6, "60.002", "192.168.10.25", "192.168.20.40", "TCP", 66, "52210 → 80 [SYN] (R1 bunu 192.168.30.66-ya yönləndirir)",
      ("Ethernet II", ("Destination: 02:42:ac:1e:00:42 (R1-dən sonrakı seqment)",)), ("IPv4", ("Source: 192.168.10.25", "Destination: 192.168.20.40", "TTL: 63")),
      ("TCP", ("Source port: 52210", "Destination port: 80", "Flags: SYN"))),
    P(7, "60.310", "192.168.10.25", "192.168.20.40", "HTTP", 412, "POST /payroll/login HTTP/1.1  (user=f.mammadova&pass=Maas-Lab-2026)",
      ("IPv4", ("Source: 192.168.10.25", "Destination: 192.168.20.40")), ("TCP", ("Source port: 52210", "Destination port: 80")),
      ("HTTP", ("POST /payroll/login HTTP/1.1", "Host: payroll.netlab.local", "Content-Type: application/x-www-form-urlencoded", "Form: user=f.mammadova&pass=Maas-Lab-2026"))),
    P(8, "90.000", "10.0.0.6", "224.0.0.9", "RIPv2", 66, "Response — 192.168.50.0/24 metric 1 (köhnə R2 konfiqurasiyasından qalıb)",
      ("IPv4", ("Source: 10.0.0.6", "Destination: 224.0.0.9")), ("UDP", ("Source port: 520", "Destination port: 520")), ("RIPv2", ("Command: Response (2)", "IP Address: 192.168.50.0, Metric: 1"))),
)

LAB = (
    T("r1", "cli", "R1-də show ip route: Gateway of last resort hansı ünvandır?", "S* 0.0.0.0/0 [1/0] via 198.51.100.1 — provayder (ISP). Bilinməyən bütün hədəflər ora gedir.",
      accept=("198.51.100.1",), hint="Cisco CLI (R1): show ip route"),
    T("r2", "cli", "Filial şəbəkəsi 192.168.50.0/24 cədvəldə hansı [AD/metric] ilə görünür?", "O 192.168.50.0/24 [110/65] via 10.0.0.2 — OSPF (AD 110), cost 65 = Serial 64 + LAN 1.",
      accept=("110/65", "[110/65]"), hint="show ip route ospf"),
    T("r3", "cli", "show running-config | include ip route: 192.168.50.0 üçün static marşrutun AD-si neçədir və niyə cədvəldə görünmür?", "ip route 192.168.50.0 255.255.255.0 10.0.0.6 200 — floating static: AD 200 OSPF-in 110-undan böyükdür, OSPF marşrutu olduqca gizli qalır.",
      options=("AD 1 — xətalıdır", "AD 200 — floating static, OSPF (110) marşrutu olduqca cədvələ düşmür", "AD 110 — OSPF ilə eynidir", "AD 0 — connected"), correct=1),
    T("r4", "cli", "interface s0/0/1 → shutdown edin, sonra show ip route 192.168.50.10. İndi next-hop hansıdır?", "Əsas link düşdü, OSPF marşrutu itdi; floating static cədvələ girdi: Known via \"static\", distance 200, * 10.0.0.6 (Serial0/1/0). Testdən sonra no shutdown.",
      accept=("10.0.0.6",), hint="conf t → int s0/0/1 → shutdown → end → show ip route 192.168.50.10"),
    T("r5", "cli", "show ip ospf neighbor: gözlənilməz qonşunun Neighbor ID-si nədir?", "2.2.2.2 (R2, Serial0/0/1) gözləniləndir. 192.168.30.66 isə GUEST subinterfeysində (Gi0/0.30) FULL/DR — qonaq seqmentində router olmamalıdır.",
      accept=("192.168.30.66",), hint="show ip ospf neighbor"),
    T("r6", "cli", "show ip route 192.168.20.40: maaş serverinə gedən trafik hansı next-hop-a gedir?", "Routing entry for 192.168.20.40/32 — Known via ospf, * 192.168.30.66 via Gi0/0.30. Server R1-ə birbaşa qoşulu olsa da (C 192.168.20.0/24), /32 daha uzun prefiks olduğu üçün qalib gəlir.",
      accept=("192.168.30.66",), hint="show ip route 192.168.20.40"),
    T("r7", "cli", "Niyə /32 marşrut connected /24-dən üstündür?", "Router əvvəlcə ən uzun uyğun prefiksi seçir; AD yalnız eyni prefiks üçün müqayisə olunur.",
      options=("AD 110 connected-in AD 0-ından kiçikdir", "Longest prefix match: /32 /24-dən daha spesifikdir", "OSPF həmişə connected-dən üstündür", "Təsadüfi seçim"), correct=1),
    T("r8", "cli", "traceroute 192.168.20.40: birinci hop hansıdır?", "1 192.168.30.66 → 2 192.168.20.40. Birbaşa qoşulu serverə gedən yolda qonaq host-u — MITM.", accept=("192.168.30.66",), hint="traceroute 192.168.20.40"),
    T("r9", "cli", "router ospf 1 rejimində saxta qonşunu kəsmək üçün hansı əmri yazırsınız? (Sonra show ip route 192.168.20.40 ilə yoxlayın.)",
      "passive-interface gi0/0.30 — interfeys elan olunur, amma Hello göndərmir və qonşu qəbul etmir. Qonşuluq FULL → DOWN olur, /32 itir, server yenidən directly connected.",
      accept=("passive-interface gi0/0.30", "passive-interface gigabitethernet0/0.30", "passive-interface g0/0.30", "passive-interface gigabitethernet 0/0.30"), hint="conf t → router ospf 1 → ..."),
    T("r10", "capture", "OSPF Hello paketləri hansı multicast ünvana göndərilir?", "224.0.0.5 — AllSPFRouters. TTL 1 — Hello yalnız yerli seqmentdə qalır.", accept=("224.0.0.5",), hint="Filtr: ospf"),
    T("r11", "capture", "Paket 5-də saxta router hansı prefiksi elan edir?", "Router-LSA-da Stub network 192.168.20.40/32 metric 1 — maaş serveri üçün host route.", accept=("192.168.20.40/32", "192.168.20.40"), hint="Paket 5 → OSPF → Link"),
    T("r12", "capture", "Paket 7: hijack nəticəsində hansı məlumat ələ keçə bilər?", "Trafik 192.168.30.66-dan keçir və HTTP şifrəsizdir: f.mammadova istifadəçisinin parolu (Maas-Lab-2026) açıq görünür.",
      options=("Heç nə — trafik şifrəlidir", "f.mammadova-nın maaş portalı parolu (HTTP açıq mətn)", "Yalnız IP ünvanları", "DNS sorğuları"), correct=1, hint="Filtr: http"),
    T("r13", "capture", "Paket 1–2: OSPF-də autentifikasiya varmı?", "Auth Type: Null (0) — autentifikasiya yoxdur; ona görə seqmentdə OSPF danışan istənilən cihaz qonşu ola bildi.",
      options=("Bəli, MD5", "Bəli, SHA", "Xeyr — Auth Type: Null", "Bilinmir"), correct=2),
    T("r14", "terminal", "PC-ANALYST-dən tracert 203.0.113.10: ikinci hop (provayder) hansıdır?", "1 192.168.10.1 (R1) → 2 198.51.100.1 (ISP — R1-in default route next-hop-u) → ...", accept=("198.51.100.1",), hint="Terminal: tracert 203.0.113.10"),
    T("r15", "evidence", "\"Satış və IT bir-birini görmür.\" R1-də hansı şəbəkəyə marşrut çatışmır?", "R2 192.168.10.0-a yolu bilir, amma R1 192.168.40.0/24-ü bilmir — paket gedə bilmir. (V1 tapşırığı.)",
      accept=("192.168.40.0", "192.168.40.0/24"),
      evidence="R1# show ip route\nC    192.168.10.0/24 is directly connected, GigabitEthernet0/0\nC    10.0.0.0/30 is directly connected, Serial0/0/0\n\nR2# show ip route\nC    192.168.40.0/24 is directly connected, GigabitEthernet0/0\nC    10.0.0.0/30 is directly connected, Serial0/0/0\nS    192.168.10.0/24 [1/0] via 10.0.0.1"),
    T("r16", "evidence", "R1-də çatışmayan static marşrut əmrini yazın (next-hop R2 = 10.0.0.2).", "ip route 192.168.40.0 255.255.255.0 10.0.0.2 — indi hər iki istiqamətdə marşrut var. (V1 tapşırığı.)",
      accept=("ip route 192.168.40.0 255.255.255.0 10.0.0.2",), evidence="R1 G0/0 192.168.10.1/24, S0/0/0 10.0.0.1/30\nR2 G0/0 192.168.40.1/24, S0/0/0 10.0.0.2/30\nR2-də: S 192.168.10.0/24 [1/0] via 10.0.0.1"),
    T("r17", "evidence", "Break/Fix #9B: R2-də yazılmalı düzgün əmr?", "R2-də marşrut 192.168.10.0/24 üçün yazılıb (rəqəm səhvi). Səhvi no ip route ilə silib düzgününü yazın: ip route 192.168.1.0 255.255.255.0 10.0.0.1.",
      accept=("ip route 192.168.1.0 255.255.255.0 10.0.0.1",),
      evidence="PC1 (192.168.1.10) → ping 192.168.2.10 → Request timed out\nR1# ping 10.0.0.2 → !!!!!\nR1# show ip route static\nS    192.168.2.0/24 [1/0] via 10.0.0.2\nR2# show ip route static\nS    192.168.10.0/24 [1/0] via 10.0.0.1\nSimulation: Echo Request PC2-yə çatır; Echo Reply R2-də atılır."),
)

SOC = Soc(
    "Maaş serverinə gedən trafik qonaq şəbəkəsindən keçir",
    "Səhər 09:20. Maliyyə istifadəçiləri maaş portalının \"bir az yavaş\" açıldığını deyir; eyni vaxtda HR f.mammadova-nın hesabından gecə saatlarında giriş olduğunu bildirir. Router, NetFlow, DHCP və portal loglarına baxın.",
    (
        ("R1 syslog (sintetik)",
         "Dec 15 02:10:03 %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: cisco] [Source: 192.168.30.66] [localport: 23]\nDec 15 02:11:27 %SYS-5-CONFIG_I: Configured from console by cisco on vty1 (192.168.30.66)\n"
         "Dec 15 02:13:05 %OSPF-5-ADJCHG: Process 1, Nbr 192.168.30.66 on GigabitEthernet0/0.30 from LOADING to FULL, Loading Done"),
        ("R1 show ip route 192.168.20.40 (08:55, sintetik)", "Routing entry for 192.168.20.40/32\n  Known via \"ospf 1\", distance 110, metric 2\n  * 192.168.30.66, via GigabitEthernet0/0.30"),
        ("NetFlow (sintetik)",
         "02:15–09:10  192.168.10.0/24 → 192.168.20.40:80  hamısı R1 Gi0/0.30 → 192.168.30.66 → R1 Gi0/1 (hop artımı, RTT 2 ms → 38 ms)\n02:16–09:10  192.168.30.66 → 198.51.100.200:443  14 MB (çıxan, sabit interval)"),
        ("DHCP və portal (sintetik)",
         "DHCPACK 192.168.30.66 → 02:42:ac:1e:00:42 hostname \"lab-vm\" (GUEST SSID)\npayroll.netlab.local access.log: 08:42 f.mammadova login 192.168.10.31 (normal)\n03:05 f.mammadova login 198.51.100.200 (VPN deyil, xarici IP) — maaş cədvəli export.csv endirilib\nPortal HTTP (80) ilə işləyir — TLS yoxdur"),
    ),
    (
        T("q1", "evidence", "Trafiki yönləndirən host hansıdır?", "192.168.30.66 (GUEST VLAN, \"lab-vm\") OSPF qonşusu olub /32 elan edib.", accept=("192.168.30.66",)),
        T("q2", "evidence", "Hansı mexanizm ilə?", "Gi0/0.30 passive olmadığı və OSPF autentifikasiyası olmadığı üçün qonşu olub 192.168.20.40/32 elan etdi — longest prefix match connected /24-ü üstələdi.",
          options=("ARP spoofing", "OSPF saxta marşrut inyeksiyası (/32 host route, longest prefix match)", "DNS spoofing", "DHCP rogue server"), correct=1),
        T("q3", "evidence", "Hücumçu R1-ə ilk necə daxil olub?", "02:10 Telnet (port 23) ilə default cisco hesabı — qonaq VLAN-ından router-in idarəetməsinə çıxış olmamalı idi.",
          options=("SSH açarı ilə", "Telnet ilə default cisco hesabı (qonaq VLAN-ından)", "Konsol kabeli", "SNMP write"), correct=1),
        T("q4", "evidence", "Təsir nədir?", "HTTP açıq mətn olduğu üçün MITM-dən keçən etimadnamələr (f.mammadova) ələ keçdi və 03:05 xarici IP-dən portala daxil olub maaş cədvəlini endirdilər.",
          options=("Yalnız portal yavaşlayıb", "Etimadnamələr MITM ilə ələ keçirilib, xarici IP-dən maaş cədvəli endirilib", "Yalnız router konfiqurasiyası dəyişib", "Təsir yoxdur"), correct=1),
        T("q5", "evidence", "Düzgün ilk addımlar?", "Marşrutu və qonşunu kəs, mənbəni təcrid et, idarəetməni bağla, etimadnamələri sıfırla, sızmanı qiymətləndir, HTTPS-ə keçir.",
          options=("Yalnız 192.168.30.66-nı bloklamaq",
                   "Gi0/0.30-da passive-interface və OSPF autentifikasiyası; 192.168.30.66-nı (MAC 02:42:ac:1e:00:42) şəbəkədən çıxarmaq; cisco hesabını silmək, Telnet-i bağlamaq, VTY access-class; R1 konfiqurasiyasını backup ilə müqayisə; 02:15–09:10 arası portala daxil olan bütün istifadəçilərin parollarını sıfırlamaq; f.mammadova sessiyalarını ləğv edib export-u maliyyə sızması kimi qiymətləndirmək; 198.51.100.200-ü bloklamaq; portalı HTTPS-ə keçirmək; eskalasiya",
                   "R1-i yenidən yükləmək", "Portalı söndürüb gözləmək"), correct=1),
    ),
    "Zaman xəttini, ilkin girişi, marşrut inyeksiyası mexanizmini, təsiri və addımları yazın.",
    "02:10 qonaq Wi-Fi-dakı \"lab-vm\" (192.168.30.66, MAC 02:42:ac:1e:00:42) R1-ə Telnet ilə default cisco hesabı ilə daxil oldu (02:11 konfiqurasiya dəyişikliyi). 02:13 Gi0/0.30 passive olmadığı və OSPF autentifikasiyası olmadığı üçün qonşuluq FULL oldu; host 192.168.20.40/32 elan etdi və longest prefix match sayəsində bütün istifadəçilərin maaş serverinə trafiki ondan keçdi (RTT 2 → 38 ms — \"yavaşlıq\"). "
    "Portal HTTP ilə işlədiyi üçün etimadnamələr açıq mətnlə ələ keçdi və 198.51.100.200-ə ötürüldü; 03:05 həmin IP-dən f.mammadova kimi daxil olub maaş cədvəli endirildi.\n"
    "Addımlar: 1) router ospf 1 → passive-interface gi0/0.30, transit linklərdə OSPF autentifikasiyası; host-u şəbəkədən çıxarmaq; 2) no username cisco, line vty 0 4 → transport input ssh + access-class VTY-MGMT, R1 konfiqurasiyasını son backup ilə müqayisə; "
    "3) 02:15–09:10 arası portala daxil olan bütün istifadəçilərin parollarını sıfırlamaq, sessiyaları ləğv etmək; 4) export-u maliyyə məlumatının sızması kimi qiymətləndirmək, hüquq/HR; 5) 198.51.100.200-ü bloklamaq; 6) portalı TLS-ə keçirmək; 7) eskalasiya.",
    ("Mənbə: 192.168.30.66 (GUEST), saxta OSPF qonşusu", "Mexanizm: /32 host route, longest prefix match", "İlkin giriş: Telnet + default cisco hesabı", "Passive-interface + autentifikasiya, parolları sıfırla, HTTPS, eskalasiya"),
)

MODULE = TrackModule(
    key="routing-ospf", num=16, category="enterprise", title="Static Routing & OSPF", title_az="Static routing və OSPF", icon="🗺️",
    summary="Routing table kodları, AD və metric, longest prefix match, static/default/floating route, Laboratoriya 9B, RIP v2, OSPF qonşuluğu, cost, DR/BDR, passive-interface və autentifikasiya, "
            "routing troubleshooting, Break/Fix #9B, route hijacking və saxta OSPF marşrutunun SOC araşdırması.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=CAPTURE, cli="r1",
    real_tools=(("Cisco CLI", "show ip route  |  show ip route 192.168.20.40", "Marşrutlar, AD/metric və konkret ünvanın marşrutu"), ("Cisco CLI", "show ip ospf neighbor  |  show ip protocols", "OSPF qonşuları və passive interfeyslər"),
                ("Cisco CLI", "show running-config | include ip route", "Yazılmış static marşrutlar (floating daxil)"), ("Windows CMD", "tracert  |  route print", "Yol və host-un öz routing cədvəli"),
                ("Wireshark", "ospf  |  rip", "Hello, LS Update və RIP Response paketləri")),
    soc=SOC, platform=(("Learning: SIEM", "/learning/topics/siem"),),
)

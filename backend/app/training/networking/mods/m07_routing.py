"""Module 7: Router and Default Gateway (from the artifact topic 3: sub-topics 1-5, 12-13, visual flow, lab 3 and 3B,
real life, FAQ, SOC view (Telnet, unauthorized access), troubleshooting, "see it yourself", break/fix and the incident;
plus the v1 routing module and new material). All addresses are private or documentation ranges; logs are synthetic."""
from __future__ import annotations

from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.track import Soc, TrackModule

ROUTER = L(
    "router", "Router nədir?",
    "Router — Layer 3 cihazı: fərqli şəbəkələri birləşdirir, IP ünvanına görə ən yaxşı yolu seçir və broadcast-ı ötürmür.",
    [
        S("Bu nədir və nə üçün yaradılıb?",
          "Router (marşrutlaşdırıcı) — fərqli IP şəbəkələrini birləşdirən və paketləri IP ünvanına əsasən ən uyğun yolla göndərən Layer 3 cihazıdır. "
          "Bir böyük şəbəkə broadcast-lardan boğulur və idarəolunmaz olur. Şəbəkələri kiçik hissələrə bölmək və onları bir-birinə (və internetə) bağlamaq üçün router lazımdır.\n"
          "Hansı problemi həll edir? \"Paket başqa şəbəkəyə necə çatsın?\" sualını. Switch yalnız öz şəbəkəsini tanıyır; router şəbəkələr arası yolu bilir (routing table).\n"
          "Olmasaydı? Hər LAN ada kimi qalardı: ev internetə, universitet binaları bir-birinə, banklar filiallara qoşula bilməzdi. İnternet — milyonlarla router-in şəbəkəsidir.",
          "Router = yol ayrıcındakı dispetçerin xəritəsi, gateway = binanın çıxış qapısı.",
          "Siz binanın içindəsiniz (LAN). Qonşu otağa getmək üçün dəhlizdən keçirsiniz (switch). Başqa şəhərə getmək üçün isə binanın çıxış qapısından (Default Gateway) çıxmalısınız. "
          "Qapının ağzındakı nəqliyyat dispetçeri (router) xəritəyə (routing table) baxır: \"Gəncəyə? — M2 magistralı ilə Yevlaxa qədər, oradan növbəti dispetçerə.\" Dispetçer bütün yolu yox, yalnız növbəti dayanacağı (next hop) bilir."),
        S("Router nə edir?",
          "Router hər interfeysi ayrı IP şəbəkəsinə qoşulan cihazdır. Hər interfeysin öz IP ünvanı və mask-ı olur. Router:\n"
          "• paketin Destination IP-sinə baxır və routing table-da uyğun marşrutu tapır;\n"
          "• paketi uyğun çıxış interfeysindən (exit interface) və ya növbəti router-ə (next hop) göndərir;\n"
          "• hər keçiddə TTL-i 1 azaldır (0 olarsa atır və \"Time Exceeded\" göndərir);\n"
          "• Ethernet başlığını yenidən yazır (yeni Source/Destination MAC);\n"
          "• broadcast-ları ötürmür (hər interfeysi ayrı broadcast domain-dir);\n"
          "• əlavə funksiyalar: NAT, ACL (filtr), DHCP server/relay, VPN, QoS.",
          note="Router interfeysləri default olaraq söndürülüdür (administratively down) — no shutdown yazılmalıdır. Switch portlarında isə default olaraq açıqdır.", kind="warn"),
        S("Packet Tracer modelləri və digər komponentlərlə əlaqə",
          "PT modelləri: 1941 (G0/0, G0/1), 2911 (G0/0, G0/1, G0/2), ISR4321/4331 (G0/0/0, G0/0/1 …).\n"
          "Digər mövzularla əlaqə: router 5–6-cı modullardakı IP/subnet anlayışlarına əsaslanır; switch-in bölmədiyi broadcast domain-i bölür; DHCP (9-cu modul) client-lərə məhz Default Gateway ünvanını verir; "
          "DHCP Relay router üzərində işləyir; Static Routing və OSPF (16-cı modul) və Router-on-a-Stick (15-ci modul) bu mövzunun davamıdır; ev routerindəki NAT (12-ci modul) router funksiyasıdır."),
    ],
    [
        Q("q1", "Router hansı OSI qatında qərar verir?", ["Layer 1", "Layer 2", "Layer 3", "Layer 7"], 2, "Router IP ünvanına (Layer 3) görə marşrut seçir."),
        Q("q2", "Router broadcast-larla nə edir?", ["Bütün interfeyslərə ötürür", "Ötürmür — hər interfeysi ayrı broadcast domain-dir", "Yalnız WAN-a ötürür", "Unicast-a çevirir"], 1, "Router broadcast domain-lərini ayırır."),
        Q("q3", "Yeni quraşdırılmış Cisco router-in interfeysləri default olaraq hansı vəziyyətdədir?", ["up/up", "administratively down", "err-disabled", "notconnect"], 1, "Router portları no shutdown yazılana qədər söndürülüdür."),
    ],
    [PT("t3-a", "İlk router-i yerləşdir və interfeyslərini gör", "ok", [
        ("do", "Network Devices → Routers → 1941 (və ya 2911) qoyun. 2 ədəd 2960 və 2 PC əlavə edin."),
        ("do", "Straight-Through: PC1 → SW1 Fa0/1, SW1 Gig0/1 → R1 Gig0/0, R1 Gig0/1 → SW2 Gig0/1, SW2 Fa0/1 → PC2."),
        ("look", "R1-ə gedən kabellərin uclarında qırmızı üçbucaq var — router portları default olaraq shutdown-dır (bu normaldır)."),
        ("do", "R1 → CLI → \"initial configuration dialog?\" sualına no yazın, Enter."),
        ("cmd", "R1> enable"),
        ("cmd", "R1# show ip interface brief"),
    ], "GigabitEthernet0/0 və 0/1 — Status administratively down, IP unassigned. Növbəti tapşırıqda düzəldəcəyik.")],
)

SW_VS_R = L(
    "switch-vs-router", "Switch və Router fərqi",
    "Switch — MAC ilə, bir şəbəkə daxilində (L2). Router — IP ilə, şəbəkələr arasında (L3). Switch broadcast-ı ötürür, router dayandırır.",
    [
        S("Müqayisə cədvəli",
          "İki cihaz bir-birini əvəz etmir, tamamlayır: switch eyni şəbəkədəki cihazları, router şəbəkələri birləşdirir.",
          "Switch — binanın dəhlizi, router — binalar arasındakı yol qovşağı.",
          "\"Eyni otaqdakı 20 kompüteri birləşdir\" → switch. \"Ofisi internetə və ya başqa filiala birləşdir\" → router. \"Kafedra LAN-ını dekanlıq LAN-ından ayır\" → router (və ya VLAN + L3).",
          table=[["", "Switch", "Router"], ["Layer", "L2", "L3"], ["Ünvan", "MAC", "IP"], ["Cədvəl", "MAC Address Table", "Routing Table"],
                 ["Nəyi birləşdirir?", "Eyni şəbəkədəki cihazları", "Fərqli şəbəkələri"], ["Broadcast", "Ötürür", "Dayandırır"],
                 ["Portların default vəziyyəti", "Açıq", "Söndürülü (shutdown)"], ["Port sayı", "Çox (24/48)", "Az (2–4 LAN/WAN)"],
                 ["Frame/paketi dəyişirmi?", "Xeyr (eyni frame)", "Bəli: yeni L2 başlığı, TTL−1"]]),
        S("Layer 3 switch",
          "Korporativ şəbəkələrdə tez-tez Layer 3 switch istifadə olunur: switch-in port sıxlığı ilə router-in marşrutlaşdırma funksiyasını birləşdirir (VLAN-lar arası routing, SVI interfeysləri). "
          "İnternetə çıxış, NAT və WAN funksiyaları üçün isə adətən ayrıca edge router/firewall qalır. Ətraflı 15-ci modulda (VLAN və Trunk)."),
    ],
    [
        Q("q1", "Hansı cihaz MAC Address Table, hansı Routing Table saxlayır?", ["Hər ikisi Routing Table", "Switch — MAC table, Router — Routing table", "Switch — Routing table, Router — MAC table", "Heç biri"], 1, "Switch L2 (MAC), router L3 (IP şəbəkələri) cədvəli saxlayır."),
        Q("q2", "\"Ofisi başqa filiala birləşdir\" tapşırığı üçün hansı cihaz lazımdır?", ["Hub", "Switch", "Router", "Repeater"], 2, "Fərqli şəbəkələri router birləşdirir."),
    ],
    [PT("t3-b", "Switch və router cədvəllərini müqayisə et", "ok", [
        ("cmd", "SW1# show mac address-table"),
        ("look", "Switch-də MAC ↔ port cədvəli var."),
        ("cmd", "R1# show ip route"),
        ("look", "Router-də şəbəkə ↔ interfeys cədvəli var (hələ boşdur — interfeyslər qalxmayıb)."),
        ("cmd", "R1# show arp"),
    ], "Switch MAC-larla, router isə IP şəbəkələri ilə qərar verir. İkisi fərqli cədvəl saxlayır.")],
)

GATEWAY = L(
    "gateway", "Default Gateway",
    "Default Gateway — PC-nin başqa şəbəkəyə göndərdiyi paketlərin ünvanı: adətən router interfeysinin həmin LAN-dakı IP-si (192.168.1.1).",
    [
        S("Host necə qərar verir? (AND əməliyyatı)",
          "Host paket göndərməzdən əvvəl:\n"
          "• öz IP AND öz mask = öz şəbəkəm;\n"
          "• hədəf IP AND öz mask = hədəfin şəbəkəsi (mənim baxışımla);\n"
          "• eynidirsə → hədəf lokaldır → hədəfin MAC-ını ARP ilə tap, birbaşa göndər;\n"
          "• fərqlidirsə → hədəf uzaqdadır → Default Gateway-in MAC-ını ARP ilə tap, paketi gateway-ə ver.\n"
          "Default Gateway mütləq host ilə eyni subnet-də olmalıdır (çünki host ona ARP ilə birbaşa çatmalıdır). Adətən subnet-in birinci (.1) və ya sonuncu (.254) ünvanı seçilir.",
          "Gateway binanın çıxış qapısıdır: binadan kənara gedən hər kəs ondan keçir.",
          "Evdə Wi-Fi-a qoşulan hər cihaz \"Router: 192.168.0.1\" görür — bu, ev routerinin LAN tərəfidir, bütün cihazların default gateway-i."),
        S("Gateway yoxdursa nə olur?",
          "PC öz şəbəkəsindəki cihazlarla normal danışır, amma başqa şəbəkəyə ping edəndə Packet Tracer \"Request timed out\" (bəzən \"Destination host unreachable\") göstərir. "
          "Real Windows-da gateway boşdursa, başqa şəbəkə üçün \"PING: transmit failed. General failure.\" mesajı çıxa bilər.",
          note="Gediş var, qayıdış yoxdur: PC1-də gateway düzgündür, PC2-də yoxdursa, PC1-in paketi çatır, amma cavab geri qayıda bilmir. Hər iki tərəfi yoxlayın.", kind="warn"),
        S("Windows-da gateway-i görmək",
          "ipconfig çıxışında \"Default Gateway\" sətri, route print çıxışında isə 0.0.0.0 marşrutu gateway-i göstərir. tracert-in birinci hop-u da adətən gateway-dir.",
          code="C:\\> route print -4\n...\nNetwork Destination        Netmask          Gateway       Interface  Metric\n          0.0.0.0          0.0.0.0     192.168.10.1   192.168.10.25     25"),
    ],
    [
        Q("q1", "Kompüter başqa şəbəkədəki hədəfə paketi kimə göndərir?", ["Birbaşa hədəfə", "Default gateway-ə", "DNS serverə", "Broadcast ünvanına"], 1, "Hədəf uzaqdadırsa, Destination MAC gateway-in MAC-ı olur. (V1 sualı.)"),
        Q("q2", "PC 192.168.1.10/24-dür. Hansı gateway düzgündür?", ["192.168.2.1", "192.168.1.1", "10.0.0.1", "192.168.1.255"], 1, "Gateway hostla eyni subnet-də olmalıdır və broadcast ola bilməz."),
        Q("q3", "Uzaq hədəfə ping zamanı PC kimin MAC-ını ARP ilə soruşur?", ["Hədəfin", "Gateway-in", "DNS serverin", "Heç kimin"], 1, "Uzaq hostun MAC-ı heç vaxt öyrənilmir — yalnız gateway-in."),
    ],
    [PT("t3-c", "Gateway-siz və gateway ilə ping et", "ok", [
        ("cmd", "R1(config)# interface gigabitEthernet0/0"),
        ("cmd", "R1(config-if)# ip address 192.168.1.1 255.255.255.0"),
        ("cmd", "R1(config-if)# no shutdown"),
        ("do", "Eynisini g0/1 üçün 192.168.2.1 255.255.255.0 ilə edin. PC1: 192.168.1.10/24, PC2: 192.168.2.10/24, gateway boş."),
        ("cmd", "PC1 > Command Prompt: ping 192.168.2.10"),
        ("look", "\"Request timed out\" — PC1 paketi hara göndərəcəyini bilmir."),
        ("do", "PC1 gateway: 192.168.1.1, PC2 gateway: 192.168.2.1 yazın və ping-i təkrarlayın."),
    ], "İlk 1–2 cavab timeout ola bilər (ARP), sonra Reply from 192.168.2.10 ... TTL=127 — TTL 1 azaldı, çünki paket router-dən keçdi.")],
)

TABLE = L(
    "routing-table", "Routing və Routing Table",
    "Routing table — router-in \"xəritəsi\": hər sətir hədəf şəbəkə → hansı interfeys / next-hop. Uyğun sətir yoxdursa paket atılır.",
    [
        S("Routing nədir?",
          "Routing — paketin mənbədən hədəfə qədər hansı yolla gedəcəyinin seçilməsidir. Router bu qərarı routing table əsasında verir. Cədvəldəki hər marşrutda: hədəf şəbəkə/prefiks, next hop və/və ya çıxış interfeysi, mənbə kodu, administrative distance və metric.",
          "Routing table naviqatorun marşrut siyahısıdır: \"bu ünvana bu yolla\".",
          "C 192.168.2.0/24 is directly connected, GigabitEthernet0/1 → \"192.168.2.x-ə gedən paketləri G0/1-dən göndər, bu şəbəkə mənə birbaşa qoşuludur\"."),
        S("Marşrut kodları və Administrative Distance",
          "Administrative Distance (AD) — marşrut mənbəyinə \"inam dərəcəsi\": eyni şəbəkəyə bir neçə mənbədən marşrut varsa, ən kiçik AD qalib gəlir. Metric — eyni protokol daxilində yolların \"dəyəri\" (RIP-də hop sayı, OSPF-də cost).",
          table=[["Kod", "Mənası", "Necə yaranır?", "AD"],
                 ["C", "Connected — birbaşa qoşulu şəbəkə", "Interfeysə IP verilib və interfeys up/up olanda avtomatik", "0"],
                 ["L", "Local — interfeysin öz IP-si (/32)", "Avtomatik (IOS 15+)", "0"],
                 ["S", "Static — admin tərəfindən yazılıb", "ip route ...", "1"],
                 ["S*", "Static default route (candidate default)", "ip route 0.0.0.0 0.0.0.0 ...", "1"],
                 ["D", "EIGRP", "Dinamik protokol", "90"],
                 ["O", "OSPF", "Dinamik protokol", "110"],
                 ["R", "RIP", "Dinamik protokol", "120"]]),
        S("show ip route çıxışını oxumaq",
          "Aşağıdakı çıxış Laboratoriya 3-dəki R1-dir: iki C və iki L marşrutu, default route yoxdur.",
          code="Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP\n       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area\n       ...\nGateway of last resort is not set\n\n"
               "     192.168.1.0/24 is variably subnetted, 2 subnets, 2 masks\nC       192.168.1.0/24 is directly connected, GigabitEthernet0/0\nL       192.168.1.1/32 is directly connected, GigabitEthernet0/0\n"
               "     192.168.2.0/24 is variably subnetted, 2 subnets, 2 masks\nC       192.168.2.0/24 is directly connected, GigabitEthernet0/1\nL       192.168.2.1/32 is directly connected, GigabitEthernet0/1"),
    ],
    [
        Q("q1", "Eyni şəbəkəyə static (AD 1) və OSPF (AD 110) marşrutu varsa, hansı seçilir?", ["OSPF", "Static", "Hər ikisi növbə ilə", "Heç biri"], 1, "Ən kiçik AD qalib gəlir."),
        Q("q2", "Routing table-da \"L\" kodu nəyi göstərir?", ["Loopback şəbəkəsini", "Interfeysin öz IP-sini (/32)", "Uzaq şəbəkəni", "Link-local ünvanı"], 1, "Local route — interfeysin öz ünvanı."),
        Q("q3", "Interfeys shutdown olanda onun connected route-u ilə nə olur?", ["Qalır", "Cədvəldən silinir", "Static-ə çevrilir", "Default route olur"], 1, "Connected route yalnız interfeys up/up olanda mövcuddur."),
    ],
    [PT("t3-d", "Routing table-ı oxu", "ok", [
        ("cmd", "R1# show ip route"),
        ("look", "C 192.168.1.0/24 ... GigabitEthernet0/0, L 192.168.1.1/32, C 192.168.2.0/24 ... GigabitEthernet0/1, L 192.168.2.1/32 sətirlərini tapın."),
        ("do", "R1 g0/1-də shutdown edin və show ip route-u təkrarlayın."),
        ("look", "192.168.2.0/24 sətri itdi — interfeys düşəndə connected route da silinir. Sonra no shutdown edin."),
    ], "Routing table interfeyslərin vəziyyətinə görə canlı dəyişir.")],
)

STATIC = L(
    "static-default", "Connected, Static və Default Route",
    "C — interfeysə IP verəndə avtomatik. S — admin ip route ilə yazır. S* — default route 0.0.0.0/0: \"bilmədiyin hər şeyi bura göndər\".",
    [
        S("Üç növ marşrut",
          "• Connected route — interfeysə ip address yazıb no shutdown etdikdə router həmin şəbəkəni özü tanıyır. Heç bir əlavə əmr lazım deyil.\n"
          "• Static route — uzaq şəbəkəni admin əl ilə öyrədir: ip route 192.168.3.0 255.255.255.0 10.0.0.2 → \"192.168.3.0/24 üçün paketləri 10.0.0.2-yə ver.\" Alternativ: çıxış interfeysi ilə ip route 192.168.3.0 255.255.255.0 serial0/0/0 (point-to-point linklər üçün uyğundur).\n"
          "• Default route — \"heç bir daha dəqiq marşrut uyğun gəlməsə, bura göndər\" (adətən internetə/provayderə): ip route 0.0.0.0 0.0.0.0 203.0.113.1. Cədvəldə S* və \"Gateway of last resort is 203.0.113.1\" kimi görünür. Default route olmasa, uyğun marşrutu tapılmayan paket atılır.",
          "Static route — yol nişanı; default route — \"bütün digər istiqamətlər\" nişanı.",
          "R1 192.168.3.0/24-ü tanımır → paket atılır. Admin yazır: ip route 192.168.3.0 255.255.255.0 10.0.0.2. İndi R1 paketi next-hop 10.0.0.2-yə (R2) verir."),
        S("Next-hop və exit interface",
          "Next-hop (... 10.0.0.2) — növbəti router-in IP-si; router onun MAC-ını ARP ilə tapır. Ethernet linklərində tövsiyə olunur. Exit interface (... serial0/0/0) — paket birbaşa həmin interfeysdən çıxır; point-to-point serial linklərdə rahatdır. "
          "Ethernet-də yalnız exit interface yazmaq router-i hər hədəf üçün ARP etməyə məcbur edir (proxy ARP-dən asılı olur) — tövsiyə olunmur. Hər ikisini də yazmaq olar (fully specified).",
          note="Next hop birbaşa qoşulu şəbəkədə olmalıdır. Packet Tracer-də next-hop-a çatmaq mümkün olmasa belə static marşrut cədvəldə qala bilər; real IOS-da çıxış interfeysi down olarsa marşrut cədvəldən çıxır.", kind="pt"),
        S("Laboratoriya 3B: loopback, static route sintaksisi və default route",
          "Bu kiçik laboratoriya static marşrutun sintaksisini göstərir (tam iki-router static routing 16-cı moduldadır). Üçüncü interfeys əvəzinə loopback əlavə edirik — loopback həmişə up olan virtual interfeysdir.\n"
          "Bu topologiyada 192.168.2.254 ünvanlı real router yoxdur — marşrutlar cədvəldə görünəcək, amma o şəbəkələrə ping işləməyəcək. Məqsəd sintaksisi və cədvəldə görünüşü öyrənməkdir. "
          "Laboratoriyadan sonra no ip route 10.50.0.0 255.255.0.0 192.168.2.254 və no ip route 0.0.0.0 0.0.0.0 192.168.2.254 ilə silin.",
          code="configure terminal\ninterface loopback 0\n ip address 172.16.0.1 255.255.255.0\nexit\nip route 10.50.0.0 255.255.0.0 192.168.2.254   ! ip route <şəbəkə> <mask> <next-hop>\n"
               "ip route 0.0.0.0 0.0.0.0 192.168.2.254         ! default route → S*\nend\nshow ip route static\nshow ip route   ! \"Gateway of last resort is 192.168.2.254 to network 0.0.0.0\""),
    ],
    [
        Q("q1", "Default route hansı əmrlə yazılır?", ["ip route 255.255.255.255 0.0.0.0 x", "ip route 0.0.0.0 0.0.0.0 203.0.113.1", "ip default 0.0.0.0", "route add default"], 1, "0.0.0.0/0 — bütün ünvanlar."),
        Q("q2", "Routing table-da heç bir uyğun marşrut və default route yoxdursa?", ["Paket broadcast olunur", "Paket atılır, mənbəyə ICMP unreachable göndərilə bilər", "Paket gateway-ə qaytarılır", "Paket DNS-ə göndərilir"], 1, "Router bilmədiyi yerə paketi göndərmir. (V1 sualı.)"),
        Q("q3", "Static route-da next-hop ünvanı harada olmalıdır?", ["İnternetdə", "Router-ə birbaşa qoşulu şəbəkədə", "İstənilən yerdə", "Loopback-də"], 1, "Router next-hop-un MAC-ını ARP ilə tapa bilməlidir."),
    ],
    [PT("t3-e", "Static və default route əlavə et", "ok", [
        ("cmd", "R1(config)# ip route 192.168.3.0 255.255.255.0 10.0.0.2"),
        ("cmd", "R1# show ip route"),
        ("look", "Yeni sətir: S 192.168.3.0/24 [1/0] via 10.0.0.2."),
        ("cmd", "R1(config)# ip route 0.0.0.0 0.0.0.0 10.0.0.2"),
        ("look", "S* 0.0.0.0/0 [1/0] via 10.0.0.2 və yuxarıda Gateway of last resort is 10.0.0.2."),
    ], "Routing table-da C, L, S və S* sətirlərinin hamısını gördünüz.",
        "Bu tapşırıq R1 ↔ R2, 10.0.0.0/30 topologiyasını tələb edir (6-cı modul, /30 link tapşırığı).")],
)

DECISION = L(
    "decision", "Router-in qərarvermə prosesi və Longest Prefix Match",
    "Router: 1) Dst IP-ni oxuyur, 2) routing table-da ən uzun prefiks uyğunluğunu tapır, 3) TTL-i 1 azaldır, 4) yeni L2 başlığı ilə ötürür. Uyğunluq yoxdursa — atır və ICMP \"unreachable\" göndərir.",
    [
        S("Paket interfeysə gələndə",
          "• Frame-in FCS-ini yoxlayır; Destination MAC özünə aiddirsə qəbul edir, Ethernet başlığını atır.\n"
          "• IP başlığını yoxlayır (checksum), TTL-i 1 azaldır; TTL = 0 olarsa paketi atıb mənbəyə ICMP Time Exceeded göndərir.\n"
          "• Destination IP-ni routing table ilə müqayisə edir və longest prefix match qaydası ilə ən dəqiq marşrutu seçir.\n"
          "• Uyğun marşrut yoxdursa və default route yoxdursa → paketi atır, mənbəyə ICMP Destination Unreachable göndərir.\n"
          "• Next hop-un (və ya birbaşa qoşulu hədəfin) MAC-ını ARP cədvəlindən tapır (yoxdursa ARP göndərir).\n"
          "• Yeni frame qurur: Source MAC = çıxış interfeysinin MAC-ı, Destination MAC = next hop/hədəf, və göndərir.",
          "Poçt şöbəsi məktubu açmır, yalnız zərfə yeni ştamp vurur: ünvan (IP) eyni qalır, \"kimdən-kimə\" yarlığı (MAC) dəyişir.",
          "PC1 → R1: Dst IP 192.168.2.10, TTL 128. R1 cədvəldə 192.168.2.0/24 → G0/1 tapır, TTL 127 olur, MAC-lar yenilənir, paket G0/1-dən çıxır."),
        S("Longest Prefix Match",
          "Bir neçə marşrut uyğun gələrsə, ən uzun prefiks (ən dəqiq marşrut) qalib gəlir. Məsələn 10.1.1.77 üçün həm 10.0.0.0/8, həm 10.1.1.64/27, həm də 0.0.0.0/0 uyğundur — /27 seçilir. "
          "Default route (/0) ən qısa prefiksdir, ona görə yalnız heç nə uyğun gəlməyəndə işləyir.",
          table=[["Marşrut", "10.1.1.77 uyğun gəlirmi?", "Prefiks uzunluğu"], ["0.0.0.0/0", "Bəli", "0"], ["10.0.0.0/8", "Bəli", "8"],
                 ["10.1.0.0/16", "Bəli", "16"], ["10.1.1.64/27", "Bəli — seçilir", "27"], ["10.1.1.96/27", "Xeyr", "—"]],
          note="SOC-da marşrut sızması/hijack hadisələri məhz bu qaydadan istifadə edir: kimsə daha dəqiq (/24 əvəzinə /25) marşrut elan edəndə trafik ona axır.", kind="soc"),
        S("Router-dən keçəndə nə dəyişir, nə dəyişmir?",
          "Dəyişmir: Source IP, Destination IP (NAT yoxdursa), portlar, data. Dəyişir: Source MAC, Destination MAC, TTL (−1), IP header checksum.",
          table=[["Sahə", "Inbound (R1 G0/0)", "Outbound (R1 G0/1)"],
                 ["Source MAC", "0001.6400.0110 (PC1)", "0060.5C03.0101 (R1 G0/1)"],
                 ["Destination MAC", "0060.5C03.0100 (R1 G0/0)", "0001.6400.0210 (PC2)"],
                 ["Source IP", "192.168.1.10", "192.168.1.10 — dəyişmir"],
                 ["Destination IP", "192.168.2.10", "192.168.2.10 — dəyişmir"],
                 ["TTL", "128", "127; checksum yenidən hesablanır"],
                 ["Protocol", "IP PRO 0x01 (ICMP)", "eyni"]]),
    ],
    [
        Q("q1", "Router-dən keçəndə nə dəyişir?", ["Source və Destination IP", "Source və Destination MAC, TTL azalır", "Heç nə", "Yalnız port nömrələri"], 1, "L2 başlığı hər hop-da yenidən yazılır, IP-lər qalır. (V1 sualı.)"),
        Q("q2", "10.1.1.77 üçün 10.0.0.0/8 və 10.1.1.64/27 marşrutları var. Hansı seçilir?", ["10.0.0.0/8", "10.1.1.64/27", "Hər ikisi", "Default route"], 1, "Longest prefix match: /27 daha dəqiqdir."),
        Q("q3", "TTL 0-a çatanda router nə edir?", ["Paketi ötürür", "Paketi atır və ICMP Time Exceeded göndərir", "TTL-i 255 edir", "Paketi broadcast edir"], 1, "tracert məhz bu davranışdan istifadə edir."),
    ],
    [PT("t3-l", "Router-də TTL və MAC dəyişməsini Simulation-da gör", "ok", [
        ("sim", "Simulation → filter ICMP. PC1-dən ping 192.168.2.10."),
        ("sim", "Paket R1-ə çatanda zərfə klik → OSI Model tabı."),
        ("look", "In Layers Layer 3: TTL: 128; Out Layers Layer 3: TTL: 127. Layer 2-də Src MAC R1 G0/1, Dst MAC PC2."),
        ("look", "Aşağıdakı izahatda PT yazır: \"The routing table finds a routing entry to the destination IP address\" (versiyaya görə ifadə fərqli ola bilər)."),
    ], "IP ünvanları dəyişmədi, TTL 1 azaldı, MAC ünvanları yeniləndi.")],
)

SAME_DIFF = L(
    "same-diff-subnet", "Eyni subnet və fərqli subnet arasında kommunikasiya",
    "Eyni subnet → PC birbaşa hədəfin MAC-ını ARP ilə soruşur. Fərqli subnet → PC gateway-in MAC-ını soruşur və paketi router-ə verir.",
    [
        S("İki ssenari yan-yana",
          "PC1 (192.168.1.10) eyni subnet-dəki PC1b-yə (192.168.1.20) ping edəndə ARP birbaşa PC1b-yə gedir. 192.168.2.10-a ping edəndə isə ARP gateway-ə (192.168.1.1) gedir.",
          table=[["", "Eyni subnet", "Fərqli subnet"], ["Kimin MAC-ı ARP ilə soruşulur?", "Hədəfin özünün", "Default Gateway-in"],
                 ["Frame-in Destination MAC-ı", "Hədəf host", "Router interfeysi"], ["Router iştirak edirmi?", "Xeyr", "Bəli"],
                 ["TTL dəyişirmi?", "Xeyr", "Hər router-də −1"], ["Gateway konfiqurasiyası vacibdirmi?", "Xeyr", "Bəli"]]),
        S("Vizual axın: PC1 → R1 → PC2",
          "• PC1 AND əməliyyatı ilə hədəfin fərqli şəbəkədə olduğunu müəyyən edir.\n"
          "• PC1 gateway-in (192.168.1.1) MAC-ını ARP ilə soruşur (broadcast), R1 cavab verir.\n"
          "• PC1 paketi göndərir: Destination IP = PC2, amma Destination MAC = R1 G0/0.\n"
          "• R1 routing table-da 192.168.2.0/24-ü C (connected), G0/1 kimi tapır, TTL 127 olur.\n"
          "• R1 PC2-nin MAC-ını ARP ilə öyrənir.\n"
          "• R1 yeni frame göndərir: Source MAC = R1 G0/1, Destination MAC = PC2. IP-lər eynidir.\n"
          "• Cavab eyni məntiqlə geri qayıdır. PC1 ekranında TTL=127 görünür.",
          "Başqa şəhərə məktub göndərəndə onu qonşunun qapısına yox, poçt şöbəsinə aparırsınız.",
          "arp -a çıxışında gateway-in MAC-ını görürsünüz, amma internetdəki saytların MAC-larını heç vaxt görmürsünüz."),
    ],
    [
        Q("q1", "PC1 192.168.2.10-a (başqa subnet) ping edir. Frame-in Destination MAC-ı kimindir?", ["PC2-nin", "R1 G0/0-ın", "Broadcast", "Switch-in"], 1, "Uzaq hədəf üçün frame gateway-ə ünvanlanır."),
        Q("q2", "Ping-dən sonra PC1-in ARP cache-ində kim olmayacaq?", ["Gateway", "Eyni subnet-dəki PC1b", "Uzaq PC2 (192.168.2.10)", "Hamısı olacaq"], 2, "Uzaq hostun MAC-ı heç vaxt öyrənilmir."),
    ],
    [PT("t3-m", "İki halda ARP hədəfini müqayisə et", "ok", [
        ("do", "SW1-ə ikinci PC (192.168.1.20, GW 192.168.1.1) əlavə edin. PC1-də arp -d (və ya fayl yenidən açılsın)."),
        ("sim", "Simulation → filter ARP. PC1-dən ping 192.168.1.20. ARP Request → TARGET IP 192.168.1.20."),
        ("sim", "Reset Simulation. PC1-dən ping 192.168.2.10. ARP Request → TARGET IP 192.168.1.1."),
        ("cmd", "PC1 > Command Prompt: arp -a"),
    ], "ARP cache-də 192.168.1.20 və 192.168.1.1 var, amma 192.168.2.10 yoxdur — uzaq hostun MAC-ı heç vaxt öyrənilmir.")],
)

LAB3 = L(
    "lab3-config", "Laboratoriya 3: Router konfiqurasiyası addım-addım",
    "R1-ə hostname, iki interfeys IP-si və no shutdown; PC-lərə IP və gateway; sonra show ip interface brief, show ip route, ping və tracert ilə yoxlama.",
    [
        S("Topologiya və IP planı",
          "Cihazlar: 1 × Router 1941/2911 (R1), 2 × Switch 2960 (SW1, SW2), 2 × PC (PC1, PC2). Kabellər hamısı Copper Straight-Through: PC1 Fa0 → SW1 Fa0/1, SW1 Gi0/1 → R1 G0/0, R1 G0/1 → SW2 Gi0/1, SW2 Fa0/1 → PC2 Fa0.",
          table=[["Cihaz", "Interfeys", "IP", "Mask", "Gateway"], ["R1", "G0/0", "192.168.1.1", "255.255.255.0", "—"], ["R1", "G0/1", "192.168.2.1", "255.255.255.0", "—"],
                 ["PC1", "Fa0", "192.168.1.10", "255.255.255.0", "192.168.1.1"], ["PC2", "Fa0", "192.168.2.10", "255.255.255.0", "192.168.2.1"]]),
        S("R1 konfiqurasiyası və hər əmrin izahı",
          "• enable — Privileged EXEC (R1#) rejiminə keçid.\n"
          "• configure terminal — global konfiqurasiya rejimi (R1(config)#).\n"
          "• hostname R1 — cihaza ad vermək (loglarda və prompt-da görünür).\n"
          "• no ip domain-lookup — səhv yazılmış əmr DNS adı kimi axtarılmasın (gözləmə olmasın).\n"
          "• interface gigabitEthernet 0/0 — LAN 1 interfeysinə daxil olmaq.\n"
          "• description LAN1-Gateway — interfeysə izah (sənədləşmə; SOC-da da faydalıdır).\n"
          "• ip address 192.168.1.1 255.255.255.0 — LAN 1-in gateway ünvanı.\n"
          "• no shutdown — interfeysi aktivləşdirmək (router-də vacibdir!).\n"
          "• interface gigabitEthernet 0/1 ... 192.168.2.1 ... no shutdown — LAN 2 üçün eyni.\n"
          "• end — Privileged EXEC-ə qayıt.\n"
          "• copy running-config startup-config — konfiqurasiyanı NVRAM-a saxla (yoxsa reboot-da itir).",
          code="enable\nconfigure terminal\nhostname R1\nno ip domain-lookup\ninterface gigabitEthernet 0/0\n description LAN1-Gateway\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n"
               "interface gigabitEthernet 0/1\n description LAN2-Gateway\n ip address 192.168.2.1 255.255.255.0\n no shutdown\nend\ncopy running-config startup-config"),
        S("show ip interface brief: Status və Protocol",
          "Çıxışda hər interfeys üçün iki sütun var: Status (Layer 1 — fiziki/administrativ) və Protocol (Layer 2 — line protocol).",
          code="R1# show ip interface brief\nInterface              IP-Address      OK? Method Status                Protocol\nGigabitEthernet0/0     192.168.1.1     YES manual up                    up\n"
               "GigabitEthernet0/1     192.168.2.1     YES manual up                    up\nVlan1                  unassigned      YES unset  administratively down down",
          table=[["Status / Protocol", "Mənası", "Nə etməli?"], ["up / up", "İşləyir", "—"], ["up / down", "Fiziki bağlantı var, L2 problem (encapsulation, clock rate, keepalive)", "Hər iki tərəfin L2 parametrlərini yoxla"],
                 ["down / down", "Kabel yoxdur, qarşı tərəf sönülüdür və ya kabel tipi səhvdir", "Kabeli və qarşı cihazı yoxla"], ["administratively down / down", "shutdown vəziyyətindədir", "no shutdown"]],
          note="show ip interface brief mask göstərmir! Mask-ı görmək üçün show ip route (C sətirlərindəki /prefiks), show ip interface g0/1 (\"Internet address is 192.168.2.1/24\") və ya show running-config interface g0/1 istifadə edin.", kind="warn"),
        S("Yoxlama əmrləri: PC və R1",
          "PC tərəfində:\n"
          "• ipconfig — IP, mask, gateway düzgündürmü?\n"
          "• ping 192.168.1.1 — öz gateway-imə çatıram?\n"
          "• ping 192.168.2.1 — router-in o biri interfeysinə çatıram?\n"
          "• ping 192.168.2.10 — uzaq PC-yə çatıram? (TTL=127)\n"
          "• tracert 192.168.2.10 — 2 hop: 192.168.1.1, sonra 192.168.2.10.\n"
          "• arp -a — cache-də yalnız gateway-in MAC-ı var.\n"
          "R1 tərəfində: show running-config (bütün konfiqurasiya), show arp (router-in ARP cədvəli — hər iki LAN-dan cihazlar), show interfaces g0/0 (MAC, sürət, duplex, xətalar), show ip route connected (yalnız C marşrutları).",
          code="C:\\> tracert 192.168.2.10\n\nTracing route to 192.168.2.10 over a maximum of 30 hops:\n\n  1   0 ms   0 ms   0 ms   192.168.1.1\n  2   0 ms   0 ms   0 ms   192.168.2.10\n\nTrace complete."),
        S("Nəticə alınmadıqda",
          "• show ip interface brief — interfeyslər up/up-dırmı? \"administratively down\" → no shutdown.\n"
          "• PC-lərdə gateway yazılıbmı və öz subnet-ində olan router IP-sidirmi?\n"
          "• show ip route — hər iki C marşrutu düzgün prefikslə (/24) görünürmü?\n"
          "• PC1-dən ping 192.168.1.1 işləyir, ping 192.168.2.1 işləmirsə — R1 daxilində deyil, PC1 gateway-ində/ARP-da problem axtarın.\n"
          "• Simulation-da paketin harada itdiyini tapın — itdiyi cihazın OSI Model tabı səbəbi yazır.",
          note="Ən çox edilən səhvlər: no shutdown unutmaq; gateway yazmamaq və ya qarşı PC-ni unutmaq (qayıdış yolu); gateway-i fərqli subnet-dən seçmək; interfeysə network/broadcast ünvanı vermək; blok ölçüsünü səhv hesablamaq; copy running-config startup-config etməmək.", kind="warn"),
    ],
    [
        Q("q1", "R1-də show ip interface brief: \"administratively down down\". Nə etməli?", ["Kabeli dəyişmək", "ip route yazmaq", "Interfeysdə no shutdown yazmaq", "Router-i yenidən başlatmaq"], 2, "Interfeys default olaraq və ya admin tərəfindən söndürülüb."),
        Q("q2", "PC1 → PC2 ping-ində cavabda TTL=127 görünür. Bu nə deməkdir?", ["Paket 127 router keçib", "Windows default 128 TTL-dən bir router keçərək 1 azalıb", "Paket itib", "Linux serverdir"], 1, "Hər router TTL-i 1 azaldır."),
        Q("q3", "Interfeysin mask-ını hansı əmr göstərmir?", ["show ip route", "show ip interface g0/1", "show ip interface brief", "show running-config interface g0/1"], 2, "brief yalnız IP və status göstərir."),
        Q("q4", "Konfiqurasiyanı reboot-dan sonra saxlamaq üçün?", ["write erase", "copy running-config startup-config", "reload", "show startup-config"], 1, "Running-config RAM-dadır; startup-config NVRAM-da."),
    ],
    [PT("t3-lab", "Laboratoriya 3-ü tam qur və yoxla", "ok", [
        ("do", "Topologiyanı və kabelləri cədvələ uyğun qurun."),
        ("cmd", "R1: yuxarıdakı konfiqurasiyanı yazın (hostname, iki interfeys, no shutdown, copy run start)."),
        ("do", "PC1: 192.168.1.10/24 GW 192.168.1.1; PC2: 192.168.2.10/24 GW 192.168.2.1."),
        ("cmd", "R1# show ip interface brief"),
        ("cmd", "R1# show ip route"),
        ("cmd", "PC1 > ping 192.168.2.10"),
        ("cmd", "PC1 > tracert 192.168.2.10"),
        ("cmd", "R1# show arp"),
        ("check", "Hər iki interfeys up/up, iki C + iki L marşrutu, ping TTL=127, tracert 2 hop."),
    ], "PC1 və PC2 fərqli şəbəkələrdədir, amma R1 sayəsində bir-birinə çatır."),
     PT("t3-fix", "Mini Break/Fix: \"Destination host unreachable\" — subnet səhvini tap", "ok", [
        ("do", "Laboratoriya 3-də R1 G0/1-ə qəsdən ip address 192.168.2.1 255.255.255.252 yazın."),
        ("cmd", "PC1 > ping 192.168.2.10"),
        ("look", "Reply from 192.168.1.1: Destination host unreachable — cavabı PC2 yox, router verir → router marşrut tapmayıb."),
        ("cmd", "R1# show ip route"),
        ("look", "C 192.168.2.0/30 — hostlar yalnız .1 və .2; PC2-nin .10 ünvanı bu şəbəkəyə düşmür."),
        ("cmd", "R1(config-if)# ip address 192.168.2.1 255.255.255.0"),
        ("check", "show ip route-da C 192.168.2.0/24; ping 192.168.2.10 → TTL=127; tracert 2 hop."),
    ], "Səbəb R1 G0/1-də /30 mask idi. Router 192.168.2.10 üçün marşrut tapmadı və ICMP Type 3 (Destination Unreachable) qaytardı.")],
)

REAL = L(
    "real-life", "Real həyatda router və gateway",
    "Evdə Wi-Fi router, universitetdə core router/L3 switch, ISP-də BGP router-ləri, bulud (AWS VPC) route table-ları — hamısı eyni prinsiplə işləyir.",
    [
        S("Harada qarşılaşırıq?",
          "• Ev: Wi-Fi router = switch + router + NAT + DHCP + AP. LAN tərəfi 192.168.0.1 (gateway), WAN tərəfi provayderdən IP alır; içində default route provayderə baxır.\n"
          "• Universitet/ofis: hər bina/kafedra ayrı subnet (və VLAN); core router və ya L3 switch onları birləşdirir; internetə çıxış edge router + firewall üzərindən.\n"
          "• Provayder (ISP): BGP ilə yüz minlərlə marşrut mübadiləsi; internetin \"xəritəsi\" router-lərin routing table-larıdır.\n"
          "• Bulud: AWS VPC və Azure VNet-də \"route table\" var — 10.0.0.0/16 local, 0.0.0.0/0 → Internet Gateway və ya NAT Gateway. Konsepsiya eynidir.\n"
          "• Yeni ofis ssenarisi: istifadəçilər bir-birinə fayl göndərir, amma internetə çıxa bilmir; router-də show ip route-da yalnız C və L var → default route yoxdur. Həll: ip route 0.0.0.0 0.0.0.0 <provayder IP> (və internet üçün NAT — 12-ci modul).",
          "Router hər yerdədir: ev, ofis, provayder və bulud eyni \"xəritə + növbəti dayanacaq\" məntiqi ilə işləyir.",
          "AWS-də yeni subnet yaratdınız, amma serverlər internetə çıxmır: route table-da 0.0.0.0/0 → igw-... sətri yoxdur."),
        S("SOC və routing: hijack, sızma, yanlış marşrut",
          "• Route hijacking (BGP): kimsə başqasının IP prefiksini (və ya daha dəqiq prefiksi) elan edir və trafik ona axır — longest prefix match qaydası buna imkan verir. Tarixi nümunələr dünya miqyasında saytların əlçatmazlığına səbəb olub.\n"
          "• Daxili şəbəkədə: router-də icazəsiz ip route dəyişikliyi trafiki başqa yerə (məs. monitorinq olunmayan yol) yönləndirə bilər.\n"
          "• Asimmetrik routing: gediş bir firewall-dan, qayıdış başqa yoldan keçir — stateful firewall bağlantını rədd edir və ya trafik qismən görünmür.\n"
          "• SOC üçün mənbələr: router syslog (%SYS-5-CONFIG_I — kim, nə vaxt konfiqurasiya etdi), NetFlow (kimin kiminlə danışdığı), routing table snapshot-ları.",
          note="Plansız ip route və ip address dəyişiklikləri change ticket ilə müqayisə edilməlidir: ticket yoxdursa, bu insident ola bilər.", kind="soc"),
        S("Praktiki məşq: subnet-lərə bölüb router-ə bağlamaq",
          "192.168.100.0/24-ü 4 bərabər subnet-ə bölün: /26 → 192.168.100.0/26 (GW .1), .64/26 (GW .65), .128/26 (GW .129), .192/26 (ehtiyat). Router 2911-in üç interfeysinə ilk üç subnet-in birinci ünvanını verin, hər subnet-ə bir PC qoşun (məs. .10, .70, .140) və bütün PC-lərin bir-birinə ping etdiyini yoxlayın.\n"
          "Gateway diaqnostikası: PC2-nin gateway-ini silin və PC1 → PC2 ping-ini Simulation-da izləyin. PC2 Echo Request-i alır, amma cavabı başqa şəbəkəyə göndərmək üçün gateway-i yoxdur → cavab PC2-dən çıxmır."),
    ],
    [
        Q("q1", "Ofisdə LAN işləyir, internet yoxdur. Router-də yalnız C və L marşrutları var. Səbəb?", ["DNS yoxdur", "Default route yoxdur", "Switch xarabdır", "Mask səhvdir"], 1, "İnternetə gedən paketlər üçün 0.0.0.0/0 lazımdır."),
        Q("q2", "BGP route hijacking-in işləməsinə hansı qayda kömək edir?", ["Ən kiçik AD", "Longest prefix match — daha dəqiq prefiks qalib gəlir", "TTL", "ARP"], 1, "Daha spesifik elan trafiki özünə çəkir."),
        Q("q3", "192.168.100.0/24 dörd bərabər subnet-ə bölünəndə ikinci subnet-in gateway-i (birinci host) nədir?", ["192.168.100.64", "192.168.100.65", "192.168.100.63", "192.168.100.1"], 1, "/26: .64 network, .65 birinci host."),
    ],
    [PT("t3-multi", "Üç subnet-li router", "ok", [
        ("do", "2911 router, 3 switch, 3 PC qoyun."),
        ("cmd", "R1(config)# interface g0/0 → ip address 192.168.100.1 255.255.255.192 → no shutdown"),
        ("cmd", "R1(config)# interface g0/1 → ip address 192.168.100.65 255.255.255.192 → no shutdown"),
        ("cmd", "R1(config)# interface g0/2 → ip address 192.168.100.129 255.255.255.192 → no shutdown"),
        ("do", "PC-lər: 192.168.100.10 GW .1; 192.168.100.70 GW .65; 192.168.100.140 GW .129 (mask 255.255.255.192)."),
        ("cmd", "R1# show ip route"),
    ], "Üç C /26 marşrutu; bütün PC-lər bir-birinə ping edir.")],
)

SOCVIEW = L(
    "soc-view", "SOC görünüşü: router-in təhlükəsizliyi və logları",
    "Router trafikin keçid nöqtəsidir: onun logları (CONFIG_I, LOGIN), NetFlow və ICMP Unreachable sayları SOC üçün əsas mənbədir. Router özü də hədəfdir: Telnet, default parollar.",
    [
        S("Normal və şübhəli",
          "Router şəbəkələr arası trafikin keçid nöqtəsidir — buna görə ACL/firewall logları, NetFlow və routing dəyişiklikləri SOC üçün əsas mənbədir.",
          table=[["", "Normal", "Şübhəli və ya xətalı"],
                 ["ICMP Unreachable", "Arabir — səhv yazılmış IP", "Çoxlu Type 3 eyni mənbəyə — skan (mövcud olmayan host/şəbəkələrə müraciət) və ya marşrut/mask səhvi"],
                 ["TTL", "Daxili hostlar 127/126 TTL ilə gəlir (128 − hop)", "Daxili seqmentdən gözlənilməz TTL (məs. 64 — Linux, yeni cihaz) və ya TTL-in qəfil dəyişməsi — yol dəyişib"],
                 ["Gateway", "Bir gateway MAC-ı", "Gateway IP-sinə fərqli MAC (ARP spoofing — 5-ci modul)"],
                 ["Konfiqurasiya", "Change ticket ilə dəyişiklik", "Plansız ip address/ip route dəyişikliyi"]],
          code="Dec 10 10:02:15 R1 %SYS-5-CONFIG_I: Configured from console by netadmin on vty0 (10.99.0.21)\nDec 10 10:02:15 R1 %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/1, changed state to up\n"
               "[NetFlow] 10:05:00-10:10:00 192.168.1.10 -> 192.168.2.0/24 proto=ICMP pkts=48  (cavab: R1 ICMP type 3 x48)\n[NetFlow] 10:11:12 192.168.1.55 -> 192.168.2.1-192.168.2.254 proto=TCP dport=445 flows=254 bytes/flow=60"),
        S("Yanlış konfiqurasiya, yoxsa insident?",
          "SOC analitikinin ilk yoxlaması: 1) Unreachable-lar bir istifadəçinin səhvi, yoxsa çoxlu hədəfə sistemli müraciətdir? 2) Router-də son CONFIG_I nə vaxtdır və kim tərəfindən? Problemin başlama vaxtı ilə üst-üstə düşür? 3) Mənbə host hansı prosesi işlədir (EDR)? Skan alətləri və ya qurd (worm) davranışı?",
          table=[["Yanlış konfiqurasiya", "Təhlükəsizlik insidenti"], ["Konfiqurasiya dəyişikliyindən sonra başlayır, bütün istifadəçilərə təsir edir", "Bir hostdan, çoxlu fərqli IP-yə, iş axınına uyğun olmayan portlara"],
                 ["Hədəf sabitdir (eyni server)", "Hədəflər ardıcıldır (.1, .2, .3 …) — kəşfiyyat"], ["Düzəlişdən sonra dərhal yox olur", "Mənbə host başqa şəbəkələrdə də eyni davranışı təkrarlayır"]],
          note="Mask səhvi kimi kiçik bir konfiqurasiya xətası SIEM-də \"çoxlu ICMP Unreachable\" kimi görünür və skanla qarışdırıla bilər. Fərqi hədəflərin sayı və ardıcıllığı və dəyişiklik tarixçəsi müəyyən edir.", kind="soc"),
        S("Router-in özünü qorumaq: Telnet əvəzinə SSH",
          "Telnet (TCP 23) parolları və bütün sessiyanı açıq mətnlə ötürür — şəbəkədə sniff edən hər kəs onları görür. Default və ya zəif parollar (cisco/cisco, admin/admin) isə router-i ələ keçirməyin ən asan yoludur. Router ələ keçirilərsə, hücumçu trafiki yönləndirə, ACL-ləri silə və logları söndürə bilər.\n"
          "• ip domain-name / crypto key generate rsa — SSH üçün açar (ən azı 2048 bit).\n"
          "• username admin secret ... — lokal istifadəçi, şifrə hash ilə saxlanır.\n"
          "• ip ssh version 2 — yalnız SSHv2.\n"
          "• line vty 0 4 → login local, transport input ssh — Telnet bağlanır.\n"
          "• exec-timeout 5 0 — boş sessiya 5 dəqiqədən sonra bağlanır.\n"
          "• enable secret ... və service password-encryption — konfiqurasiyada açıq parol qalmasın.\n"
          "• logging host <SIEM> — loglar mərkəzə getsin.",
          code="ip domain-name netlab.local\ncrypto key generate rsa modulus 2048\nusername netadmin secret <güclü-parol>\nip ssh version 2\nline vty 0 4\n login local\n transport input ssh\n exec-timeout 5 0\n"
               "exit\nenable secret <güclü-parol>\nservice password-encryption\nlogging host 10.99.0.50",
          note="Real parolu heç vaxt laboratoriya sənədinə və ya tikete yazmayın. Laboratoriyada da \"cisco\" kimi parolları yalnız izolyasiya olunmuş PT faylında istifadə edin.", kind="warn"),
        S("Router-ə icazəsiz giriş: loglar və IR addımları",
          "Tipik iz: əvvəl çoxlu uğursuz giriş, sonra uğurlu giriş və dərhal konfiqurasiya dəyişikliyi.",
          code="Dec 12 03:14:02 R1 %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 10.20.5.77] [localport: 22] [Reason: Login Authentication Failed]\n"
               "Dec 12 03:14:09 R1 %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: cisco] [Source: 10.20.5.77] [localport: 22]\n"
               "Dec 12 03:14:15 R1 %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: cisco] [Source: 10.20.5.77] [localport: 22]\n"
               "Dec 12 03:15:40 R1 %SYS-5-CONFIG_I: Configured from console by cisco on vty0 (10.20.5.77)",
          table=[["Addım", "Nə etməli?"], ["1. Təsdiqlə", "Change ticket varmı? cisco hesabı kimindir? 10.20.5.77 kimin cihazıdır?"],
                 ["2. Fərqi tap", "show archive config differences və ya saxlanmış konfiqurasiya ilə müqayisə: nə dəyişib (ip route, ACL, username)?"],
                 ["3. Məhdudlaşdır", "Mənbəni izolyasiya et, default hesabı sil/parolu dəyiş, vty-ni yalnız admin subnet-inə ACL ilə aç"],
                 ["4. Bərpa et", "Təsdiqlənmiş konfiqurasiyanı geri yüklə"], ["5. Sənədləşdir və eskalasiya et", "Zaman xətti, sübutlar, Tier 2/şəbəkə komandası"]]),
    ],
    [
        Q("q1", "Telnet niyə təhlükəlidir?", ["Çox yavaşdır", "Parol və sessiya açıq mətnlə ötürülür", "Yalnız UDP istifadə edir", "Router-i söndürür"], 1, "SSH şifrələyir, Telnet yox."),
        Q("q2", "%SYS-5-CONFIG_I logu nəyi bildirir?", ["Interfeys düşdü", "Kimsə router konfiqurasiyasını dəyişdi", "Uğursuz giriş", "Router yenidən başladı"], 1, "CONFIG_I — kim, haradan, nə vaxt konfiqurasiya etdi."),
        Q("q3", "Bir hostdan 192.168.2.1–254 aralığına eyni porta 254 bağlantı. Bu nədir?", ["Mask səhvi", "Şəbəkə skanı (kəşfiyyat)", "Normal backup", "DHCP"], 1, "Ardıcıl hədəflər, eyni port, kiçik bayt — skan əlaməti."),
        Q("q4", "vty xəttində yalnız SSH-ə icazə verən əmr?", ["transport input telnet", "transport input ssh", "login", "no exec"], 1, "transport input ssh Telnet-i bağlayır."),
    ],
    [PT("t3-ssh", "R1-də Telnet-i bağla, SSH-i aç", "ok", [
        ("cmd", "R1(config)# ip domain-name netlab.local"),
        ("cmd", "R1(config)# crypto key generate rsa  (modulus: 2048)"),
        ("cmd", "R1(config)# username netadmin secret Lab-Only#1"),
        ("cmd", "R1(config)# ip ssh version 2"),
        ("cmd", "R1(config)# line vty 0 4 → login local → transport input ssh → exec-timeout 5 0"),
        ("cmd", "PC1 > Command Prompt: ssh -l netadmin 192.168.1.1"),
        ("cmd", "PC1 > telnet 192.168.1.1"),
    ], "SSH ilə giriş işləyir; Telnet cəhdi rədd edilir (\"Connection refused\" və ya bağlantı bağlanır).",
        "Lab-Only#1 yalnız bu izolyasiya olunmuş PT faylı üçündür.")],
)

SEE = L(
    "see-yourself", "Bunu özün gör: Inbound və Outbound PDU",
    "PT Simulation-da router-in giriş və çıxış PDU-larını müqayisə et: IP-lər eyni, MAC-lar yeni, TTL 1 azalıb. Event List-də ARP hədəfi gateway-dir.",
    [
        S("Nəyi müqayisə edirik?",
          "R1-də paketin PDU Information pəncərəsində iki tab var: Inbound PDU Details (G0/0-a gələn) və Outbound PDU Details (G0/1-dən çıxan). Aşağıdakı dəyərlər Laboratoriya 3-ün nümunəsidir — sizin MAC-larınız fərqli olacaq.",
          table=[["Sahə", "Inbound (G0/0)", "Outbound (G0/1)", "Dəyişdi?"],
                 ["Ethernet Src MAC", "0001.6400.0110 (PC1)", "0060.5C03.0101 (R1 G0/1)", "Bəli"],
                 ["Ethernet Dst MAC", "0060.5C03.0100 (R1 G0/0)", "0001.6400.0210 (PC2)", "Bəli"],
                 ["IP Src", "192.168.1.10", "192.168.1.10", "Xeyr"], ["IP Dst", "192.168.2.10", "192.168.2.10", "Xeyr"],
                 ["TTL", "128", "127", "Bəli (−1)"], ["Header checksum", "x", "yeni dəyər", "Bəli (TTL dəyişdiyi üçün)"]]),
        S("Event List-də ardıcıllıq",
          "Fayl yenicə açılıbsa və ARP cache-lər boşdursa, Event List təxminən belə olur:\n"
          "• PC1 → SW1: ARP (Target IP 192.168.1.1 — gateway, PC2 deyil!)\n"
          "• R1 → PC1: ARP reply (R1 G0/0 MAC)\n"
          "• PC1 → R1: ICMP Echo Request\n"
          "• R1 → SW2: ARP (Target IP 192.168.2.10) — router PC2-nin MAC-ını öyrənir\n"
          "• PC2 → R1: ARP reply\n"
          "• R1 → PC2: ICMP Echo Request (yeni frame)\n"
          "• PC2 → R1 → PC1: Echo Reply\n"
          "Bu səbəbdən birinci ping çox vaxt \"Request timed out\" olur — ARP-lar vaxt alır."),
    ],
    [
        Q("q1", "Outbound PDU-da Source MAC kimindir?", ["PC1", "R1 G0/1", "PC2", "SW2"], 1, "Router çıxış interfeysinin MAC-ı ilə yeni frame qurur."),
        Q("q2", "Birinci ping niyə tez-tez timeout olur?", ["Router zəifdir", "ARP sorğuları cavablanana qədər paket gözləyir/atılır", "TTL azdır", "DNS işləmir"], 1, "ARP həll olunana qədər ilk Echo itə bilər."),
    ],
    [PT("t3-see", "Inbound/Outbound PDU-nu özün aç", "ok", [
        ("sim", "Simulation → filter ICMP, ARP. PC1-dən ping 192.168.2.10."),
        ("sim", "Paket R1-də olanda zərfə klik → Inbound PDU Details və Outbound PDU Details tablarını açın."),
        ("look", "Ethernet II bölməsində Src/Dst MAC, IP bölməsində TTL və IP-ləri müqayisə edin."),
        ("look", "Event List-də birinci ARP-ın TARGET IP-si 192.168.1.1-dir."),
    ], "IP-lər eyni qaldı, MAC-lar yeniləndi, TTL 128 → 127.")],
)

LESSONS = (ROUTER, SW_VS_R, GATEWAY, TABLE, STATIC, DECISION, SAME_DIFF, LAB3, REAL, SOCVIEW, SEE)

FAQ = (
    ("Router və modem eyni şeydir?", "Xeyr. Modem siqnalı (DSL, kabel, fiber/ONT) çevirir; router şəbəkələri birləşdirir və marşrut seçir. Ev cihazlarında çox vaxt ikisi bir qutudadır."),
    ("Gateway həmişə router olmalıdır?", "Gateway L3 cihazdır: router, L3 switch və ya firewall ola bilər. Əsas şərt — hostla eyni subnet-də olması və paketi başqa şəbəkəyə ötürə bilməsi."),
    ("Niyə birinci ping timeout olur?", "ARP həll olunana qədər paket gözləyir və ya atılır (həm PC-də, həm router-də). İkinci və sonrakı ping-lər uğurlu olur."),
    ("Router interfeysləri niyə default olaraq söndürülüdür?", "Təhlükəsizlik və nəzarət üçün: router fərqli şəbəkələri birləşdirir, ona görə admin hansı interfeysin aktiv olacağına özü qərar verməlidir."),
    ("Connected route-u əl ilə yazmaq lazımdır?", "Xeyr. Interfeysə IP verib no shutdown etdikdə C və L marşrutları avtomatik yaranır."),
    ("\"% 192.168.2.0 overlaps with GigabitEthernet0/0\" xətası nədir?", "İki interfeysə eyni (və ya üst-üstə düşən) şəbəkədən IP vermisiniz. Router hər interfeysin ayrı şəbəkədə olmasını tələb edir — IP planını yoxlayın."),
    ("Default route nə vaxt lazımdır?", "Router-in bilmədiyi bütün hədəflər (adətən internet) üçün. Kiçik ofisdə edge router-də bir default route kifayətdir; böyük şəbəkələrdə dinamik routing (OSPF, BGP) istifadə olunur."),
)

LAB = (
    T("r1", "terminal", "Terminalda tracert 192.168.20.80 yazın. Birinci addımda (hop 1) hansı IP görünür?", "Birinci hop həmişə default gateway-dir (R1, 192.168.10.1).",
      accept=("192.168.10.1",), hint="Terminal: tracert 192.168.20.80"),
    T("r2", "terminal", "ping 192.168.20.80 cavabında TTL neçədir?", "Server Linux-dur (başlanğıc TTL 64) və paket bir router keçib: 64 − 1 = 63.",
      accept=("63", "ttl=63"), hint="Terminal: ping 192.168.20.80"),
    T("r3", "terminal", "ping 192.168.20.80-dən sonra arp -a yazın. Cədvəldə 192.168.20.80 əvəzinə hansı IP-nin MAC-ı görünür?", "Uzaq hostun MAC-ı öyrənilmir — yalnız gateway-in (192.168.10.1).",
      accept=("192.168.10.1",), hint="Əvvəl ping 192.168.20.80, sonra arp -a"),
    T("r4", "terminal", "ipconfig: PC-ANALYST-in default gateway-i nədir?", "Gateway R1-in ofis LAN-ındakı interfeysidir.", accept=("192.168.10.1",), hint="Terminal: ipconfig"),
    T("r5", "evidence", "\"Yeni kompüter yalnız öz otağını görür.\" Səbəb nədir?",
      "Öz şəbəkəsini görür (192.168.10.31 cavab verir), amma gateway boşdur — başqa şəbəkəyə çıxa bilmir. Həll: gateway 192.168.10.1.",
      options=("DNS server səhvdir", "Default gateway yazılmayıb", "Kabel qırılıb", "MAC ünvanı səhvdir"), correct=1,
      evidence="C:\\> ipconfig\n   IPv4 Address. . . . . . . . . . . : 192.168.10.44\n   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n   Default Gateway . . . . . . . . . :\n\n"
               "C:\\> ping 192.168.10.31  → Reply from 192.168.10.31: TTL=128\nC:\\> ping 192.168.20.80  → PING: transmit failed. General failure."),
    T("r6", "evidence", "Incident: \"Printerə çatır, serverə çatmır\". Kök səbəb nədir?",
      "PC-NEW başqa şəbəkəyə gedən paketləri 192.168.1.254-ə göndərmək istəyir; bu IP üçün ARP cavabı yoxdur → paket heç vaxt router-ə çatmır. Printer eyni şəbəkədədir, gateway lazım deyil.",
      options=("Router-də route yoxdur", "PC-NEW-də Default Gateway səhvdir (mövcud olmayan 192.168.1.254)", "Subnet mask /16 olmalıdır", "Server sönülüdür"), correct=1,
      evidence="C:\\> ipconfig\n   IPv4 Address. . . . : 192.168.1.50\n   Subnet Mask . . . . : 255.255.255.0\n   Default Gateway . . : 192.168.1.254\nC:\\> ping 192.168.1.1\nReply from 192.168.1.1: bytes=32 time<1ms TTL=255\n"
               "C:\\> tracert 192.168.2.10\n  1   *        *        *     Request timed out.\n\nR1# show ip interface brief\nInterface              IP-Address      OK? Method Status   Protocol\n"
               "GigabitEthernet0/0     192.168.1.1     YES manual up       up\nGigabitEthernet0/1     192.168.2.1     YES manual up       up"),
    T("r7", "evidence", "PC1 → ping 192.168.2.10 → \"Reply from 192.168.1.1: Destination host unreachable.\" Səbəb nədir?",
      "C 192.168.2.0/30 — router LAN 2-ni yalnız .0–.3 kimi tanıyır; .10 bu aralığa düşmür və başqa marşrut yoxdur. Mask /24 olmalıdır.",
      options=("PC2-nin gateway-i səhvdir", "R1 G0/1-də subnet mask səhvdir (/30 əvəzinə /24 olmalıdır)", "R1 G0/1 söndürülüb", "Switch-də VLAN səhvdir"), correct=1,
      evidence="R1# show ip route\n...\nC       192.168.1.0/24 is directly connected, GigabitEthernet0/0\nL       192.168.1.1/32 is directly connected, GigabitEthernet0/0\n"
               "C       192.168.2.0/30 is directly connected, GigabitEthernet0/1\nL       192.168.2.1/32 is directly connected, GigabitEthernet0/1"),
    T("r8", "evidence", "R1 routing table-ında 10.1.1.77 ünvanına gedən paket hansı marşrutla göndəriləcək?",
      "Hər üçü uyğundur, amma longest prefix match: /27 ən dəqiqdir → via 10.0.0.6.",
      options=("S* 0.0.0.0/0 via 203.0.113.1", "S 10.0.0.0/8 via 10.0.0.2", "S 10.1.1.64/27 via 10.0.0.6", "Paket atılır"), correct=2,
      evidence="Gateway of last resort is 203.0.113.1 to network 0.0.0.0\n\nS*    0.0.0.0/0 [1/0] via 203.0.113.1\nS     10.0.0.0/8 [1/0] via 10.0.0.2\nS     10.1.1.64/27 [1/0] via 10.0.0.6\nS     10.1.1.96/27 [1/0] via 10.0.0.10"),
    T("r9", "evidence", "Bu router 172.20.5.9 ünvanına paket alanda nə edəcək?",
      "Heç bir marşrut uyğun gəlmir və \"Gateway of last resort is not set\" — paket atılır, mənbəyə ICMP Destination Unreachable göndərilir.",
      options=("G0/0-dan göndərəcək", "Paketi atacaq və ICMP Destination Unreachable göndərəcək", "Bütün interfeyslərə flood edəcək", "Default route ilə göndərəcək"), correct=1,
      evidence="R1# show ip route\nGateway of last resort is not set\n\nC     192.168.1.0/24 is directly connected, GigabitEthernet0/0\nL     192.168.1.1/32 is directly connected, GigabitEthernet0/0\n"
               "C     192.168.2.0/24 is directly connected, GigabitEthernet0/1\nL     192.168.2.1/32 is directly connected, GigabitEthernet0/1\nS     10.50.0.0/16 [1/0] via 192.168.2.254"),
    T("r10", "evidence", "show ip interface brief: G0/1 \"administratively down / down\". Nə etməli?",
      "Interfeys söndürülüb (default və ya admin). Kabel deyil — no shutdown lazımdır.",
      options=("Kabeli dəyişmək", "interface g0/1 → no shutdown", "ip route əlavə etmək", "Router-i yenidən başlatmaq"), correct=1,
      evidence="R1# show ip interface brief\nInterface              IP-Address      OK? Method Status                Protocol\nGigabitEthernet0/0     192.168.1.1     YES manual up                    up\n"
               "GigabitEthernet0/1     192.168.2.1     YES manual administratively down down"),
    T("r11", "subnet", "Router interfeysi 192.168.2.1 255.255.255.252 ilə konfiqurasiya olunub. Bu şəbəkədə neçə istifadə edilə bilən host var?", "/30 → 2 host (.1 və .2).",
      accept=("2",), hint="Kalkulyator: 192.168.2.1/30"),
    T("r12", "subnet", "192.168.100.0/24 dörd bərabər hissəyə bölünür. Üçüncü subnet-in birinci host ünvanı (gateway) nədir?", "/26: .0, .64, .128, .192 → üçüncü .128 → gateway .129.",
      accept=("192.168.100.129",), hint="Kalkulyator: 192.168.100.130/26"),
)

SOC = Soc(
    "Router-də gecə konfiqurasiya dəyişikliyi və \"itən\" server seqmenti",
    "Səhər Helpdesk-ə 20-dən çox şikayət gəlib: ofis istifadəçiləri server seqmentinə (192.168.20.0/24) çata bilmir. Eyni zamanda SIEM gecə R1-də uğurlu giriş və konfiqurasiya dəyişikliyi qeyd edib. "
    "Sübutlara baxın: bu yanlış konfiqurasiyadır, yoxsa icazəsiz dəyişiklik? Nə dəyişib və ilk addımlar nədir?",
    (
        ("R1 syslog (sintetik)",
         "Dec 14 02:41:10 R1 %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 192.168.10.77] [localport: 23]\n"
         "Dec 14 02:41:18 R1 %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: cisco] [Source: 192.168.10.77] [localport: 23]\n"
         "Dec 14 02:41:25 R1 %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: cisco] [Source: 192.168.10.77] [localport: 23]\n"
         "Dec 14 02:43:02 R1 %SYS-5-CONFIG_I: Configured from console by cisco on vty0 (192.168.10.77)"),
        ("Konfiqurasiya fərqi (archive, sintetik)",
         "interface GigabitEthernet0/1\n- ip address 192.168.20.1 255.255.255.0\n+ ip address 192.168.20.1 255.255.255.252\n"
         "+ ip route 0.0.0.0 0.0.0.0 192.168.10.77\nline vty 0 4\n  transport input telnet ssh"),
        ("R1 show ip route (səhər, sintetik)",
         "Gateway of last resort is 192.168.10.77 to network 0.0.0.0\n\nS*    0.0.0.0/0 [1/0] via 192.168.10.77\nC     192.168.10.0/24 is directly connected, GigabitEthernet0/0\n"
         "C     192.168.20.0/30 is directly connected, GigabitEthernet0/1"),
        ("İstifadəçi PC (sintetik)",
         "C:\\> ping 192.168.20.80\nReply from 192.168.10.1: Destination host unreachable.\nC:\\> tracert 8.8.8.8\n  1  192.168.10.1\n  2  192.168.10.77\n  3  *  *  *"),
        ("Change management və asset", "Son 7 gündə R1 üçün təsdiqlənmiş change yoxdur.\n192.168.10.77 — qeydiyyatda olmayan cihaz (DHCP lease: hostname \"kali-lab\")"),
    ),
    (
        T("q1", "subnet", "Yeni konfiqurasiyada R1 G0/1 şəbəkəsində neçə istifadə edilə bilən host qalıb?", "/30 → 2 host (.1, .2). Server 192.168.20.80 artıq connected şəbəkədə deyil.",
          accept=("2",)),
        T("q2", "evidence", "Ofis istifadəçiləri niyə 192.168.20.80-ə çata bilmir?", "Mask /30 olduğu üçün R1 192.168.20.80-i tanımır; default route var, amma o, 192.168.10.77-yə gedir — ya hücumçu cihazına yönlənir, ya da atılır.",
          options=("Server söndürülüb", "G0/1 mask-ı /30-a dəyişdirilib — 192.168.20.80 artıq connected şəbəkədə deyil", "DNS işləmir", "İstifadəçilərin gateway-i səhvdir"), correct=1),
        T("q3", "evidence", "Yeni default route (via 192.168.10.77) niyə xüsusilə təhlükəlidir?", "Router bilmədiyi bütün trafiki (o cümlədən internet trafikini) qeydiyyatsız cihaza göndərir — bu, trafiki ələ keçirmək (man-in-the-middle) üçün istifadə oluna bilər.",
          options=("Heç bir təhlükəsi yoxdur", "Bütün naməlum/internet trafiki qeydiyyatsız cihaza (192.168.10.77) yönləndirilir — MITM riski", "Yalnız DNS-i yavaşladır", "Router-i söndürür"), correct=1),
        T("q4", "evidence", "Bu hadisəni necə təsnif edirsiniz?", "Uğursuz cəhdlər, default \"cisco\" hesabı ilə Telnet girişi, change olmadan konfiqurasiya, qeydiyyatsız cihaz — icazəsiz dəyişiklik (insident).",
          options=("Adi yanlış konfiqurasiya — admin səhv edib", "İcazəsiz giriş və konfiqurasiya dəyişikliyi — təhlükəsizlik insidenti", "Hardware nasazlığı", "False positive"), correct=1),
        T("q5", "evidence", "İlk düzgün addımlar hansıdır?", "Mənbəni izolyasiya, təsdiqlənmiş konfiqurasiyanı bərpa, default hesabı silmək, Telnet-i bağlamaq, sübutları saxlamaq və eskalasiya.",
          options=("Router-i yenidən başlatmaq və heç kimə deməmək", "192.168.10.77-ni izolyasiya etmək, sübutları (log, konfiqurasiya) saxlamaq, təsdiqlənmiş konfiqurasiyanı bərpa etmək, cisco hesabını silmək, vty-də yalnız SSH saxlamaq, eskalasiya",
                   "Yalnız G0/1 mask-ını düzəltmək", "Bütün istifadəçilərin parolunu dəyişmək"), correct=1),
    ),
    "Nə baş verdiyini (vaxt, mənbə, hesab), nəyin dəyişdiyini (mask və default route), təsiri və 4–5 ilk addımı yazın. Bunun niyə adi yanlış konfiqurasiya olmadığını əsaslandırın.",
    "14 dekabr 02:41-də qeydiyyatsız cihaz 192.168.10.77 (\"kali-lab\") R1-ə Telnet (TCP 23) ilə iki uğursuz cəhddən sonra default \"cisco\" hesabı ilə daxil olub və 02:43-də konfiqurasiyanı dəyişib. Change yoxdur — bu, icazəsiz dəyişiklikdir, adi səhv deyil.\n"
    "Dəyişikliklər: 1) G0/1 mask-ı /24-dən /30-a — R1 192.168.20.0/24-ün böyük hissəsini (o cümlədən 192.168.20.80) artıq tanımır, istifadəçilər \"Destination host unreachable\" alır; 2) ip route 0.0.0.0 0.0.0.0 192.168.10.77 — naməlum/internet trafiki hücumçu cihazına yönlənir (MITM riski; tracert-də 2-ci hop .77).\n"
    "Addımlar: 1) 192.168.10.77-ni şəbəkədən izolyasiya (switch portu); 2) logları və cari konfiqurasiyanı sübut kimi saxlamaq; 3) təsdiqlənmiş konfiqurasiyanı bərpa (G0/1 /24, default route-u silmək); "
    "4) cisco hesabını silmək, güclü lokal hesab, vty-də transport input ssh və admin subnet ACL-i; 5) Tier 2/şəbəkə komandasına eskalasiya, digər router-lərdə eyni hesab və girişləri yoxlamaq.",
    ("Default cisco hesabı ilə Telnet girişi, change yoxdur — insident", "Mask /30 → server seqmenti itdi", "Default route qeydiyyatsız cihaza → MITM riski", "İzolyasiya, sübut, bərpa, SSH, eskalasiya"),
)

MODULE = TrackModule(
    key="routing-subnetting", num=7, category="ip", title="Router & Default Gateway", title_az="Router və Default Gateway", icon="🛰️",
    summary="Router-in rolu, switch-dən fərqi, default gateway və AND qərarı, routing table (C/L/S/S*/D/O/R, AD), static və default route, longest prefix match, TTL və MAC dəyişməsi, "
            "eyni/fərqli subnet kommunikasiyası, tam router laboratoriyası və break/fix, real həyat və SOC: Telnet/SSH, icazəsiz konfiqurasiya, router logları.",
    lessons=LESSONS, faq=FAQ, lab=LAB,
    real_tools=(("Windows CMD", "route print", "Kompüterin routing table-ı və default route"), ("Windows CMD", "tracert 192.168.1.1", "Gateway-ə qədər yol"),
                ("Windows CMD", "arp -a", "Gateway-in MAC-ı (uzaq hostların yox)"), ("Cisco CLI", "show ip route", "Router-in marşrutları (C, L, S, S*)"),
                ("Cisco CLI", "show ip interface brief", "İnterfeyslər, IP-lər və status"), ("Cisco CLI", "show running-config", "Tam konfiqurasiya"),
                ("Cisco CLI", "show arp", "Router-in ARP cədvəli"), ("Linux", "ip route", "Linux routing table-ı")),
    soc=SOC, platform=(("Log Explorer — router və firewall logları", "/logs"), ("Alert Queue", "/alerts")),
)

"""Module 15: VLAN & Trunk (artifact topic 9, VLAN half: VLAN basics, access/trunk and the 802.1Q tag, native/allowed VLANs and DTP,
inter-VLAN routing with router-on-a-stick and L3 switch SVIs, lab 9A, real life, FAQ, VLAN hopping, troubleshooting, "see it yourself",
break/fix 9A, SOC view, incident 9 and quiz; plus the v1 VLAN module, its tasks and packets). The static-routing half of topic 9
(routing table, ip route, lab 9B, break/fix 9B) is in module 16. The lab switch SW1 answers the CLI tasks. All data is synthetic."""
from __future__ import annotations

from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.model import P
from app.training.networking.track import Soc, TrackModule

BASICS = L(
    "vlan-basics", "VLAN nədir: bir switch, bir neçə şəbəkə",
    "VLAN bir fiziki switch-i bir neçə məntiqi, bir-birindən təcrid olunmuş şəbəkəyə bölür. Qayda: bir VLAN = bir broadcast domain = bir IP subnet.",
    [
        S("Bu nədir və nə üçün yaradılıb?",
          "VLAN (Virtual LAN) — bir switch-i (və ya switch-lər qrupunu) bir neçə məntiqi şəbəkəyə bölmək.\n"
          "Nə üçün? Broadcast domain-ləri kiçiltmək, şöbələri təhlükəsizlik baxımından ayırmaq və bunun üçün ayrıca switch almamaq.\n"
          "Hansı problemi həll edir? Böyük düz (flat) şəbəkədə hər broadcast hamıya çatır, mühasibatın kompüterləri qonaqlarla eyni seqmentdə olur. VLAN bunu ayırır; routing isə ayrılmış şəbəkələri nəzarətli şəkildə yenidən birləşdirir.\n"
          "Olmasaydı? Hər şöbəyə ayrıca switch və kabel sistemi lazım olardı.",
          "Bir binada (bir fiziki switch) üç şirkət var — hər biri öz mərtəbəsində (VLAN), elanlarını yalnız öz mərtəbəsinə asır (broadcast). Mərtəbələr arası keçid yalnız qəbul masası (router / L3 switch) vasitəsilə olur.",
          "VLAN 10 — USERS, VLAN 30 — GUEST. Eyni switch-də olsalar da, bir-birini router olmadan görmürlər."),
        S("Əsas anlayışlar",
          "• VLAN ID — 12 bitlik nömrə: 1–4094 (normal 1–1005, extended 1006–4094). VLAN 1 — default VLAN: bütün portlar əvvəlcə buradadır, adını dəyişmək və silmək olmur. 1002–1005 köhnə FDDI/Token Ring üçün ehtiyatdadır.\n"
          "• Broadcast domain — VLAN 10-dakı ARP broadcast VLAN 20-yə çatmır.\n"
          "• Bir VLAN = bir subnet: VLAN 10 → 192.168.10.0/24, VLAN 20 → 192.168.20.0/24. Host hədəfin yerli və ya uzaq olduğunu mask ilə müəyyən edir — eyni subnet iki VLAN-a verilsə, ARP gedər, amma cavab heç vaxt gəlməz.\n"
          "• Digər modullarla əlaqə: VLAN switch üzərində qurulur (4-cü modul); hər VLAN öz default gateway-ini tələb edir (5, 7); hər VLAN üçün ayrıca DHCP pool və ip helper-address (9); Wi-Fi SSID-lər VLAN-lara bağlana bilir (12).",
          code="SW1# show vlan brief\nVLAN Name        Status    Ports\n1    default     active    Fa0/4, Fa0/6, ...\n10   USERS       active    Fa0/1, Fa0/2, Fa0/5, Fa0/7\n30   GUEST       active    Fa0/12\n40   PRINTERS    active    Fa0/3\n99   NATIVE      active"),
    ],
    [
        Q("q1", "Bir VLAN neçə broadcast domain-dir?", ["Sıfır", "Bir", "Port sayı qədər", "İki"], 1, "Hər VLAN ayrıca broadcast domain-dir."),
        Q("q2", "Hansı VLAN-ı silmək və adını dəyişmək olmur?", ["VLAN 10", "VLAN 99", "VLAN 1", "VLAN 4094"], 2, "VLAN 1 default VLAN-dır."),
        Q("q3", "Fərqli VLAN-dakı iki PC-nin əlaqəsi üçün nə lazımdır?", ["Hub", "Daha bir switch", "Router və ya Layer 3 switch", "DNS"], 2, "VLAN-lar ayrı şəbəkələrdir; aralarında routing lazımdır. (V1 sualı.)"),
    ],
    [PT("t9-a", "VLAN yarat və portları təyin et", "ok", [
        ("do", "1 × 2960 (SW1) və 3 PC: PC1 → Fa0/1, PC2 → Fa0/2, PC3 → Fa0/3. IP: PC1 192.168.10.11/24, PC3 192.168.10.13/24, PC2 192.168.20.11/24."),
        ("cmd", "SW1(config)# vlan 10"), ("cmd", "SW1(config-vlan)# name TELEBE"), ("cmd", "SW1(config)# vlan 20"), ("cmd", "SW1(config-vlan)# name MUELLIM"),
        ("cmd", "SW1(config)# interface range fa0/1 , fa0/3"), ("cmd", "SW1(config-if-range)# switchport mode access"), ("cmd", "SW1(config-if-range)# switchport access vlan 10"),
        ("do", "Fa0/2 üçün eynisini vlan 20 ilə edin."), ("cmd", "SW1# show vlan brief"),
    ], "VLAN 10-da Fa0/1, Fa0/3, VLAN 20-də Fa0/2. PC1 → PC3 ping işləyir; PC1 → PC2 işləmir (fərqli VLAN və subnet).")],
)

TRUNK = L(
    "access-trunk", "Access və trunk port, 802.1Q tag",
    "Access port — bir VLAN, tag-sız, PC qoşulur. Trunk — çox VLAN bir kabeldə, hər frame-ə 4 baytlıq 802.1Q tag (VLAN ID) əlavə olunur; switch↔switch, switch↔router, switch↔AP.",
    [
        S("Access və trunk",
          "• Access port yalnız bir VLAN-a aiddir; son cihazlar (PC, printer) qoşulur; frame-lər tag-sız gedir — PC VLAN-dan xəbərsizdir.\n"
          "• Trunk port bir neçə VLAN-ı bir kabeldə daşıyır; hər frame-ə IEEE 802.1Q tag əlavə olunur. Qəbul edən switch tag-a baxıb frame-i düzgün VLAN-a verir və access porta göndərəndə tag-ı çıxarır.\n"
          "• Voice VLAN: IP telefon və arxasındakı PC eyni porta qoşulur — telefon trafiki tag-lı (voice VLAN), PC trafiki tag-sız (data VLAN): switchport voice vlan 50.",
          "Trunk — bütün mərtəbələrə xidmət edən yük lifti; hər qutunun üstünə hansı mərtəbəyə aid olduğu yazılır (802.1Q tag).",
          table=[["802.1Q sahəsi", "Ölçü", "Məna"], ["TPID", "16 bit", "0x8100 — \"bu frame tag-lıdır\""], ["PCP", "3 bit", "Prioritet (QoS, məs. səs üçün 5)"],
                 ["DEI", "1 bit", "Sıxlıqda atıla bilər işarəsi"], ["VLAN ID (VID)", "12 bit", "1–4094"]],
          code="Ethernet frame (trunk-da):\n| Dest MAC 6 | Source MAC 6 | 802.1Q tag 4 (0x8100 + PCP/DEI + VID) | Type 0x0800 | Payload 46–1500 | FCS 4 |"),
        S("Wireshark-da tag",
          "Trunk portda capture etsəniz, Ethernet II-dən sonra \"802.1Q Virtual LAN, PRI: 0, DEI: 0, ID: 10\" görünür. Filtrlər: vlan, vlan.id == 10. Access portda (PC-də) capture etsəniz, tag görünməyəcək — switch onu artıq çıxarıb. Bu modulun capture-ında router-dən əvvəl ID 10, sonra ID 20 görünür.",
          note="SOC: trunk-dakı capture (SPAN/TAP) bütün VLAN-ların trafikini göstərir — IDS sensorları adətən trunk-a və ya core-a qoşulur. vlan.id ilə filtr insidentdə seqmenti tez ayırmağa kömək edir.", kind="soc"),
    ],
    [
        Q("q1", "Bir neçə VLAN-ı daşıyan port necə adlanır?", ["Access", "Trunk", "Console", "Uplink"], 1, "Trunk port 802.1Q tag-ları ilə bir neçə VLAN daşıyır. (V1 sualı.)"),
        Q("q2", "802.1Q tag-ı nəyi göstərir?", ["MAC ünvanını", "VLAN ID-ni", "Port nömrəsini", "TTL-i"], 1, "Tag frame-in hansı VLAN-a aid olduğunu göstərir. (V1 sualı.)"),
        Q("q3", "Access ilə trunk port arasındakı əsas fərq nədir?", ["Access daha sürətlidir", "Access bir VLAN-a aiddir və tag-sızdır; trunk bir neçə VLAN-ı 802.1Q tag-ları ilə daşıyır", "Trunk yalnız PC-lər üçündür", "Access yalnız router-ə qoşulur"], 1,
          "Son cihazlar access porta, switch↔switch/router/AP əlaqələri trunk-a qoşulur."),
        Q("q4", "VLAN ID neçə bitdir?", ["8", "12", "16", "32"], 1, "12 bit → 4096 dəyər (0 və 4095 ayrılmış)."),
    ],
    [PT("t9-b", "İki switch arasında trunk qur və tag-ı gör", "ok", [
        ("do", "İkinci 2960 (SW2): SW1 Gi0/1 ↔ SW2 Gi0/1 (Cross-Over). SW2-də VLAN 10/20 yaradın, Fa0/1-ə PC4 (192.168.10.14, VLAN 10)."),
        ("cmd", "SW1(config)# interface gigabitEthernet0/1"), ("cmd", "SW1(config-if)# switchport mode trunk"), ("do", "SW2 Gi0/1-də də switchport mode trunk."),
        ("cmd", "SW1# show interfaces trunk"),
        ("sim", "Simulation → ICMP → PC1 → PC4 ping. Trunk üzərindəki zərf → Outbound PDU Details: Ethernet-də 802.1Q (PT-də Dot1q) və VLAN ID = 10."),
    ], "show interfaces trunk-da Gi0/1 on 802.1q trunking. Access portlardakı frame-lərdə tag yoxdur, trunk-da var.")],
)

NATIVE = L(
    "native-dtp", "Native VLAN, allowed VLAN-lar və DTP",
    "Native VLAN — trunk-da tag-sız gedən VLAN (default 1; təhlükəsizlik üçün istifadəsiz 99). Allowed VLANs — trunk-dan keçə bilənlər. DTP — Cisco-nun avtomatik trunk danışığı; söndürülməlidir.",
    [
        S("Üç parametr",
          "• Native VLAN — trunk-da tag-sız göndərilən VLAN (default VLAN 1). İstifadə olunmayan ayrıca VLAN (99) seçilir və trunk-ın hər iki tərəfində eyni olmalıdır; uyğunsuzluq trafikin səhv VLAN-a düşməsinə səbəb olur (%CDP-4-NATIVE_VLAN_MISMATCH).\n"
          "• Allowed VLANs — trunk-dan keçməsinə icazə verilən VLAN-lar: switchport trunk allowed vlan 10,20,99. Diqqət: sonradan VLAN əlavə edəndə \"add\" yazın (switchport trunk allowed vlan add 30) — əks halda siyahı əvəz olunur və digər VLAN-lar kəsilir!\n"
          "• DTP (Dynamic Trunking Protocol) — portlar dynamic auto/desirable rejimində qarşı tərəflə avtomatik trunk razılaşdırır. Təhlükəsizlik: istifadəçi portlarında switchport mode access, trunk-larda switchport mode trunk + switchport nonegotiate.",
          table=[["Bu tərəf \\ qarşı tərəf", "access", "dynamic auto", "dynamic desirable", "trunk"], ["access", "access", "access", "access", "uyğunsuz"],
                 ["dynamic auto", "access", "access", "trunk", "trunk"], ["dynamic desirable", "access", "trunk", "trunk", "trunk"], ["trunk", "uyğunsuz", "trunk", "trunk", "trunk"]]),
        S("Lab switch-də yoxla",
          "Bu modulun laboratoriyasındakı SW1-də show interfaces trunk iki trunk göstərir: Gi0/1 (router-ə, mode on, native 99 — gözlənilən) və Fa0/17 (konfrans otağı rozetkası, mode desirable, native 1 — gözlənilməz!). show interfaces fa0/17 switchport → Administrative Mode: dynamic desirable, Negotiation of Trunking: On.",
          code="SW1# show interfaces trunk\nPort        Mode             Encapsulation  Status        Native vlan\nGi0/1       on               802.1q         trunking      99\nFa0/17      desirable        802.1q         trunking      1",
          note="Cisco 2960 portlarının bəzi versiyalarda default rejimi dynamic auto-dur. \"Hələ heç nə qoşulmayıb\" portlar da konfiqurasiya edilməlidir.", kind="warn"),
    ],
    [
        Q("q1", "Native VLAN mismatch-ın nəticəsi nədir?", ["Heç nə", "Tag-sız frame-lər qarşı tərəfdə başqa VLAN-a düşür", "Trunk sürəti azalır", "DHCP işləmir"], 1, "Trafik VLAN-lar arası sızır; CDP xəbərdarlıq verir."),
        Q("q2", "Trunk-a yeni VLAN 30 əlavə etmək üçün düzgün əmr hansıdır?", ["switchport trunk allowed vlan 30", "switchport trunk allowed vlan add 30", "vlan 30 trunk", "switchport access vlan 30"], 1, "add olmadan siyahı yalnız 30 ilə əvəz olunar."),
        Q("q3", "Hansı kombinasiya trunk yaradır?", ["access + dynamic desirable", "dynamic auto + dynamic auto", "dynamic auto + dynamic desirable", "access + trunk"], 2, "İki auto heç vaxt təşəbbüs göstərmir; desirable təşəbbüs edir."),
    ],
    [PT("t9-c", "Native VLAN-ı dəyiş və allowed siyahını məhdudlaşdır", "ok", [
        ("cmd", "SW1(config)# vlan 99"), ("cmd", "SW1(config-if)# switchport trunk native vlan 99"), ("do", "Yalnız SW1 Gi0/1-də edin (SW2-də hələ yox)."),
        ("look", "Bir müddət sonra CLI-də native VLAN mismatch mesajı görünür (CDP)."),
        ("do", "SW2-də də VLAN 99 və switchport trunk native vlan 99 — mesaj kəsilir."),
        ("cmd", "SW1(config-if)# switchport trunk allowed vlan 10,20,99"), ("cmd", "SW1(config-if)# switchport nonegotiate"), ("cmd", "SW1# show interfaces trunk"),
    ], "Native vlan sütunu 99, allowed VLANs 10,20,99. DTP söndürüldü.")],
)

INTERVLAN = L(
    "intervlan", "Inter-VLAN routing: Router-on-a-Stick və L3 switch",
    "VLAN-lar arası əlaqə üçün Layer 3 lazımdır. Kiçik ofis — Router-on-a-Stick (bir fiziki port, hər VLAN üçün subinterfeys + encapsulation dot1Q). Böyük şəbəkə — L3 switch SVI-ləri (interface vlan 10 + ip routing).",
    [
        S("Üç üsul",
          "1) Hər VLAN üçün ayrıca router portu — köhnə, israfçı.\n"
          "2) Router-on-a-Stick — bir fiziki portda subinterfeyslər (G0/0.10, G0/0.20) + encapsulation dot1Q; switch tərəfi trunk olmalıdır. Paket eyni kabeldən iki dəfə keçir: yuxarı tag 10, aşağı tag 20 ilə.\n"
          "3) Layer 3 switch — SVI (interface vlan 10) + ip routing. Daha sürətli (hardware), kampus standartıdır. SVI up olması üçün həmin VLAN-da ən azı bir aktiv port olmalıdır.",
          "Bir liftçi bütün mərtəbələr arasında adamları daşıyır. (V1 bənzətməsi.)",
          "VLAN 10 PC-sinin gateway-i 192.168.10.1 (g0/0.10), VLAN 20-ninki 192.168.20.1 (g0/0.20).",
          code="R1(config)# interface g0/0\nR1(config-if)# no shutdown            ! fiziki port down olsa, bütün subinterfeyslər down\nR1(config)# interface g0/0.10\nR1(config-subif)# encapsulation dot1Q 10   ! IP-dən ƏVVƏL\nR1(config-subif)# ip address 192.168.10.1 255.255.255.0\nR1(config)# interface g0/0.99\nR1(config-subif)# encapsulation dot1Q 99 native\n\n"
               "! L3 switch alternativi (3560/3650):\nSW-L3(config)# ip routing\nSW-L3(config)# interface vlan 10\nSW-L3(config-if)# ip address 192.168.10.1 255.255.255.0\nSW-L3(config-if)# no shutdown\n! 3560-da trunk: əvvəlcə switchport trunk encapsulation dot1q, sonra switchport mode trunk"),
        S("DHCP hər VLAN-a",
          "R1-də hər VLAN üçün pool: ip dhcp excluded-address 192.168.10.1 192.168.10.10 → ip dhcp pool VLAN10 → network 192.168.10.0 255.255.255.0 → default-router 192.168.10.1. Subinterfeys həmin VLAN-ın broadcast domain-ində olduğu üçün Discover-ləri birbaşa alır. DHCP server ayrıca serverdədirsə — subinterfeysə ip helper-address <server IP> (9-cu modul).",
          note="VLAN təhlükəsizlik sərhədi deyil, yalnız seqmentasiya alətidir — onun gücü VLAN-lar arası filtrləmədən (ACL, firewall) gəlir. ACL-siz Router-on-a-Stick-də VLAN 30-dakı istənilən cihaz VLAN 10-a tam çıxışa malikdir.", kind="soc"),
    ],
    [
        Q("q1", "Router-on-a-Stick-də hər subinterfeysdə hansı əmr VLAN-ı müəyyən edir?", ["switchport access vlan 10", "encapsulation dot1Q 10", "vlan 10", "ip route vlan 10"], 1, "encapsulation dot1Q subinterfeysi VLAN tag-ına bağlayır və IP-dən əvvəl yazılır."),
        Q("q2", "Router-on-a-Stick-də switch-in router-ə baxan portu hansı rejimdə olmalıdır?", ["Access VLAN 1", "Trunk", "Shutdown", "Dynamic auto"], 1, "Subinterfeyslər tag-lı frame gözləyir."),
        Q("q3", "L3 switch-də VLAN gateway-i nədir?", ["Subinterfeys", "SVI (interface vlan X)", "Trunk port", "Native VLAN"], 1, "SVI + ip routing."),
    ],
    [PT("t9-d", "Router-on-a-Stick qur", "ok", [
        ("do", "2911 router (R1): R1 G0/0 ↔ SW1 Gi0/2 (Straight-Through). SW1 Gi0/2-ni switchport mode trunk edin."),
        ("cmd", "R1(config)# interface g0/0"), ("cmd", "R1(config-if)# no shutdown"), ("cmd", "R1(config)# interface g0/0.10"),
        ("cmd", "R1(config-subif)# encapsulation dot1Q 10"), ("cmd", "R1(config-subif)# ip address 192.168.10.1 255.255.255.0"),
        ("do", "g0/0.20: encapsulation dot1Q 20, ip address 192.168.20.1 255.255.255.0. PC-lərə gateway yazın."),
        ("cmd", "PC1 > Command Prompt: ping 192.168.20.11"),
    ], "VLAN 10 → VLAN 20 ping işləyir. show ip route: C 192.168.10.0/24 ... G0/0.10 və C 192.168.20.0/24 ... G0/0.20.")],
)

LAB9 = L(
    "lab9a", "Laboratoriya 9A: VLAN, access/trunk və Router-on-a-Stick",
    "R1 (2911), SW1/SW2 (2960-24TT), 4 PC. VLAN 10 SALES, 20 IT, 99 NATIVE; istifadəsiz portlar VLAN 999-da və shutdown; trunk-larda native 99, allowed 10,20,99, nonegotiate.",
    [
        S("Kabellər və IP planı",
          "R1 G0/0 ↔ SW1 Gi0/2 — Straight-Through, trunk. SW1 Gi0/1 ↔ SW2 Gi0/1 — Cross-Over (Auto-MDIX olduqda Straight da işləyir), trunk. PC1 → SW1 Fa0/1 (VLAN 10), PC2 → SW1 Fa0/2 (VLAN 20), PC3 → SW2 Fa0/1 (VLAN 10), PC4 → SW2 Fa0/2 (VLAN 20).",
          table=[["Cihaz", "VLAN", "IP", "Gateway"], ["R1 G0/0.10", "10", "192.168.10.1/24", "—"], ["R1 G0/0.20", "20", "192.168.20.1/24", "—"], ["PC1", "10", "192.168.10.11", "192.168.10.1"],
                 ["PC3", "10", "192.168.10.12", "192.168.10.1"], ["PC2", "20", "192.168.20.11", "192.168.20.1"], ["PC4", "20", "192.168.20.12", "192.168.20.1"]]),
        S("8a–8c. Konfiqurasiya",
          "SW2-də eyni VLAN-lar yaradılır (VTP istifadə olunmursa, VLAN-lar hər switch-də ayrıca yaradılmalıdır), Fa0/1 → VLAN 10, Fa0/2 → VLAN 20, Gi0/1 trunk native 99. R1 — Router-on-a-Stick (G0/0 no ip address + no shutdown, .10, .20, .99 native).",
          code="! SW1\nvlan 10\n name SALES\nvlan 20\n name IT\nvlan 99\n name NATIVE\ninterface fa0/1\n switchport mode access\n switchport access vlan 10\ninterface fa0/2\n switchport mode access\n switchport access vlan 20\n"
               "interface gi0/1\n switchport mode trunk\n switchport trunk native vlan 99\n switchport trunk allowed vlan 10,20,99\n switchport nonegotiate\ninterface gi0/2\n switchport mode trunk\n switchport trunk native vlan 99\n switchport trunk allowed vlan 10,20,99\n"
               "interface range fa0/3 - 24\n switchport mode access\n switchport access vlan 999   ! park VLAN, avtomatik yaranır\n shutdown\nend\ncopy running-config startup-config"),
        S("9. Yoxlama və testlər",
          "show vlan brief (trunk portlar burada GÖRÜNMÜR — normaldır), show interfaces trunk, show interfaces fa0/1 switchport, show mac address-table, R1-də show ip interface brief və show ip route.",
          table=[["Test", "Gözlənilən", "Niyə?"], ["PC1 → 192.168.10.12 (PC3)", "✅ TTL=128", "Eyni VLAN, trunk ilə L2"], ["PC1 → 192.168.10.1", "✅", "Gateway (R1 G0/0.10)"],
                 ["PC1 → 192.168.20.11 (PC2)", "✅ TTL=127 (ilk paket ARP səbəbilə timeout ola bilər)", "Inter-VLAN routing"], ["PC1 → tracert 192.168.20.12", "2 hop: 192.168.10.1 → 192.168.20.12", "Router bir hop-dur"],
                 ["R1 G0/0 shutdown olsa PC1 → PC2", "❌, amma PC1 → PC3 ✅", "VLAN daxili trafik router-dən asılı deyil"]]),
        S("Bunu özün gör: tag-ın dəyişməsi",
          "Realtime-da bir dəfə PC1 → ping 192.168.20.11 (ARP-lar tamamlansın). Simulation → ICMP → yenə ping.",
          table=[["Sıra", "At Device", "Nəyə baxırıq?"], ["1", "PC1", "Outbound: 802.1Q yoxdur"], ["2", "SW1 (R1-ə tərəf)", "Ethernet-də Dot1q / VLAN 10, TTL 128"],
                 ["3", "R1", "Inbound VLAN 10 (G0/0.10) → Outbound VLAN 20 (G0/0.20), TTL 127"], ["4", "SW1 (PC2-yə tərəf)", "Tag silinib"]],
          note="PT-də mesaj mətnləri versiyaya görə fərqli ola bilər (\"Dot1q\" və ya \"802.1Q\"). Real IOS-da VTP, DTP, STP işləyir, amma PT-də bəzi seçimlər məhduddur — əmr qəbul edilmirsə, ? ilə yoxlayın.", kind="pt"),
    ],
    [
        Q("q1", "show vlan brief-də trunk portlar niyə görünmür?", ["Səhv konfiqurasiya", "show vlan brief yalnız access portları göstərir", "Trunk down-dur", "VLAN 1 silinib"], 1, "Trunk-lar üçün show interfaces trunk."),
        Q("q2", "PC1 (VLAN 10) → PC2 (VLAN 20) cavabında TTL neçə olacaq?", ["128", "127", "126", "64"], 1, "Bir router hop-u TTL-i 1 azaldır."),
        Q("q3", "İstifadəsiz portlarla nə etmək lazımdır?", ["VLAN 1-də açıq saxlamaq", "Park VLAN-a qoyub shutdown etmək", "Trunk etmək", "Native VLAN-a qoymaq"], 1, "İcazəsiz qoşulmaya qarşı."),
    ],
    [PT("t9-lab", "Laboratoriya 9A-nı tam qur", "ok", [
        ("do", "R1 2911, SW1/SW2 2960-24TT, 4 × PC-PT; kabellər və IP planı."),
        ("cmd", "SW1/SW2: VLAN 10/20/99, access portlar, trunk-lar (native 99, allowed 10,20,99, nonegotiate), istifadəsiz portlar VLAN 999 + shutdown"),
        ("cmd", "R1: G0/0 no shutdown; G0/0.10 / .20 encapsulation dot1Q + IP; G0/0.99 encapsulation dot1Q 99 native"),
        ("cmd", "show vlan brief · show interfaces trunk · show ip interface brief · show ip route"),
        ("sim", "PC1 → PC2 ping; SW1 → R1 frame-də VLAN 10, R1 → SW1 frame-də VLAN 20."),
    ], "Bütün 4 PC bir-birinə ping edir; tracert VLAN-lar arası 1 router hop-u göstərir; trunk-lar native 99 ilə.")],
)

REAL = L(
    "real-life", "Real həyatda VLAN-lar və seqmentasiya",
    "Şirkətdə VLAN-lar funksiyaya görə: işçilər, qonaq Wi-Fi, VoIP, printerlər, kameralar/IoT, serverlər, management. VLAN-lar arası trafik firewall/ACL ilə nəzarət olunur.",
    [
        S("Kampus dizaynı",
          "• Tipik VLAN-lar: USERS, GUEST (yalnız internet), VOICE (switchport voice vlan), PRINTERS, IoT/CCTV, SERVERS, MANAGEMENT (switch/router idarəetməsi — yalnız admin stansiyaları).\n"
          "• Access switch-lər → distribution (L3 switch, SVI, inter-VLAN routing, ACL) → core. Router-on-a-Stick yalnız kiçik ofislərdə.\n"
          "• Bulud: VPC/VNet subnet-ləri və security group-lar eyni məntiqi daşıyır.\n"
          "• Zero Trust/mikroseqmentasiya: VLAN-dan daha incə — hər tətbiq/host qrupu üçün qaydalar.",
          table=[["Mənbə VLAN", "Hədəf", "Siyasət nümunəsi"], ["GUEST (30)", "Daxili şəbəkə", "deny — yalnız internet"], ["USERS (10)", "SERVERS", "Yalnız lazımi portlar (443, 445 fayl serverinə)"],
                 ["PRINTERS (40)", "USERS", "Yalnız cavab trafiki"], ["İstənilən", "MANAGEMENT (99/10.99.0.0)", "Yalnız admin jump host-dan SSH"]],
          code="! VLAN 30 (GUEST) → VLAN 10 qadağası (R1)\naccess-list 130 deny ip 192.168.30.0 0.0.0.255 192.168.10.0 0.0.0.255\naccess-list 130 permit ip any any\ninterface g0/0.30\n ip access-group 130 in   ! mənbəyə yaxın, in istiqamətində"),
        S("SOC üçün niyə vacibdir?",
          "VLAN-lar seqmentasiyanın əsasıdır — hücumçu bir VLAN-dakı kompüteri ələ keçirsə, digər VLAN-lara keçid firewall-dan keçməli olur və lateral movement loglarda görünür. VLAN/trunk dəyişiklikləri change management, syslog və AAA (TACACS+) accounting ilə izlənməlidir.\n"
          "Ən təhlükəli səhvlər \"əlaqəni açan\" dəyişikliklərdir: səhv VLAN istifadəçini server seqmentinə salır, qonaq portu daxili VLAN-a düşür — heç kim şikayət etmir, çünki hər şey \"işləyir\".",
          note="Lab switch-də PC-FIN-07 (Fa0/12) masa köçürülməsindən sonra GUEST VLAN-ında qalıb — maliyyə proqramına çata bilmir və qonaqlarla eyni seqmentdədir. Laboratoriyada bunu tapıb düzəldəcəksiniz.", kind="soc"),
    ],
    [
        Q("q1", "VLAN niyə təhlükəsizlik sərhədi deyil?", ["Çox yavaşdır", "Gücü VLAN-lar arası filtrləmədən gəlir — ACL/firewall olmasa routing hər şeyi buraxır", "Şifrələmir", "Yalnız Wi-Fi-də işləyir"], 1, "Seqmentasiya + filtr = sərhəd."),
        Q("q2", "ACL VLAN 30-un VLAN 10-a çıxışını bloklamaq üçün harada tətbiq edilməlidir?", ["G0/0.10 out", "G0/0.30 in (mənbəyə yaxın)", "SW1 Fa0/1", "Hər yerdə"], 1, "Standart olmayan (extended) ACL mənbəyə yaxın tətbiq olunur."),
    ],
    [PT("t9-e", "GUEST VLAN əlavə et və ACL ilə ayır", "ok", [
        ("do", "Laboratoriya 9A-ya VLAN 30 (GUEST): SW2 Fa0/3-ə PC5 (192.168.30.11, GW 192.168.30.1), R1-də G0/0.30."),
        ("cmd", "SW1/SW2(config-if)# switchport trunk allowed vlan add 30"),
        ("cmd", "R1(config)# access-list 130 deny ip 192.168.30.0 0.0.0.255 192.168.10.0 0.0.0.255"),
        ("cmd", "R1(config)# access-list 130 permit ip any any"), ("cmd", "R1(config)# interface g0/0.30 → ip access-group 130 in"),
        ("check", "PC5 → 192.168.10.11 ❌; PC5 → 192.168.20.11 ✅."),
    ], "Yeni VLAN həm switch-lərdə, həm trunk allowed siyahısında, həm router subinterfeysində olmalıdır; ACL mənbəyə yaxın.")],
)

TROUBLE = L(
    "troubleshooting", "Troubleshooting, Break/Fix #9A və Incident #9",
    "\"Eyni VLAN ✅, VLAN-lar arası ❌, gateway ❌\" → router ilə switch arası trunk. \"Gateway ✅, digər VLAN ❌\" → router/ACL. \"Eyni subnet ❌\" → VLAN təyinatı və ya trunk allowed siyahısı.",
    [
        S("Problem 1: Eyni VLAN-dakı PC1 (SW1) və PC3 (SW2) bir-birinə ping edə bilmir",
          "Səbəblər: SW1↔SW2 linki trunk deyil; VLAN 10 SW2-də yaradılmayıb; trunk allowed siyahısında 10 yoxdur; native VLAN mismatch; port down.\n"
          "Yoxlama: hər iki switch-də show interfaces trunk, show vlan brief, show interfaces gi0/1 switchport; CDP mesajları.\n"
          "Həll: switchport mode trunk, vlan 10, switchport trunk allowed vlan add 10, native-i eyniləşdirmək. Test: show mac address-table vlan 10-da PC3-ün MAC-ı SW1-də Gi0/1-də."),
        S("Problem 2: VLAN daxili ping işləyir, VLAN-lar arası işləmir",
          "Səbəblər: R1 G0/0-da no shutdown yoxdur; SW1 router portu access-dir; encapsulation dot1Q VLAN nömrəsi səhv; PC gateway-i səhv; subinterfeys IP-si səhv subnet-də.\n"
          "Yoxlama: R1 show ip interface brief, show running-config | section interface; SW1 show interfaces trunk; PC ipconfig."),
        S("Mini Break/Fix #9A: \"Eyni VLAN-da olmalı olan PC3 əlçatan deyil\"",
          "Laboratoriya 9A qurulub, amma SW2-də \"miras\" konfiqurasiya: Fa0/1 və Fa0/2 hər ikisi switchport access vlan 20. PC3-ün IP-si 192.168.10.12/24 (plan üzrə VLAN 10).\n"
          "Simptom: PC1 → PC2 (VLAN 20) ✅. PC1 → PC3 ❌ Request timed out. Trunk-lar up.\n"
          "Araşdırma: 1) Inter-VLAN işləyir → R1 və trunk-lar qaydasındadır. 2) PC1 və PC3 eyni subnet-dədir — bu trafik router-dən keçmir; nədən asılıdır? 3) SW2-də PC3-ün portu hansı VLAN-dadır? 4) Simulation-da ARP broadcast SW2-də hansı portlara göndərilir?",
          code="show vlan brief\nshow interfaces fastEthernet 0/1 switchport\nshow interfaces trunk\nshow mac address-table",
          note="Cavab əmrini laboratoriyanın tapşırığında özünüz yazacaqsınız.", kind="pt"),
        S("Incident #9: \"Satış və IT bir-birini görmür\"",
          "NOC, 16:40. SW1 dünən dəyişdirilib, konfiqurasiya əl ilə bərpa edilib. VLAN 10 daxilində ping işləyir, VLAN 10 → VLAN 20 işləmir, PC-lər öz gateway-lərinə (192.168.10.1) də çatmır. R1-də G0/0, G0/0.10, G0/0.20 — up/up.",
          code="SW1#show vlan brief\nVLAN Name     Status    Ports\n1    default  active    Gi0/1, Gi0/2\n10   SALES    active    Fa0/1, Fa0/2\n20   IT       active    Fa0/11, Fa0/12\nSW1#show interfaces trunk\nSW1#",
          note="Diaqnoz sualı laboratoriyadadır. İpucu: show interfaces trunk boşdur — router-ə gedən port nə rejimindədir?", kind="tip"),
    ],
    [
        Q("q1", "VLAN daxili ✅, VLAN-lar arası ❌, gateway ❌ — ilk harada axtarırsınız?", ["DNS", "Router-ə gedən switch portunun trunk olub-olmadığı", "PC-nin MAC-ı", "STP"], 1, "Subinterfeyslər tag-lı frame almırsa, gateway-ə çatmaq olmur."),
        Q("q2", "Eyni subnet-dəki iki PC fərqli VLAN-larda olsa nə olur?", ["Normal işləyir", "ARP cavabı gəlmir — əlaqə yoxdur", "Router avtomatik birləşdirir", "Trunk yaranır"], 1, "Eyni subnet trafiki yalnız L2 ilə gedir."),
        Q("q3", "Trunk portları görmək üçün hansı əmr?", ["show vlan brief", "show interfaces trunk", "show ip route", "show arp"], 1, "show vlan brief-də trunk-lar yoxdur."),
    ],
)

SOCVIEW = L(
    "soc-view", "SOC baxışı: VLAN hopping və konfiqurasiya dəyişiklikləri",
    "VLAN hopping — switch spoofing (DTP ilə portu trunk-a çevirmək) və double tagging (native VLAN-dan iki tag-lı frame). SOC syslog-da DTP-5-TRUNKPORTON, CDP-4-NATIVE_VLAN_MISMATCH, SYS-5-CONFIG_I və AAA accounting izləyir.",
    [
        S("Switch spoofing və double tagging",
          "• Switch spoofing: port dynamic auto/desirable rejimindədirsə, hücumçu kompüteri DTP mesajları göndərib özünü switch kimi təqdim edir; port trunk-a çevrilir və hücumçu bütün VLAN-lara (tag-lı frame-lərlə) çıxış əldə edir.\n"
          "• Double tagging: hücumçu native VLAN ilə eyni access VLAN-dadırsa, frame-ə iki 802.1Q tag qoyur (xarici = native, daxili = hədəf VLAN). Birinci switch xarici tag-ı silib trunk-a tag-sız (native) göndərir, ikinci switch daxili tag-ı görüb frame-i hədəf VLAN-a çatdırır. Birtərəfli hücumdur (cavab qayıtmır), amma zərərli paket göndərmək üçün kifayətdir.\n"
          "Zəiflik: access portlarda DTP-nin aktiv olması, native VLAN-ın VLAN 1 olması və istifadəçi VLAN-ı ilə üst-üstə düşməsi, istifadəsiz portların açıq və VLAN 1-də qalması.\n"
          "Müdafiə: bütün istifadəçi portlarında switchport mode access + nonegotiate; trunk-larda mode trunk + nonegotiate; native VLAN-ı istifadəsiz VLAN-a (99) dəyişmək və heç bir access portu ona təyin etməmək; vlan dot1q tag native (dəstəklənən platformalarda); istifadəsiz portları park VLAN + shutdown; allowed VLAN siyahısı; 802.1X/NAC.",
          "Hücumçu liftçiyə \"mən də liftçiyəm\" deyib bütün mərtəbələrin açarını alır."),
        S("Loglar və anomaliyalar",
          "İlk yoxlama: 1) Dəyişikliyi kim etdi (AAA/TACACS accounting), haradan, nə vaxt? Change ticket varmı? 2) Hansı hostlar başqa VLAN-a düşdü? 3) Səhv VLAN-a düşən host həssas seqmentdə nə edib (NetFlow)? 4) Trunk-a çevrilmiş access port — fiziki olaraq nə qoşulub (MAC → OUI → DHCP → istifadəçi)?",
          table=[["Yanlış konfiqurasiya", "Təhlükəsizlik insidenti"], ["Tanınmış admin, change ticket, iş saatı", "Tanınmayan hesab/IP, gecə, ticket yoxdur"],
                 ["Nəticə \"əlaqə yoxdur\" — istifadəçilər şikayət edir", "Nəticə \"yeni əlaqə yaranıb\" — şikayət yoxdur"], ["Düzəlişdən sonra tam bərpa", "Eyni dəyişiklik təkrar yaranır"]],
          code="Dec 10 14:02:10 SW2 %SYS-5-CONFIG_I: Configured from console by tech1 on vty0 (10.99.0.30)\nAAA-ACCOUNTING 14:02:08 user=tech1 host=SW2 cmd=\"interface FastEthernet0/1 ; switchport access vlan 20\"\n"
               "Dec 10 23:11:04 SW1 %DTP-5-TRUNKPORTON: Port Fa0/17 has become dot1q trunk\n[NetFlow] 23:11:30 192.168.10.77 -> 10.99.0.0/24 tcp/22 flows=40 (user VLAN -> management VLAN)",
          note="Nümunə loglar tədris üçün hazırlanıb. Lab switch-də show logging ilə eyni tipli qeydlərə özünüz baxa bilərsiniz.", kind="soc"),
        S("IR addımları",
          "1) Trunk-a keçən portu show interfaces trunk ilə tapın; portu dərhal switchport mode access + nonegotiate + shutdown edin. 2) Port arxasındakı cihazı müəyyən edin (MAC 02:… locally administered → virtual maşın/alət, real NIC deyil). 3) Həmin müddətdə digər VLAN-lara (xüsusən management, server) gedən trafiki firewall/NetFlow-da araşdırın; uğurlu login varsa, hesabı söndürün. 4) Bütün switch-lərdə DTP, native VLAN və istifadəsiz port siyasətini audit edin."),
    ],
    [
        Q("q1", "VLAN hopping (switch spoofing) hücumuna qarşı ən effektiv tədbir?", ["VLAN 1-i istifadə etmək", "İstifadəçi portlarında switchport mode access və switchport nonegotiate", "Bütün portları trunk etmək", "Native VLAN-ı istifadəçi VLAN-ı ilə eyni etmək"], 1, "DTP söndürüldükdə port danışıqla trunk-a çevrilə bilməz."),
        Q("q2", "Double tagging hücumunun ilkin şərti hansıdır?", ["Hücumçu native VLAN ilə eyni access VLAN-dadır", "SSH açıqdır", "DHCP snooping aktivdir", "Trunk-da allowed siyahı var"], 0, "Ona görə native VLAN istifadəsiz VLAN olmalıdır."),
        Q("q3", "Gecə %DTP-5-TRUNKPORTON: Port Fa0/17 has become dot1q trunk. Fa0/17 konfrans otağıdır. İlk addım?", ["Gözləmək", "Portu access + nonegotiate + shutdown edib cihazı tapmaq", "Switch-i yenidən yükləmək", "Native VLAN-ı 1 etmək"], 1, "Mənbəni dərhal bağlamaq, sonra araşdırmaq."),
    ],
)

LESSONS = (BASICS, TRUNK, NATIVE, INTERVLAN, LAB9, REAL, TROUBLE, SOCVIEW)

FAQ = (
    ("Eyni switch-də olan iki PC niyə bir-birinə ping edə bilmir?", "Ola bilər ki, fərqli VLAN-lardadırlar (ayrı broadcast domain). VLAN ayrılığı fiziki olaraq ayrı switch-lər kimidir — aralarında L3 cihaz və hər VLAN üçün gateway lazımdır. show vlan brief ilə portların VLAN-ını yoxlayın."),
    ("Trunk port niyə show vlan brief-də görünmür?", "show vlan brief yalnız access portları VLAN-lara görə göstərir. Trunk-lar üçün show interfaces trunk."),
    ("Native VLAN mismatch nədir və niyə təhlükəlidir?", "Trunk-ın iki tərəfində fərqli native VLAN olduqda tag-sız frame-lər qarşı tərəfdə başqa VLAN-a düşür — trafik VLAN-lar arası sızır. CDP xəbərdarlıq verir (%CDP-4-NATIVE_VLAN_MISMATCH). Həmçinin double-tagging hücumunun ilkin şərtidir."),
    ("Router-on-a-Stick-də subinterfeyslər up deyil. Niyə?", "Fiziki G0/0-da no shutdown unudulub; switch tərəfi trunk deyil; encapsulation dot1Q VLAN nömrəsi switch-dəki ilə uyğun deyil; VLAN trunk-ın allowed siyahısında yoxdur."),
    ("Hər VLAN üçün ayrıca subnet niyə lazımdır?", "Host hədəfin yerli və ya uzaq olduğunu subnet mask ilə müəyyən edir. Eyni subnet iki VLAN-a verilsə, host ARP-ı birbaşa göndərər, amma cavab heç vaxt gəlməz."),
    ("VTP nədir, istifadə etməliyəmmi?", "VTP (VLAN Trunking Protocol) VLAN siyahısını switch-lər arasında avtomatik paylayır. Rahatdır, amma yüksək revision nömrəli səhv switch bütün şəbəkənin VLAN-larını silə bilər. Çox mühitdə VTP transparent/off rejimdə saxlanılır və VLAN-lar əl ilə və ya avtomatlaşdırma ilə yaradılır."),
    ("Router-on-a-Stick, yoxsa L3 switch?", "Kiçik ofis və laboratoriya — Router-on-a-Stick (ucuz, bir kabel). Orta və böyük şəbəkə — L3 switch SVI-ləri (hardware routing, daha yüksək sürət, bir kabelin darboğazı yoxdur)."),
    ("Ən çox edilən səhvlər hansılardır?", "VLAN-ı yalnız bir switch-də yaratmaq; switch↔router portunu trunk etməmək; router-də fiziki portu no shutdown etməmək; encapsulation dot1Q-ni IP-dən sonra yazmağa çalışmaq və ya VLAN nömrəsini səhv yazmaq; trunk-ın iki tərəfində fərqli native VLAN; allowed siyahısını add-siz əvəz etmək; trunk portu show vlan brief-də axtarmaq."),
)

CAPTURE = (
    P(1, "0.000", "192.168.10.12", "192.168.30.20", "ICMP", 78, "Echo (ping) request — 802.1Q VLAN 10",
      ("Ethernet II", ("Destination: 00:0c:29:aa:10:01", "Source: 00:50:79:66:68:01", "Type: 802.1Q Virtual LAN (0x8100)")),
      ("802.1Q Virtual LAN", ("Priority: 0", "ID: 10")), ("IPv4", ("Source: 192.168.10.12", "Destination: 192.168.30.20", "TTL: 128"))),
    P(2, "0.002", "192.168.10.12", "192.168.30.20", "ICMP", 78, "Echo (ping) request — 802.1Q VLAN 30 (router-dən sonra)",
      ("Ethernet II", ("Destination: 00:50:79:66:68:30", "Source: 00:0c:29:aa:10:01", "Type: 802.1Q Virtual LAN (0x8100)")),
      ("802.1Q Virtual LAN", ("Priority: 0", "ID: 30")), ("IPv4", ("Source: 192.168.10.12", "Destination: 192.168.30.20", "TTL: 127"))),
    P(3, "0.004", "192.168.30.20", "192.168.10.12", "ICMP", 78, "Echo (ping) reply — 802.1Q VLAN 30",
      ("802.1Q Virtual LAN", ("ID: 30",)), ("IPv4", ("Source: 192.168.30.20", "Destination: 192.168.10.12", "TTL: 128"))),
    P(4, "0.006", "192.168.30.20", "192.168.10.12", "ICMP", 78, "Echo (ping) reply — 802.1Q VLAN 10 (router-dən sonra)",
      ("802.1Q Virtual LAN", ("ID: 10",)), ("IPv4", ("Source: 192.168.30.20", "Destination: 192.168.10.12", "TTL: 127"))),
    P(5, "12.100", "00:19:e8:a4:88:01", "01:00:0c:cc:cc:cc", "CDP", 410, "Device ID: SW1  Port ID: GigabitEthernet0/1",
      ("Ethernet II", ("Source: 00:19:e8:a4:88:01", "Destination: 01:00:0c:cc:cc:cc")),
      ("CDP", ("Device ID: SW1", "Port ID: GigabitEthernet0/1", "Platform: cisco WS-C2960-24TT-L", "Native VLAN: 99", "VTP Management Domain: (boş)"))),
    P(6, "83460.010", "02:42:ac:11:00:17", "01:00:0c:cc:cc:cc", "DTP", 60, "Dynamic Trunk Protocol — Status: DESIRABLE, Trunk type: 802.1Q",
      ("Ethernet II", ("Source: 02:42:ac:11:00:17", "Destination: 01:00:0c:cc:cc:cc")),
      ("DTP", ("Version: 1", "Domain: (boş)", "Status: 0x03 (Access/Desirable)", "DTP type: 802.1Q", "Neighbor: 02:42:ac:11:00:17"))),
    P(7, "83461.012", "00:19:e8:a4:88:11", "01:00:0c:cc:cc:cc", "DTP", 60, "Dynamic Trunk Protocol — Status: TRUNK/DESIRABLE (SW1 Fa0/17 cavabı)",
      ("Ethernet II", ("Source: 00:19:e8:a4:88:11", "Destination: 01:00:0c:cc:cc:cc")), ("DTP", ("Status: 0x83 (Trunk/Desirable)", "DTP type: 802.1Q"))),
    P(8, "83470.300", "192.168.10.77", "10.99.0.2", "TCP", 70, "51544 → 22 [SYN] — 802.1Q VLAN 100 (trunk portundan management VLAN-a)",
      ("Ethernet II", ("Source: 02:42:ac:11:00:17", "Type: 802.1Q Virtual LAN (0x8100)")), ("802.1Q Virtual LAN", ("ID: 100",)),
      ("IPv4", ("Source: 192.168.10.77", "Destination: 10.99.0.2")), ("TCP", ("Source port: 51544", "Destination port: 22", "Flags: SYN"))),
    P(9, "83475.900", "192.168.10.77", "192.168.40.15", "ICMP", 82, "Echo (ping) request — double-tagged 802.1Q (1 → 40)",
      ("Ethernet II", ("Source: 02:42:ac:11:00:17", "Type: 802.1Q Virtual LAN (0x8100)")), ("802.1Q Virtual LAN", ("ID: 1", "(xarici tag — native VLAN)")),
      ("802.1Q Virtual LAN", ("ID: 40", "(daxili tag — hədəf VLAN)")), ("IPv4", ("Source: 192.168.10.77", "Destination: 192.168.40.15"))),
)

LAB = (
    T("v1", "cli", "SW1-də show vlan brief: PRINTERS VLAN-ında (40) hansı port var?", "Fa0/3 (PRINTER-1) VLAN 40-dadır. Trunk portlar (Gi0/1, Fa0/17) bu siyahıda görünmür.",
      accept=("fa0/3", "fastethernet0/3", "f0/3", "fastethernet 0/3"), hint="Cisco CLI: show vlan brief"),
    T("v2", "cli", "show interfaces status: PC-FIN-07 (maliyyə kompüteri) hansı VLAN-dadır?", "Fa0/12 PC-FIN-07 VLAN 30-dadır — bu GUEST VLAN-dır. Masa köçürülməsindən sonra port düzəldilməyib: maliyyə PC-si qonaqlarla eyni seqmentdədir.",
      accept=("30", "vlan 30", "vlan30", "guest"), hint="show interfaces status → Vlan sütunu"),
    T("v3", "cli", "Fa0/12-ni USERS VLAN-ına qaytarmaq üçün interfeys rejimində hansı əmri yazırsınız? (Sonra show vlan brief ilə yoxlayın.)",
      "conf t → interface fa0/12 → switchport access vlan 10 → end. show vlan brief-də GUEST (30) boş qalır, Fa0/12 USERS-də görünür.",
      accept=("switchport access vlan 10",), hint="Lab CLI-də özünüz yazıb nəticəni görün"),
    T("v4", "cli", "show interfaces trunk: router-ə gedən Gi0/1 trunk-ının native VLAN-ı neçədir?", "Gi0/1 — on, 802.1q, native 99 (istifadəsiz ayrıca VLAN — düzgün təcrübə).", accept=("99", "vlan 99"), hint="show interfaces trunk"),
    T("v5", "cli", "Gi0/1 trunk-ından hansı VLAN-lar keçə bilər?", "Vlans allowed on trunk: 10,30,40,99 — yalnız lazımi VLAN-lar.", accept=("10,30,40,99", "10, 30, 40, 99"), hint="show interfaces trunk → Vlans allowed on trunk"),
    T("v6", "cli", "show interfaces trunk-da olmamalı olan ikinci trunk hansı portdadır?", "Fa0/17 (KONFRANS-OTAQ) — mode desirable, native 1. İstifadəçi rozetkası trunk olmamalıdır: switch spoofing / VLAN hopping əlaməti.",
      accept=("fa0/17", "fastethernet0/17", "f0/17", "fastethernet 0/17"), hint="show interfaces trunk"),
    T("v7", "cli", "show interfaces fa0/17 switchport: Administrative Mode nədir?", "dynamic desirable — DTP aktivdir (Negotiation of Trunking: On); qarşı tərəf DTP göndərəndə port trunk-a çevrilir.",
      accept=("dynamic desirable", "desirable"), hint="show interfaces fa0/17 switchport"),
    T("v8", "cli", "show logging: Fa0/17 saat neçədə trunk-a çevrilib? (SS:DD)", "*Dec 14 23:11:04 %DTP-5-TRUNKPORTON — gecə, iş saatından kənar; ardınca 192.168.10.77-dən SSH login cəhdləri.",
      accept=("23:11", "23:11:04"), hint="show logging → DTP-5-TRUNKPORTON"),
    T("v9", "cli", "Fa0/17-ni təhlükəsiz etmək üçün hansı əmr cütü düzgündür?", "Access rejimi DTP-ni dayandırır, nonegotiate DTP mesajlarını tamamilə söndürür. CLI-də yazıb show interfaces trunk ilə Fa0/17-nin itdiyini yoxlayın.",
      options=("switchport mode dynamic auto", "switchport mode access + switchport nonegotiate", "switchport trunk native vlan 1", "spanning-tree portfast"), correct=1),
    T("v10", "capture", "Paket 1 trunk-dan hansı VLAN ID ilə keçir?", "802.1Q başlığında ID: 10 — router-ə gedən yolda mənbə VLAN-ı. (V1 tapşırığı.)", accept=("10", "vlan 10"), hint="Filtr: vlan"),
    T("v11", "capture", "Paket 2-də (router-dən sonra) VLAN ID və TTL nədir?", "ID 30, TTL 127 — router frame-i yeni tag ilə eyni kabeldən geri göndərib və TTL-i 1 azaldıb (Router-on-a-Stick).",
      options=("ID 10, TTL 128", "ID 30, TTL 127", "ID 30, TTL 128", "Tag yoxdur, TTL 127"), correct=1, hint="Filtr: vlan.id == 30"),
    T("v12", "capture", "Paket 5-də (CDP) SW1 qonşuya hansı native VLAN-ı elan edir?", "CDP Native VLAN: 99. Qarşı tərəf fərqli dəyər görsə, NATIVE_VLAN_MISMATCH yazacaq.", accept=("99",), hint="Filtr: cdp"),
    T("v13", "capture", "Paket 6–9: 02:42:ac:11:00:17 MAC-ı ilə cihaz nə edir?", "Əvvəl DTP Desirable göndərib portu trunk-a çevirir (6–7), sonra tag-lı frame ilə management VLAN 100-ə SSH açmağa çalışır (8) və double-tagged (1 → 40) frame göndərir (9). MAC-ın 02 ilə başlaması locally administered — virtual maşın/alət.",
      options=("Adi printer trafiki", "DTP ilə trunk qurub VLAN hopping edir (switch spoofing + double tagging)", "STP root seçkisi", "DHCP sorğusu"), correct=1, hint="Filtr: dtp, sonra vlan"),
    T("v14", "capture", "Paket 9-da hədəf (daxili) VLAN ID neçədir?", "Xarici tag 1 (native), daxili tag 40 (PRINTERS). Birinci switch xarici tag-ı silir, ikincisi daxili tag ilə frame-i VLAN 40-a çatdırır — birtərəfli.", accept=("40",), hint="Paket 9 → ikinci 802.1Q bölməsi"),
    T("v15", "evidence", "Fa0/5 portu hansı VLAN-dadır?", "Fa0/5 VLAN 20 (IT) sətrindədir. (V1 tapşırığı.)", accept=("20", "vlan 20", "vlan20"),
      evidence="SW1# show vlan brief\nVLAN Name        Status    Ports\n1    default     active    Fa0/10, Fa0/11\n10   SATIS       active    Fa0/1, Fa0/2, Fa0/3\n20   IT          active    Fa0/4, Fa0/5, Fa0/6"),
    T("v16", "evidence", "Break/Fix #9A: SW2-də PC3-ün portunda yazılmalı əmr?", "Fa0/1 VLAN 20-dədir, PC3 isə 192.168.10.0/24-dədir: interfeys rejimində switchport access vlan 10.",
      accept=("switchport access vlan 10",),
      evidence="SW2# show vlan brief\nVLAN Name        Status    Ports\n1    default     active    Fa0/3, Fa0/4, ...\n10   SALES       active\n20   IT          active    Fa0/1, Fa0/2\n99   NATIVE      active\n\nPC3: 192.168.10.12/24, GW 192.168.10.1\nPC1 → 192.168.20.11 ✅   PC1 → 192.168.10.12 ❌ Request timed out"),
    T("v17", "evidence", "Incident #9: kök səbəb nədir?", "Gi0/1 (router-ə) access VLAN 1-dədir — show interfaces trunk boşdur. Subinterfeyslər tag-lı (10, 20) frame gözləyir. Həll: interface gi0/1 → switchport mode trunk.",
      options=("R1-də subinterfeys yoxdur", "SW1-in router-ə gedən portu (Gi0/1) trunk deyil — access VLAN 1-dədir", "PC-lər səhv VLAN-dadır", "Static route yoxdur"), correct=1,
      evidence="SW1#show vlan brief\nVLAN Name     Status    Ports\n1    default  active    Gi0/1, Gi0/2\n10   SALES    active    Fa0/1, Fa0/2\n20   IT       active    Fa0/11, Fa0/12\nSW1#show interfaces trunk\nSW1#\n\n"
               "R1#show ip interface brief\nGigabitEthernet0/0      unassigned      YES unset  up   up\nGigabitEthernet0/0.10   192.168.10.1    YES manual up   up\nGigabitEthernet0/0.20   192.168.20.1    YES manual up   up"),
)

SOC = Soc(
    "Konfrans otağından VLAN hopping",
    "Səhər 08:30. Gecə növbəsi SIEM-də iki xəbərdarlıq buraxıb: SW1-də portun trunk-a keçməsi və management VLAN-ındakı switch-lərə çoxlu SSH cəhdi. Switch, NetFlow, DHCP və AAA sübutlarına baxın: hansı port, hansı cihaz, nə əldə edilib və nə etmək lazımdır?",
    (
        ("SW1 syslog (sintetik)",
         "Dec 14 23:10:58 %LINK-3-UPDOWN: Interface FastEthernet0/17, changed state to up\nDec 14 23:11:04 %DTP-5-TRUNKPORTON: Port Fa0/17 has become dot1q trunk\n"
         "Dec 14 23:11:06 %CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on FastEthernet0/17 (1), with UNKNOWN FastEthernet0 (99).\nDec 15 01:52:30 %LINK-3-UPDOWN: Interface FastEthernet0/17, changed state to down"),
        ("Management switch-lər — SSH auth (sintetik)",
         "23:14:40–23:41:12  SW1, SW2, SW3 (10.99.0.1–3):22  Source 192.168.10.77  LOGIN_FAILED ×212 (user: admin, cisco, root, netadmin)\n"
         "23:41:20  SW3 (10.99.0.3)  %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: cisco] [Source: 192.168.10.77]\n"
         "23:42:05  SW3  %PARSER-5-CFGLOG_LOGGEDCMD: User:cisco logged command: show running-config\n23:43:10  SW3  %PARSER-5-CFGLOG_LOGGEDCMD: User:cisco logged command: copy running-config tftp://192.168.10.77/sw3.cfg"),
        ("NetFlow (sintetik)",
         "23:11:30–23:41  192.168.10.77 → 10.99.0.0/24 tcp/22 flows=212\n23:43:11  10.99.0.3 → 192.168.10.77 udp/69 (TFTP) 1 flow, 9.8 KB\n23:20–23:40  192.168.10.77 → 192.168.40.0/24 icmp + tcp/9100 (printerlər)"),
        ("DHCP və asset (sintetik)",
         "DHCPACK 192.168.10.77 → 02:42:ac:11:00:17 hostname \"kali-vm\" (Fa0/17)\nFa0/17 = KONFRANS-OTAQ rozetkası, 3-cü mərtəbə; giriş kartı logu: 22:58 \"Ziyarətçi kartı V-114\"\n"
         "SW3 hesabları: cisco (default, \"silinəcək\" — change ticket açıq qalıb)"),
    ),
    (
        T("q1", "evidence", "Hücum hansı switch portundan başlayıb?", "SW1 Fa0/17 (konfrans otağı) 23:11-də DTP ilə trunk-a çevrilib.", accept=("fa0/17", "fastethernet0/17", "f0/17")),
        T("q2", "evidence", "Bu hansı texnikadır?", "Port dynamic desirable idi; cihaz DTP göndərib trunk qurdu və tag-lı frame-lərlə management VLAN-a çıxdı — switch spoofing (VLAN hopping).",
          options=("ARP spoofing", "Switch spoofing (DTP ilə VLAN hopping)", "DHCP starvation", "MAC flooding"), correct=1),
        T("q3", "evidence", "Hücumçu hansı switch-ə uğurla daxil olub və hansı hesabla?", "23:41:20 SW3-ə cisco hesabı ilə — silinməli olan default hesab.",
          options=("SW1, admin", "SW3, cisco (default hesab)", "SW2, netadmin", "Heç birinə — hamısı uğursuz"), correct=1),
        T("q4", "evidence", "Nə çıxarılıb?", "SW3-ün running-config-i TFTP ilə 192.168.10.77-yə kopyalanıb (9.8 KB) — parol hash-ləri, SNMP community-lər, topologiya məlumatı.",
          options=("Heç nə", "SW3-ün konfiqurasiya faylı (TFTP ilə 192.168.10.77-yə)", "Printer sənədləri", "DHCP bazası"), correct=1),
        T("q5", "evidence", "Düzgün cavab addımları hansıdır?", "Port bağlanır və bütün access portlar sərtləşdirilir; ələ keçmiş SW3 konfiqurasiyasındakı bütün sirlər dəyişdirilir; default hesablar silinir; management girişi məhdudlaşdırılır; fiziki təhlükəsizlik və eskalasiya.",
          options=("Yalnız 192.168.10.77-ni bloklamaq",
                   "Fa0/17-ni access + nonegotiate + shutdown etmək və bütün istifadəçi portlarında DTP-ni söndürmək; SW3-də cisco hesabını silmək, bütün parolları, enable secret, SNMP community və açarları dəyişmək (konfiq sızıb); management VLAN-a SSH-ı yalnız admin jump host-dan ACL ilə icazə vermək; printerlərə edilənləri yoxlamaq; ziyarətçi kartı V-114 və kamera qeydləri üçün fiziki təhlükəsizliyə müraciət; eskalasiya",
                   "SW3-ü yenidən yükləmək", "Native VLAN-ı 1-ə qaytarmaq"), correct=1),
    ),
    "Zaman xəttini, istifadə olunan zəiflikləri (DTP desirable, default hesab, açıq management), sızan məlumatı və təcili + uzunmüddətli addımları yazın.",
    "22:58 ziyarətçi kartı V-114 ilə 3-cü mərtəbəyə giriş; 23:10 konfrans otağının Fa0/17 rozetkasına \"kali-vm\" (MAC 02:42:ac:11:00:17, locally administered, DHCP 192.168.10.77) qoşuldu. Port dynamic desirable idi — 23:11 DTP ilə dot1q trunk quruldu (native mismatch xəbərdarlığı da gəldi). "
    "23:14–23:41 tag-lı frame-lərlə management VLAN-a (10.99.0.0/24) 212 SSH cəhdi; 23:41 SW3-ə default cisco hesabı ilə uğurlu giriş, show running-config və copy running-config tftp://192.168.10.77 — konfiqurasiya (parol hash-ləri, SNMP community-lər, topologiya) sızdı. Paralel olaraq printer VLAN-ı (40) yoxlanılıb. 01:52 cihaz ayrıldı.\n"
    "Zəifliklər: istifadəçi portunda DTP desirable və native VLAN 1; default hesabın silinməməsi; management VLAN-a istifadəçi seqmentindən çıxışın filtrlənməməsi; nəzarətsiz fiziki giriş.\n"
    "Addımlar: 1) Fa0/17 access + nonegotiate + shutdown, bütün switch-lərdə istifadəçi portlarının auditi (mode access, nonegotiate, istifadəsiz portlar park VLAN + shutdown), 802.1X planı; 2) SW3 ələ keçmiş sayılır — cisco hesabını silmək, bütün yerli parolları, enable secret, SNMP community və SSH açarlarını dəyişmək, eyni sirlərin digər cihazlarda istifadəsini yoxlamaq; "
    "3) management VLAN-a SSH-ı yalnız admin jump host-dan ACL ilə; 4) printerlərə edilən əməliyyatları və konfiqurasiya dəyişikliklərini (AAA) yoxlamaq; 5) fiziki təhlükəsizlik (kart V-114, kameralar) və IR/rəhbərliyə eskalasiya.",
    ("Port: SW1 Fa0/17, DTP desirable → trunk", "Texnika: switch spoofing (VLAN hopping)", "SW3-ə default cisco hesabı ilə giriş, konfiq TFTP ilə sızıb", "DTP söndür, sirləri dəyiş, management ACL, fiziki təhlükəsizlik"),
)

MODULE = TrackModule(
    key="vlan-routing", num=15, category="enterprise", title="VLAN & Trunk", title_az="VLAN və Trunk", icon="🧩",
    summary="VLAN və broadcast domain, access/trunk portlar və 802.1Q tag, native və allowed VLAN-lar, DTP, Router-on-a-Stick və L3 switch SVI, Laboratoriya 9A, seqmentasiya və ACL, "
            "troubleshooting, Break/Fix #9A, Incident #9, VLAN hopping (switch spoofing, double tagging) və switch loglarının SOC analizi.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=CAPTURE, cli="sw1",
    real_tools=(("Cisco CLI", "show vlan brief", "VLAN-lar və access portlar"), ("Cisco CLI", "show interfaces trunk", "Trunk portlar, native və icazəli VLAN-lar"),
                ("Cisco CLI", "show interfaces fa0/17 switchport", "Portun administrativ/operativ rejimi və DTP"), ("Cisco CLI", "show logging", "DTP, CDP, login və konfiqurasiya qeydləri"),
                ("Wireshark", "vlan  |  vlan.id == 10  |  dtp  |  cdp", "802.1Q tag-lı frame-lər (trunk-da capture), DTP və CDP")),
    soc=SOC, platform=(("Learning: SIEM", "/learning/topics/siem"),),
)

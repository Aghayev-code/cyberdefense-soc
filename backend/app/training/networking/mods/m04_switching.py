"""Module 4: Hub vs Switch (from the artifact topic 2: hub, switch, collision and broadcast domains, MAC learning,
flooding/forwarding/filtering, STP intro, port security, lab 2, SOC view, break/fix, incident; plus new material).
All addresses, MACs and logs are synthetic lab data."""
from __future__ import annotations

from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.track import Soc, TrackModule

HUB = L(
    "hub", "Hub nədir?",
    "Hub Layer 1 cihazıdır: gələn siqnalı bütün digər portlara təkrarlayır, MAC ünvanını tanımır, half duplex işləyir.",
    [
        S("Sadə məntiq",
          "Hub və switch bir LAN daxilində çoxlu cihazı bir nöqtədə birləşdirən cihazlardır. Hub \"kor\" təkrarlayıcıdır (Layer 1), switch isə MAC ünvanlarını oxuyan \"ağıllı\" paylayıcıdır (Layer 2).\n"
          "Nə üçün yaradılıb? İki kompüteri kabel ilə birləşdirmək asandır, amma 30 kompüteri? Hər cihazı hər cihaza kabel ilə bağlamaq mümkün deyil — mərkəzi birləşmə nöqtəsi lazımdır.\n"
          "Hansı problemi həll edir? Switch hub-ın problemlərini həll etdi: toqquşmalar (collision), paylaşılan sürət və məxfiliyin olmaması. Hər port ayrıca \"özəl yol\" oldu.\n"
          "Olmasaydı? Hər ofis kompüteri qonşusunun bütün trafikini görərdi, 20+ cihazda şəbəkə toqquşmalardan \"boğulardı\", sürət cihaz sayına bölünərdi.",
          "Hub otaqda meqafonla danışan adam kimidir: \"Əli, sənə məktub var!\" — bütün otaq eşidir, hamı işini dayandırıb dinləyir, yalnız Əli məktubu götürür. İki nəfər eyni anda meqafona danışsa, heç nə başa düşülmür (collision). "
          "Switch isə ofisin katibəsidir: hər işçinin hansı otaqda oturduğunu dəftərinə (MAC Address Table) yazıb və məktubu birbaşa həmin otağa aparır. Yeni işçinin otağını bilmirsə, bir dəfə hamıdan soruşur (flooding), cavabdan sonra dəftərə yazır.",
          "Switch Modul 1 və 3-dəki MAC ünvanları və frame-lərlə işləyir. Switch-in bölə bilmədiyi broadcast domain-i router (Modul 7) və VLAN (Modul 15) bölür. ARP olmadan heç bir IP kommunikasiyası mümkün deyil (Modul 5)."),
        S("Hub-ın xüsusiyyətləri",
          "Hub çoxportlu Layer 1 təkrarlayıcıdır (multiport repeater). Bir portdan gələn elektrik siqnalını gücləndirib gələn port istisna olmaqla bütün portlara göndərir. Hub:\n"
          "• MAC ünvanını oxumur (bu, onun \"başa düşdüyü\" layer deyil);\n• yaddaşı (cədvəli) yoxdur;\n• bütün portlar bir collision domain və bir broadcast domain təşkil edir;\n"
          "• half duplex işləyir — eyni anda yalnız bir cihaz göndərə bilər;\n• bant genişliyi paylaşılır: 100 Mbps hub-da 10 cihaz varsa, hər birinə orta hesabla ~10 Mbps düşür.\n"
          "Hub-lar bu gün praktiki olaraq istifadə edilmir; tədris və bəzi köhnə sənaye sistemlərində rast gəlinir.",
          "Hub bir nəfər danışanda hamının eşitdiyi otaqdır.",
          code="Hub: bir nəfər danışır — hamı eşidir\n1. PC0 → Hub0       PC0 PC1-ə paket göndərir.\n2. Hub0 → PC1 + PC2  Hub paketi bütün portlara kopyalayır — PC2 də alır.\n3. PC2 ✕            PC2 Dst MAC-ın ona aid olmadığını görür və paketi atır.",
          note="SOC baxışı: hub-a qoşulan hər cihaz bütün trafiki görür. Köhnə şəbəkədə hub tapılması məxfilik riskidir; müasir şəbəkədə isə trafiki izləmək üçün switch-də SPAN portu və ya TAP istifadə olunur.", kind="soc"),
    ],
    [
        Q("q1", "Hub hansı OSI layer-də işləyir?", ["Layer 1", "Layer 2", "Layer 3", "Layer 4"], 0, "Hub yalnız siqnalı təkrarlayır — Physical layer."),
        Q("q2", "100 Mbps hub-a 10 aktiv cihaz qoşulub. Hər birinə orta hesabla nə qədər düşür?", ["100 Mbps", "~10 Mbps", "1 Gbps", "50 Mbps"], 1, "Hub-da bant genişliyi paylaşılır: 100 / 10 ≈ 10 Mbps."),
        Q("q3", "Hub-da PC0 → PC1 göndərilən frame-i PC2 alırmı?", ["Xeyr, heç vaxt", "Bəli, hub hamıya göndərir; PC2 onu atır", "Yalnız broadcast olsa", "Yalnız gecə"], 1, "Hub hədəfə baxmır, siqnalı bütün portlara təkrarlayır."),
    ],
    [PT("t2-a", "Hub-ın hamıya göndərdiyini Simulation-da gör", "ok", [
        ("do", "Yeni fayl: Network Devices → Hubs → Hub-PT qoyun, 3 PC-ni Straight-Through ilə Port 0, Port 1, Port 2-yə qoşun."),
        ("do", "IP-lər: PC0 192.168.1.10, PC1 192.168.1.20, PC2 192.168.1.30, mask 255.255.255.0."),
        ("sim", "Simulation → Edit Filters → yalnız ICMP. PC0-dan ping 192.168.1.20 (və ya Add Simple PDU zərfi ilə PC0 → PC1)."),
        ("sim", "Capture/Forward ilə 1 addım irəliləyin."),
        ("look", "Hub0-dan çıxan iki zərf görünür: biri PC1-ə, biri PC2-yə. PC2-dəki zərfdə qırmızı ✕ (paket atıldı) görünür."),
    ], "Hub paketi hədəfdən asılı olmayaraq hamıya göndərdi.")],
)

SWITCH = L(
    "switch", "Switch nədir?",
    "Switch Layer 2 cihazıdır: MAC Address Table qurur və frame-i yalnız hədəf porta göndərir. Hər port full duplex işləyir.",
    [
        S("Switch-in xüsusiyyətləri",
          "Switch hər frame-in Destination MAC ünvanını oxuyur və onu yalnız hədəfin qoşulduğu porta göndərir. Bunun üçün MAC Address Table (Cisco terminologiyasında CAM table — Content Addressable Memory) saxlayır. Switch-də:\n"
          "• hər port ayrı collision domain-dir;\n• portlar full duplex işləyir (göndərmə və qəbul eyni anda);\n• hər port tam sürət alır (dedicated bandwidth);\n• bütün portlar yenə də bir broadcast domain-dir (VLAN konfiqurasiya edilməyibsə).\n"
          "Managed vs unmanaged: evdəki kiçik \"plug-and-play\" switch-lər idarə olunmur (unmanaged). Şirkətlərdə istifadə olunan Cisco 2960 kimi managed switch-lərdə CLI, VLAN, port security, SPAN, SNMP və s. var.",
          "Switch katibədir: məktubu yalnız ünvan sahibinin otağına aparır.",
          "Ofisdə 48 portlu access switch hər mərtəbədəki kompüterləri, telefonları və printerləri birləşdirir.",
          code="Switch: yalnız hədəfə\n1. PC0 → Switch0   PC0 PC1-ə frame göndərir.\n2. Switch0 → PC1   Switch MAC cədvəlinə baxır və frame-i yalnız PC1-in portuna verir.\n3. PC2 —           PC2 heç nə almır — trafik ondan təcrid olunub."),
        S("Switch-in əsas CLI əmrləri (ilk baxış)",
          "Cisco switch-ə console və ya SSH ilə daxil olduqda rejimlər belədir: Switch> (user EXEC) → enable → Switch# (privileged EXEC) → configure terminal → Switch(config)#. Bu modulun laboratoriyasında platformanın Cisco CLI simulyatorundan istifadə edəcəksiniz.",
          "CLI switch-in \"idarə paneli\"dir: göstərmək üçün show, dəyişmək üçün configure.",
          code="Switch> enable\nSwitch# show mac address-table          ! MAC cədvəli\nSwitch# show interfaces status          ! portlar: connected/notconnect, VLAN, duplex, speed\nSwitch# show interfaces fa0/1           ! bir portun detalları və xəta sayğacları\nSwitch# show vlan brief                 ! VLAN-lar və portları\nSwitch# show spanning-tree              ! STP vəziyyəti\nSwitch# show port-security              ! port security vəziyyəti",
          note="Modul 4-ün Praktiki laboratoriyasında bu əmrləri sintetik SW1 üzərində özünüz işlədəcəksiniz.", kind="tip"),
    ],
    [
        Q("q1", "Switch qərarı nəyə görə verir?", ["Source IP", "Destination MAC", "TCP portu", "TTL"], 1, "Switch L2 cihazıdır və frame-in hədəf MAC ünvanına baxır."),
        Q("q2", "VLAN-sız 24 portlu switch-də neçə broadcast domain var?", ["24", "1", "2", "12"], 1, "VLAN konfiqurasiya edilməyibsə bütün portlar bir broadcast domain-dir."),
        Q("q3", "CAM table nədir?", ["Kamera cədvəli", "Switch-in MAC Address Table-ı", "Routing cədvəli", "ARP cədvəli"], 1, "Cisco switch-lərdə MAC cədvəli CAM (Content Addressable Memory) table adlanır."),
    ],
    [PT("t2-b", "Eyni təcrübəni switch ilə təkrarla", "ok", [
        ("do", "Hub-ın yanına 2960 switch qoyun, 3 yeni PC (192.168.1.40, .50, .60) qoşun."),
        ("do", "Realtime rejimində PC3-dən ping 192.168.1.50 edin (MAC cədvəli dolsun)."),
        ("sim", "Simulation → filter ICMP → PC3 → PC4 Add Simple PDU."),
        ("look", "Switch-dən yalnız bir zərf çıxır — PC4-ə. PC5-ə heç nə getmir."),
    ], "Switch hub-dan fərqli olaraq paketi yalnız hədəfə göndərir.")],
)

COMPARE = L(
    "hub-vs-switch", "Hub və switch arasındakı fərqlər",
    "Hub — L1, hamıya, half duplex, 1 collision domain. Switch — L2, yalnız hədəfə, full duplex, hər port ayrı collision domain.",
    [
        S("Müqayisə cədvəli",
          "Fərqi bir cümlə ilə: hub-da 4 PC varsa — 1 collision domain, 1 broadcast domain. 4 portlu switch-də — 4 collision domain, yenə 1 broadcast domain.",
          "Hub meqafon, switch katibə.",
          table=[["Xüsusiyyət", "Hub", "Switch"],
                 ["OSI layer", "Layer 1 (Physical)", "Layer 2 (Data Link)"], ["Qərar əsası", "Heç bir qərar vermir", "Destination MAC ünvanı"],
                 ["Yaddaş", "Yoxdur", "MAC Address Table"], ["Unicast frame-i haraya göndərir?", "Bütün portlara", "Yalnız hədəf porta (tanış MAC)"],
                 ["Broadcast", "Bütün portlara", "Bütün portlara (eyni VLAN-da)"], ["Collision domain", "Bütün hub = 1", "Hər port = 1"],
                 ["Broadcast domain", "1", "1 (VLAN-sız), hər VLAN = 1"], ["Duplex", "Half", "Full (və half dəstəyi)"],
                 ["Bant genişliyi", "Paylaşılan", "Hər porta ayrılmış"], ["Təhlükəsizlik", "Hər kəs hər şeyi görür", "Trafik ayrılır (amma ARP spoofing / MAC flooding riskləri var)"],
                 ["Packet Tracer cihazı", "Hub-PT", "2960-24TT, 3560 və s."]]),
    ],
    [
        Q("q1", "4 portlu switch-ə 4 PC qoşulub. Neçə collision domain var?", ["1", "2", "4", "0"], 2, "Switch-də hər port ayrı collision domain-dir."),
        Q("q2", "Hub-a 4 PC qoşulub. Neçə broadcast domain var?", ["1", "4", "0", "2"], 0, "Hub bütün portları bir broadcast (və collision) domain edir."),
        Q("q3", "Hansı cihazın CLI-si (idarəetməsi) var?", ["Hub-PT", "2960 switch", "Hər ikisinin", "Heç birinin"], 1, "Managed switch-in CLI-si var, hub isə idarə olunmur."),
    ],
    [PT("t2-c", "Hub və switch-i yan-yana müqayisə cədvəli ilə yoxla", "ok", [
        ("do", "Əvvəlki iki topologiyanı bir faylda saxlayın (hub tərəfi + switch tərəfi)."),
        ("sim", "Simulation-da hər iki tərəfdə eyni anda bir ping (Add Simple PDU) yaradın və Capture/Forward edin."),
        ("look", "Hub tərəfində zərflər hamıya, switch tərəfində yalnız hədəfə gedir."),
        ("cmd", "Switch0> enable  →  Switch0# show mac address-table"),
        ("look", "Switch-in MAC cədvəli var; Hub-a klikləyəndə isə CLI tabı yoxdur — hub idarə olunmur."),
    ], "Hub ilə switch arasındakı 3 əsas fərqi öz gözünüzlə gördünüz: göndərmə üsulu, MAC cədvəli, idarəetmə.")],
)

COLLISION = L(
    "collision-domain", "Collision domain (toqquşma sahəsi) və CSMA/CD",
    "Collision domain eyni anda göndərilən siqnalların toqquşa biləcəyi sahədir. Hub-da bütün portlar bir sahədir; switch-də hər port ayrıca sahədir.",
    [
        S("Toqquşma və CSMA/CD",
          "Collision domain iki cihazın eyni anda göndərdiyi siqnalların toqquşa biləcəyi şəbəkə hissəsidir. Toqquşmada hər iki frame korlanır, cihazlar jam siqnalı göndərir və təsadüfi müddət gözləyib (backoff) yenidən cəhd edir. Bu mexanizm CSMA/CD (Carrier Sense Multiple Access with Collision Detection) adlanır:\n"
          "• Carrier Sense — göndərməzdən əvvəl xəttə qulaq as: kimsə danışırmı?\n• Multiple Access — hamı eyni mühiti paylaşır.\n• Collision Detection — toqquşma olarsa, aşkar et, jam siqnalı göndər, təsadüfi gözlə, təkrarla.\n"
          "• Hub: bütün portlar → 1 collision domain.\n• Switch: hər port → ayrı collision domain (full duplex-də toqquşma ümumiyyətlə olmur).\n• Router: hər interfeys → ayrı collision domain.",
          "İclasda iki nəfər eyni anda danışmağa başlayır, ikisi də susur, bir az gözləyib yenidən başlayır — bu, CSMA/CD-dir.",
          code="Hub-da collision\n1. PC0 → Hub0   Frame A: PC0 göndərir...\n2. PC1 → Hub0   Frame B: ...eyni anda PC1 də göndərir.\n3. Hub0 💥      İki siqnal toqquşur — collision. Hər iki cihaz gözləyib yenidən göndərir (CSMA/CD).",
          note="Müasir switch portlarında (full duplex) collision sayğacı 0 olmalıdır. Switch portunda collision və ya late collision artırsa, ilk şübhə duplex mismatch-dir (Modul 3).", kind="warn"),
    ],
    [
        Q("q1", "CSMA/CD-də \"CD\" nə deməkdir?", ["Compact Disc", "Collision Detection", "Carrier Delay", "Cable Distance"], 1, "Collision Detection — toqquşmanın aşkarlanması."),
        Q("q2", "Toqquşmadan sonra cihazlar nə edir?", ["Dərhal yenidən göndərir", "Jam siqnalı göndərir və təsadüfi müddət gözləyib təkrar edir", "Şəbəkədən ayrılır", "IP-ni dəyişir"], 1, "Təsadüfi gözləmə (backoff) eyni anda yenidən toqquşmanın qarşısını alır."),
        Q("q3", "Router-in hər interfeysi neçə collision domain-dir?", ["Hamısı birlikdə 1", "Hər interfeys ayrıca 1", "0", "Interfeys sayının yarısı"], 1, "Router (switch kimi) hər interfeysi ayrıca collision domain edir."),
    ],
    [PT("t2-d", "Hub-da collision-u Simulation-da tut", "lim", [
        ("do", "Hub topologiyasında Simulation rejimində eyni anda iki simple PDU yaradın: PC0 → PC1 və PC2 → PC1."),
        ("sim", "Event List-də hər iki paketin eyni Time dəyərində olduğuna baxın; Capture/Forward basın."),
        ("look", "Hub-da paketlərin toqquşduğunu (zərflərin üzərində alov/qırmızı işarə və Event List-də collision qeydi) görün."),
        ("do", "Eyni təcrübəni switch tərəfində edin."),
    ], "Hub-da collision baş verir, switch-də isə hər port ayrı collision domain olduğu üçün baş vermir.",
       "PT collision-u göstərir, amma real CSMA/CD gecikmə hesablamalarını sadələşdirir. Nəticə hər dəfə eyni alınmaya bilər — bir neçə dəfə yoxlayın.")],
)

BROADCAST = L(
    "broadcast-domain", "Broadcast domain (yayım sahəsi)",
    "Broadcast domain bir broadcast-ın (FFFF.FFFF.FFFF) çatdığı bütün cihazlardır. Switch broadcast-ı bütün portlara ötürür; broadcast-ı yalnız router (və ya VLAN) dayandırır.",
    [
        S("Broadcast domain",
          "Broadcast domain bir cihazın göndərdiyi broadcast frame-in (FFFF.FFFF.FFFF) çatdığı bütün cihazlar qrupudur. Hub və switch broadcast-ı ötürür; router broadcast-ı ötürmür — onu dayandırır. VLAN isə switch-i bir neçə məntiqi broadcast domain-ə bölür.\n"
          "Broadcast domain çox böyük olanda (yüzlərlə cihaz) ARP, DHCP və digər broadcast-lar hər cihazı lazımsız yükləyir. Ona görə böyük şəbəkələr VLAN-lara və subnet-lərə bölünür (Modul 6 və 15).",
          "Broadcast bina daxilindəki radio elanıdır: binanın hər otağında eşidilir, amma qonşu binaya keçmir (router).",
          code="Broadcast switch-i keçir, router-i keçmir\n1. PC0 → Switch0        PC0 ARP broadcast göndərir.\n2. Switch0 → PC1 + R1   Switch onu bütün portlara ötürür — router-in portuna da.\n3. R1 ⛔                Router broadcast-ı o biri şəbəkəyə ötürmür — broadcast domain burada bitir."),
        S("Domain-ləri saymaq məşqi",
          "Topologiya: router-in iki interfeysi var; birinə 8 portlu switch (5 PC), digərinə hub (3 PC) qoşulub.\n"
          "Collision domain-lər: switch tərəfdə 5 PC portu + switch–router linki = 6; hub tərəfdə hub-ın hamısı + router linki birlikdə = 1. Cəmi 7.\n"
          "Broadcast domain-lər: router-in hər interfeysi bir broadcast domain → 2.",
          "Qayda: hub collision domain-i bölmür; switch collision domain-i bölür, broadcast-ı yox; router hər ikisini bölür.",
          table=[["Cihaz", "Collision domain-i bölür?", "Broadcast domain-i bölür?"], ["Hub", "Xeyr", "Xeyr"], ["Switch", "Bəli (hər port)", "Xeyr (VLAN-sız)"],
                 ["Switch + VLAN", "Bəli", "Bəli (hər VLAN)"], ["Router", "Bəli", "Bəli (hər interfeys)"]]),
    ],
    [
        Q("q1", "Broadcast domain-i hansı cihaz bölür?", ["Hub", "Switch (VLAN-sız)", "Router", "Repeater"], 2, "Router broadcast-ı başqa interfeysə ötürmür."),
        Q("q2", "Router-in 3 interfeysinə 3 switch qoşulub. Neçə broadcast domain var?", ["1", "3", "6", "0"], 1, "Router-in hər interfeysi ayrı broadcast domain-dir."),
        Q("q3", "Router-in bir interfeysinə 8 portlu switch (5 PC), digərinə hub (3 PC) qoşulub. Cəmi neçə collision domain var?", ["2", "5", "7", "8"], 2, "Switch tərəf: 5 + 1 (router linki) = 6; hub tərəf: 1. Cəmi 7."),
    ],
    [PT("t2-e", "ARP broadcast-ın hara çatdığını izlə", "ok", [
        ("do", "Switch topologiyasında bütün PC-lərin ARP cache-ini təmizləyin (yeni fayl açmaq ən asanıdır və ya arp -d)."),
        ("sim", "Simulation → filter yalnız ARP. PC3-dən ping 192.168.1.50."),
        ("sim", "Capture/Forward bir dəfə basın."),
        ("look", "Switch ARP Request-i bütün digər portlara (PC4 və PC5) göndərir. ARP zərfinə klik → Layer 2: Dest MAC: FFFF.FFFF.FFFF."),
    ], "Switch bir broadcast domain-dir: broadcast hamıya çatır. Router (Modul 7) və VLAN (Modul 15) bunu bölür.")],
)

MAC_TABLE = L(
    "mac-table", "MAC Address Table və MAC learning",
    "Switch gələn frame-in Source MAC-ını və gəldiyi portu cədvələ yazır (learning). Cədvəl boş başlayır və trafik getdikcə dolur. Dinamik qeydlər 300 saniyə istifadə olunmasa silinir.",
    [
        S("Learning və aging",
          "MAC Address Table \"bu MAC ünvanı hansı portun arxasındadır?\" sualının cavabını saxlayan cədvəldir. Hər qeyddə: VLAN, MAC ünvanı, növ (DYNAMIC/STATIC), port.\n"
          "Learning (öyrənmə): switch hər gələn frame-in Source MAC ünvanına və giriş portuna baxır və cədvələ yazır. Yəni switch cihazları onlar danışanda öyrənir. Heç vaxt frame göndərməyən cihaz cədvəldə görünmür.\n"
          "Aging (köhnəlmə): dinamik qeyd default olaraq 300 saniyə (5 dəqiqə) istifadə olunmasa silinir — cihaz başqa porta keçərsə cədvəl özünü yeniləsin deyə.\n"
          "Bir portda çoxlu MAC görünməsi normaldır, əgər o port başqa switch-ə, IP telefona (arxasında PC) və ya virtualizasiya serverinə gedirsə. Adi istifadəçi portunda onlarla MAC isə şübhəlidir.",
          "Switch qonaq kitabı aparır: kim hansı qapıdan girib — qeyd edir.",
          code="Switch# show mac address-table\n          Mac Address Table\n-------------------------------------------\nVlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n   1    0001.6400.000a    DYNAMIC     Fa0/1\n   1    0001.6400.000c    DYNAMIC     Fa0/3\n   1    000c.29aa.1001    DYNAMIC     Gi0/1\nTotal Mac Addresses for this criterion: 3"),
        S("MAC learning addım-addım",
          "1. Cədvəl boşdur.\n2. PC-A-nın ARP Request-i Fa0/1-ə gəlir → switch 0001.6400.000A → Fa0/1 öyrənir.\n3. Destination broadcast-dır → flooding (Fa0/2, Fa0/3, Fa0/4).\n4. PC-C cavab verir → switch 0001.6400.000C → Fa0/3 öyrənir.\n"
          "5. Cavabın hədəfi (A) məlumdur → yalnız Fa0/1-ə forwarding, digər portlara filtering.\n6. ICMP paketləri artıq flood olunmur.\n7. Cədvəldə olmayan MAC-a frame → unknown unicast flooding.\n8. Cavabdan sonra D də öyrənilir. PC-B heç danışmadığı üçün cədvəldə yoxdur.",
          "Katibə yeni işçinin otağını yalnız o işçi ilk dəfə zəng edəndə öyrənir.",
          note="SOC baxışı: show mac address-table address <MAC> əmri şübhəli cihazın hansı fiziki porta qoşulduğunu tapmağın ən sürətli yoludur. Sonra patch panel vasitəsilə otağı tapmaq olar.", kind="soc"),
    ],
    [
        Q("q1", "Switch MAC cədvəlinə hansı ünvanı yazır?", ["Destination MAC", "Source MAC", "Source IP", "Destination IP"], 1, "Switch gələn frame-in Source MAC-ını və giriş portunu öyrənir."),
        Q("q2", "Cisco switch-də dinamik MAC qeydinin default aging müddəti nə qədərdir?", ["30 saniyə", "300 saniyə", "1 saat", "24 saat"], 1, "Default 300 saniyədir (5 dəqiqə)."),
        Q("q3", "PC5 qoşulub, amma heç nə göndərməyib. MAC cədvəlində görünürmü?", ["Bəli", "Xeyr — switch cihazı yalnız o danışanda öyrənir", "Yalnız static qeyd kimi", "Yalnız VLAN 1-də"], 1, "Learning Source MAC-a görədir; frame göndərməyən cihaz öyrənilmir."),
    ],
    [PT("t2-g", "MAC Address Table-ın dolmasını izlə", "ok", [
        ("cmd", "Switch0# clear mac address-table dynamic"),
        ("cmd", "Switch0# show mac address-table"),
        ("look", "Cədvəl boşdur (yalnız başlıq sətirləri)."),
        ("do", "PC3-dən ping 192.168.1.50 edin."),
        ("cmd", "Switch0# show mac address-table"),
        ("look", "İndi 2 sətir var: PC3-ün və PC4-ün MAC-ı, DYNAMIC tipi və port (Fa0/x). PC5 cədvəldə yoxdur — o hələ heç nə göndərməyib."),
    ], "Switch yalnız trafik göndərən cihazları öyrənir. Bonus: siçanı switch üzərində saxlayın (inspect) — PT bəzi versiyalarda cədvəli də göstərir.")],
)

FORWARDING = L(
    "forwarding", "Flooding, forwarding, filtering, unknown unicast",
    "Forwarding — hədəf MAC cədvəldə var → bir porta. Flooding — broadcast və ya unknown unicast → bütün portlara. Filtering — digər portlara göndərməmək; hədəf eyni portdadırsa frame atılır.",
    [
        S("Switch-in alqoritmi",
          "Switch hər frame üçün bu alqoritmi icra edir:\n"
          "1. Learn: Source MAC + giriş portu → cədvələ yaz (varsa, taymeri yenilə).\n"
          "2. Destination MAC broadcast/multicast-dırmı? → Flooding: gələn port istisna, eyni VLAN-dakı bütün portlara göndər.\n"
          "3. Destination MAC cədvəldə varmı?\n"
          "• Var və port giriş portundan fərqlidir → Forwarding: yalnız həmin porta göndər. Digər portlara göndərməmək — Filtering.\n"
          "• Var və port giriş portunun özüdür → frame-i at (hədəf eyni seqmentdədir, məs. hub arxasında).\n"
          "• Yoxdur → Unknown Unicast Flooding: bütün portlara göndər (hədəf cavab verəndə öyrəniləcək).",
          "Katibə: ünvanı bilirsə — birbaşa aparır (forwarding); bilmirsə — hamıdan soruşur (flooding); alan elə göndərənin otağındadırsa — heç yerə aparmır.",
          code="Üç qərar\n1. PC3 → Switch0 → PC4 + PC5   PC4-ün MAC-ı cədvəldə yoxdur → flooding.\n2. PC3 → Switch0 → PC4         MAC öyrənildikdən sonra → forwarding (yalnız PC4)."),
        S("Ötürmə üsulları",
          "• Store-and-forward — frame tam qəbul edilir, FCS yoxlanır, sonra ötürülür (Cisco 2960 default; zədəli frame-lər ötürülmür).\n• Cut-through — Destination MAC oxunan kimi ötürülməyə başlanır (daha az gecikmə, data mərkəzlərində).\n• Fragment-free — ilk 64 bayt (collision-un baş verə biləcəyi hissə) yoxlanır, sonra ötürülür.",
          "Store-and-forward poçtçunun məktubu tam oxuyub sonra göndərməsidir; cut-through isə zərfin üstündəki ünvanı görən kimi qaçmasıdır.",
          note="SOC baxışı: MAC flooding hücumunda hücumçu minlərlə saxta Source MAC göndərib cədvəli doldurur. Cədvəl dolanda switch bütün trafiki unknown unicast kimi flood edir və faktiki olaraq hub-a çevrilir — hücumçu başqalarının trafikini görə bilir. Müdafiə: port security (bu modulun sonuncu dərsi).", kind="soc"),
    ],
    [
        Q("q1", "Hədəf MAC cədvəldə yoxdursa, switch nə edir?", ["Frame-i atır", "Unknown unicast flooding — bütün portlara göndərir (gələn port istisna)", "Router-ə göndərir", "ARP göndərir"], 1, "Switch hədəfi tanımırsa frame-i flood edir; cavab gələndə öyrənir."),
        Q("q2", "Cisco 2960-ın default ötürmə üsulu hansıdır?", ["Cut-through", "Store-and-forward", "Fragment-free", "Broadcast"], 1, "2960 frame-i tam qəbul edib FCS-i yoxlayır."),
        Q("q3", "MAC flooding hücumunun məqsədi nədir?", ["Router-i söndürmək", "MAC cədvəlini doldurub switch-i flood rejiminə salmaq və trafiki görmək", "DNS-i dəyişmək", "IP konflikti yaratmaq"], 1, "Cədvəl dolanda switch hub kimi davranır."),
    ],
    [PT("t2-h", "Unknown unicast flooding-i yarat", "lim", [
        ("do", "PC3-dən PC4-ə bir dəfə ping edin (ARP cache dolsun)."),
        ("cmd", "Switch0# clear mac address-table dynamic"),
        ("sim", "Simulation → filter ICMP → PC3-dən yenidən ping 192.168.1.50."),
        ("look", "PC3 ARP göndərmir (cache-də var), amma switch PC4-ün MAC-ını bilmir → ICMP frame-i PC4 və PC5-ə göndərir (flooding)."),
        ("sim", "İkinci ICMP paketini izləyin."),
    ], "İkinci paket artıq yalnız PC4-ə gedir — switch cavabdan MAC-ı öyrəndi (forwarding).",
       "PT-də PC əvvəl ARP göndərdiyi üçün \"təmiz\" unknown unicast-ı görmək çətindir. Ən etibarlı yol: PC-lərin ARP cache-i doluyken switch-in MAC cədvəlini təmizləmək.")],
)

STP = L(
    "stp", "Spanning Tree (STP) — giriş səviyyəsi",
    "İki switch arasında iki kabel olsa, broadcast sonsuz dövr edər (broadcast storm). STP ehtiyat yolu avtomatik bloklayır və əsas yol düşəndə açır.",
    [
        S("Loop və broadcast storm",
          "Switch-ləri ehtiyat üçün dairəvi (loop) birləşdirsək, broadcast frame sonsuz dövr edər (broadcast storm): Ethernet frame-də TTL yoxdur, ona görə frame özü \"ölmür\". Nəticə: CPU 100%, MAC cədvəli daim dəyişir (MAC flapping), şəbəkə dayanır.\n"
          "STP (Spanning Tree Protocol, IEEE 802.1D) artıq yolları avtomatik bloklayır. Switch-lər BPDU mesajları ilə danışıb bir Root Bridge seçir və hər seqment üçün ən yaxşı yolu saxlayıb qalanını bloklayır. Packet Tracer-də portların əvvəlcə narıncı olması (listening/learning, ~30 saniyə) STP-nin işidir. Access portlarında spanning-tree portfast bu gözləməni aradan qaldırır. Müasir variantlar: RSTP (802.1w, daha sürətli), PVST+ (Cisco, hər VLAN üçün ayrıca).",
          "STP dairəvi yolda bir svetofor qoymaq kimidir: maşınlar fırlanmasın deyə bir yol bağlanır, əsas yol bağlananda isə açılır.",
          code="Loop və STP\n1. SW1 → SW2   Broadcast 1-ci kabellə SW2-yə gedir...\n2. SW2 → SW1   ...2-ci kabellə geri qayıdır → STP olmasa sonsuz dövr.\n3. SW2 🟠      STP bir portu blocking vəziyyətinə keçirir — loop qırılır.\n\nSwitch# show spanning-tree\nInterface   Role Sts Cost  Prio.Nbr Type\nFa0/23      Root FWD 19    128.23   P2p\nFa0/24      Altn BLK 19    128.24   P2p"),
        S("STP portları və SOC",
          "Port vəziyyətləri: Blocking → Listening → Learning → Forwarding (802.1D-də hər mərhələ ~15 san). Rollar: Root port (Root-a ən yaxşı yol), Designated port (seqmentdə ötürən), Alternate/Blocked (ehtiyat).\n"
          "BPDU Guard portfast portunda BPDU gəlsə portu söndürür — istifadəçi otağına icazəsiz switch qoşulmasının qarşısını alır.",
          "Root bridge ağacın kökü, qalan switch-lər budaqlardır.",
          code="Nümunə syslog (sintetik):\n%SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port Fa0/7 with BPDU Guard enabled. Disabling port.\n%PM-4-ERR_DISABLE: bpduguard error detected on Fa0/7, putting Fa0/7 in err-disable state\n%SW_MATM-4-MACFLAP_NOTIF: Host 0001.6400.000a in vlan 1 is flapping between port Fa0/23 and port Fa0/24",
          note="SOC baxışı: MACFLAP mesajı loop əlamətidir; BPDU Guard mesajı isə kiminsə istifadəçi portuna switch qoşduğunu göstərir (bəzən zərərsiz, bəzən icazəsiz cihaz).", kind="soc"),
    ],
    [
        Q("q1", "STP-nin əsas məqsədi nədir?", ["Sürəti artırmaq", "Layer 2 loop-larının qarşısını almaq", "IP paylamaq", "Trafiki şifrələmək"], 1, "STP artıq yolları bloklayaraq broadcast storm-un qarşısını alır."),
        Q("q2", "PT-də switch portunun ilk ~30 saniyə narıncı olmasının səbəbi nədir?", ["Kabel səhvdir", "STP listening/learning mərhələləri", "IP yoxdur", "Port security"], 1, "Port forwarding-ə keçməzdən əvvəl STP mərhələlərindən keçir."),
        Q("q3", "%SW_MATM-4-MACFLAP_NOTIF mesajı ən çox nəyi göstərir?", ["DNS problemi", "Eyni MAC-ın iki port arasında dəyişməsi — loop əlaməti", "Parol səhvi", "Disk dolub"], 1, "MAC flapping adətən Layer 2 loop-unda baş verir."),
    ],
    [PT("t2-j", "STP-nin bir portu blokladığını gör", "ok", [
        ("do", "Yeni faylda 2 ədəd 2960 qoyun və onları iki Copper Cross-Over kabeli ilə birləşdirin (Fa0/23↔Fa0/23, Fa0/24↔Fa0/24)."),
        ("look", "~30 saniyədən sonra bir kabelin bir ucu narıncı qalır — bu port STP tərəfindən bloklanıb."),
        ("cmd", "Switch# show spanning-tree"),
        ("look", "Çıxışda port rolları: biri Root/Desg FWD, digəri Altn BLK."),
        ("do", "Yaşıl (FWD) kabeli silin."),
    ], "Bir neçə saniyədən (≈30–50 san) sonra narıncı port yaşıl olur — STP ehtiyat yolu açdı.")],
)

SW_CONFIG = L(
    "switch-config", "Switch-in əsas konfiqurasiyası və yoxlama əmrləri",
    "Cisco switch-də rejimlər: Switch> → enable → Switch# → configure terminal → Switch(config)#. Əsas konfiqurasiya: hostname, şifrələr, portlara description və portfast. Yoxlama: show mac address-table, show interfaces, show ip interface brief.",
    [
        S("Əsas konfiqurasiya",
          "Laboratoriya 2-nin (Hub və Switch müqayisəsi) switch tərəfində əsas konfiqurasiya belədir. Şifrələr yalnız laboratoriya nümunəsidir — real şəbəkədə güclü, unikal şifrələr və mərkəzləşdirilmiş autentifikasiya (AAA/TACACS+) istifadə olunur.",
          "Yeni switch-ə ad vermək, qapısını kilidləmək və portlarına etiket yapışdırmaq.",
          code="enable\nconfigure terminal\nhostname SW-B\nno ip domain-lookup\nenable secret Cisco123\nline console 0\n password Con123\n login\n exit\ninterface range fastEthernet 0/1 - 3\n description PC-lere giden portlar\n spanning-tree portfast\n exit\nend\nshow mac address-table",
          table=[["Əmr", "Nə edir və nə üçün lazımdır?"],
                 ["enable", "User EXEC (Switch>) rejimindən Privileged EXEC (Switch#) rejiminə keçir. Bütün show əmrləri və konfiqurasiya buradan başlayır."],
                 ["configure terminal", "Global Configuration (Switch(config)#) rejiminə keçir — cihazın parametrlərini dəyişmək üçün."],
                 ["hostname SW-B", "Cihazın adını dəyişir; prompt SW-B(config)# olur. Çoxlu cihazda harada olduğunuzu bilmək üçün vacibdir."],
                 ["no ip domain-lookup", "Səhv yazılmış əmri domen adı sanıb DNS-də axtarmasının (uzun gözləmə) qarşısını alır."],
                 ["enable secret Cisco123", "Privileged EXEC-ə keçid üçün şifrələnmiş (hash) şifrə təyin edir."],
                 ["line console 0 / password Con123 / login", "Console xəttinə keçir, giriş şifrəsi təyin edir və girişdə soruşmağı aktivləşdirir."],
                 ["interface range fastEthernet 0/1 - 3", "Fa0/1, Fa0/2, Fa0/3 portlarını eyni anda konfiqurasiya etmək üçün seçir."],
                 ["description PC-lere giden portlar", "Portlara izah yazır (sənədləşmə, troubleshooting üçün)."],
                 ["spanning-tree portfast", "Bu portlar son cihazlara qoşulduğu üçün STP gözləməsini (narıncı rəng) aradan qaldırır."],
                 ["exit / end", "exit bir səviyyə yuxarı (global rejimə), end birbaşa Privileged EXEC-ə qayıdır."],
                 ["show mac address-table", "MAC Address Table-ı göstərir. Ping-dən əvvəl PC-lər hələ danışmayıbsa boş ola bilər."]],
          note="2960-da həm show mac address-table, həm də köhnə yazılış show mac-address-table işləyir. spanning-tree portfast yazanda PT (real IOS kimi) xəbərdarlıq mesajı çıxarır — bu normaldır. Real IOS-da mac address-table aging-time 300 ilə köhnəlmə vaxtını dəyişmək olar; PT-də bu əmrin dəstəyi versiyadan asılıdır.", kind="pt"),
        S("Yoxlama və təmizləmə əmrləri",
          "Başlanğıcda switch-in cədvəli boşdur və ilk frame-lər flood olunur; yekunda cədvəl dolur və unicast trafik yalnız lazım olan porta gedir. Hub-da isə başlanğıcla yekun arasında heç bir fərq yoxdur — onun öyrənmə mexanizmi yoxdur.",
          "show əmrləri switch-in \"səhhət kartı\"dır.",
          table=[["Əmr", "Nə edir və nə üçün lazımdır?"],
                 ["show mac address-table", "Ping-dən sonra B1 (Fa0/1) və B3 (Fa0/3) MAC-ları DYNAMIC kimi görünür. B2 danışmadığı üçün görünməyə bilər."],
                 ["show mac address-table dynamic", "Yalnız dinamik öyrənilmiş qeydləri göstərir."],
                 ["show mac address-table interface fastEthernet 0/1", "Yalnız Fa0/1-də öyrənilmiş MAC-ları göstərir — \"bu portda kim var?\" sualı üçün."],
                 ["show mac address-table count", "Cədvəldəki qeyd sayı — MAC flooding şübhəsində vacibdir."],
                 ["clear mac address-table dynamic", "Bütün dinamik qeydləri silir. Yenidən ping edib cədvəlin necə \"sıfırdan\" dolduğunu izləmək üçün."],
                 ["show interfaces fastEthernet 0/1", "Portun vəziyyəti (up/down), duplex, sürət, giriş/çıxış xəta sayğacları (CRC, collisions)."],
                 ["show ip interface brief", "Hər portun Status və Protocol sütunu (up / down / administratively down)."],
                 ["show interfaces status", "Port, Name, Status (connected / notconnect / disabled / err-disabled), VLAN, Duplex, Speed."],
                 ["show running-config interface fastEthernet 0/3", "Konkret portun konfiqurasiyası."]],
          code="SW-B# show mac address-table\n          Mac Address Table\n-------------------------------------------\n\nVlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n\n   1    0001.6400.b001    DYNAMIC     Fa0/1\n   1    0001.6400.b003    DYNAMIC     Fa0/3"),
        S("Port statusları: down, administratively down, err-disabled",
          "• up / up — port işləyir.\n• down / down (notconnect) — kabel yoxdur, qarşı tərəf sönülüdür və ya kabel qırılıb (L1).\n• administratively down (disabled) — port admin tərəfindən shutdown əmri ilə söndürülüb. Həll: interfeys rejimində no shutdown.\n"
          "• err-disabled — switch portu özü təhlükəsizlik və ya xəta səbəbindən bağlayıb (port security pozuntusu, BPDU Guard). Həll: səbəbi araşdırıb shutdown → no shutdown.",
          "\"down\" — işçi gəlməyib; \"administratively down\" — rəhbər qapını bağlayıb; \"err-disabled\" — mühafizə qapını bağlayıb.",
          code="SW-B# show ip interface brief\nInterface              IP-Address      OK? Method Status                Protocol\nFastEthernet0/1        unassigned      YES manual up                    up\nFastEthernet0/2        unassigned      YES manual up                    up\nFastEthernet0/3        unassigned      YES manual administratively down down\nFastEthernet0/4        unassigned      YES manual down                  down"),
    ],
    [
        Q("q1", "Switch# prompt hansı rejimdir?", ["User EXEC", "Privileged EXEC", "Global configuration", "Interface configuration"], 1, "# işarəsi Privileged EXEC-dir; (config)# global konfiqurasiyadır."),
        Q("q2", "Portun statusu \"administratively down\"dırsa, onu necə açmaq olar?", ["reload", "Interfeys rejimində no shutdown", "clear mac address-table", "enable secret"], 1, "administratively down = shutdown əmri; əksi no shutdown-dur."),
        Q("q3", "spanning-tree portfast hansı portlarda istifadə olunmalıdır?", ["Switch-lər arası linklərdə", "Son cihazlara (PC, printer) gedən access portlarda", "Router-lərdə", "Bütün portlarda"], 1, "Portfast yalnız son cihaz portları üçündür; switch-lər arası portda loop riski yaradır."),
        Q("q4", "\"Bu portda hansı cihaz var?\" sualı üçün ən uyğun əmr hansıdır?", ["show vlan brief", "show mac address-table interface fa0/x", "show clock", "show version"], 1, "Port üzrə MAC cədvəli o portda öyrənilmiş cihazları göstərir."),
    ],
    [PT("t2-lab2", "Laboratoriya 2: Hub və Switch-də paket axınlarının müqayisəsi + MAC Address Table", "ok", [
        ("do", "Cihazlar: 1 × Hub-PT (Network Devices → Hubs), 1 × 2960-24TT (Switches), 6 × PC-PT. Solda Hub0 + PC-A1, A2, A3; sağda Switch0 + PC-B1, B2, B3 (iki ayrı şəbəkə, aralarında bağlantı yoxdur)."),
        ("do", "Hamısı Copper Straight-Through: PC-A1/A2/A3 Fa0 → Hub0 Port 0/1/2; PC-B1/B2/B3 Fa0 → Switch0 Fa0/1/2/3. Hub portları dərhal yaşıl olur; switch portları əvvəlcə narıncı (STP), ~30 saniyə sonra yaşıl olur (gözləməmək üçün Fast Forward Time)."),
        ("do", "IP planı (mask 255.255.255.0, gateway yoxdur): A1 192.168.10.1, A2 .2, A3 .3; B1 192.168.20.1, B2 .2, B3 .3."),
        ("cmd", "Switch0: yuxarıdakı əsas konfiqurasiyanı (hostname SW-B, enable secret, console, interface range, portfast) daxil edin."),
        ("sim", "Simulation → Edit Filters → ARP və ICMP. PC-A1-dən ping 192.168.10.3: ARP Request hub tərəfindən A2 və A3-ə göndərilir; ICMP Echo Request (unicast!) də həm A2-yə, həm A3-ə göndərilir — A2-nin üzərində qırmızı ✕."),
        ("sim", "Reset Simulation, sonra PC-B1-dən ping 192.168.20.3: ARP Request switch tərəfindən flood olunur (B2 və B3); ARP Reply və ICMP isə yalnız B3-ə gedir."),
        ("look", "Hər zərfə klik edib OSI Model tabına baxın: hub-da yalnız Layer 1 aktivdir; switch-də Layer 2 (MAC oxunur) aktivdir."),
        ("cmd", "SW-B# show mac address-table   |   show mac address-table interface fastEthernet 0/1   |   clear mac address-table dynamic   |   show interfaces fastEthernet 0/1"),
    ], "Hub şəbəkəsində ICMP unicast-ı bütün PC-lərə çatır (lazımsızlar atır). Switch şəbəkəsində yalnız ilk broadcast flood olunur, sonrakı unicast-lar yalnız hədəfə gedir. show mac address-table çıxışında danışan PC-lərin MAC-ları portları ilə görünür."),
     PT("t2-see", "BUNU ÖZÜN GÖR — Hub və switch-i eyni ping ilə müqayisə et", "ok", [
        ("do", "Laboratoriya 2-nin topologiyasından istifadə edin. Realtime-da hər iki şəbəkədə bir dəfə ping edin (ARP tamamlansın)."),
        ("sim", "Simulation → Edit Filters → yalnız ICMP (ikinci test üçün ARP də)."),
        ("cmd", "Switch0# clear mac address-table dynamic"),
        ("cmd", "PC-A1> ping 192.168.10.3   (▶| addım-addım), sonra PC-B1> ping 192.168.20.3"),
        ("look", "Event List: ICMP at Hub0 → hub-dan sonra 2 zərf (A2 və A3), PC-A2 zərfi atır. ARP at Switch0 → iki çıxış (broadcast). ICMP at Switch0 → bir çıxış (yalnız B3)."),
        ("look", "Hub0-da OSI Model: yalnız Layer 1 (\"The hub receives the frame and sends it out all ports except the receiving port\"). Switch0-da Layer 2: unicast-da \"The frame destination MAC address is found in the MAC table… sends out the port\"."),
        ("look", "Switch0-da ICMP-nin Inbound və Outbound PDU Details-i eynidir — switch frame-i dəyişmir. Source MAC-dan öyrənir, Destination MAC ilə qərar verir; IP başlığı var, amma switch onu oxumur."),
        ("check", "Switch0# show mac address-table → iki dinamik qeyd: B1 → Fa0/1, B3 → Fa0/3."),
    ], "Hub testi: bir ICMP Echo hub-dan sonra 2 zərfə çevrilir (PC-A2 atır). Switch testi: ARP broadcast iki porta, ICMP isə yalnız Fa0/3-ə gedir.",
       "Nəticə alınmadıqda: switch portları narıncıdırsa STP hələ bitməyib (Realtime-da gözləyin); hub-da əlavə zərflər görünmürsə filtrdə ICMP seçilməyib; MAC table boşdursa trafik göndərilməyib; MAC-lar fərqlidirsə — PT MAC-ları təsadüfi verir, öz MAC-larınızı ipconfig /all ilə tapın.")],
)

PORT_SEC = L(
    "port-security", "Port Security, MAC flooding və icazəsiz qoşulma",
    "Port Security bir portda icazə verilən MAC sayını və ya konkret MAC-ları məhdudlaşdırır. Pozuntu olanda port bağlanır (shutdown → err-disabled), məhdudlaşdırılır (restrict) və ya trafik sadəcə atılır (protect).",
    [
        S("MAC Flooding (CAM Table Overflow)",
          "Necə işləyir? Hücumçu saniyədə minlərlə saxta Source MAC ilə frame göndərir (məs. macof aləti). Switch hər birini öyrənməyə çalışır, MAC cədvəli dolur (2960-da ~8000 qeyd). Bundan sonra həqiqi cihazların yeni qeydləri öyrənilə bilmir və onlara gedən trafik flood olunur — switch hub kimi davranır və hücumçu başqalarının trafikini görür.\n"
          "Hansı zəiflikdən istifadə edir? Switch portunda öyrənilə bilən MAC sayına limit qoyulmaması; cədvəlin ölçüsünün məhdud olması.\n"
          "Şəbəkədə görünən əlamətlər:\n• MAC cədvəlində bir portda yüzlərlə/minlərlə MAC.\n• Unknown unicast flood-un kəskin artması, bütün şəbəkənin yavaşlaması.\n• Switch CPU yükünün artması.\n"
          "SOC analitiki nəyə baxmalıdır? show mac address-table count, show mac address-table interface <port>; Port Security pozuntu logları (%PM-4-ERR_DISABLE: psecure-violation, %PORT_SECURITY-2-PSECURE_VIOLATION); SNMP trap-ları; NetFlow-da broadcast/unknown unicast həcmi.\n"
          "İlkin araşdırma: 1) Hansı portda MAC sayının anormal olduğunu tapın. 2) Portu bağlayın/err-disabled vəziyyətini təsdiqləyin. 3) Hücum müddətində şəbəkədə flood olunan həssas trafiki (şifrəsiz protokollar) qiymətləndirin. 4) Port Security-ni bütün access portlarında standart edin.",
          "Katibənin dəftərini minlərlə saxta adla doldurmaq — sonra o, həqiqi işçilərin otağını yaza bilmir və hər məktubu meydanda oxuyur.",
          note="Bu hücumu yalnız icazəli laboratoriyada öyrənin. Platformada heç bir real hücum aləti işlədilmir — loglar və çıxışlar sintetikdir.", kind="warn"),
        S("Unauthorized Access — icazəsiz qoşulma",
          "Necə işləyir? Kənar şəxs ofisdə boş divar rozetkasına (RJ-45) öz laptopunu və ya kiçik cihaz (məs. Raspberry Pi) qoşur, ya da açıq Wi-Fi-a daxil olur. DHCP ondan heç nə soruşmadan IP verir və cihaz daxili şəbəkənin tam üzvü olur: skan edir, zəif serverləri axtarır.\n"
          "Hansı zəiflikdən istifadə edir? İstifadə olunmayan switch portlarının aktiv qalması; portlarda autentifikasiyanın (802.1X) olmaması; bütün cihazların eyni \"düz\" (flat) şəbəkədə olması; zəif fiziki təhlükəsizlik.\n"
          "Şəbəkədə görünən əlamətlər:\n• Switch-də naməlum MAC ünvanı (OUI başqa istehsalçıya aiddir — məs. Raspberry Pi Foundation).\n• DHCP loglarında tanınmayan hostname.\n• Daxili şəbəkədə port skanı: bir mənbədən çoxlu hədəflərə/portlara qısa müddətdə bağlantı cəhdi (TCP SYN, \"connection refused\").\n"
          "SOC analitiki nəyə baxmalıdır? DHCP server logları (yeni lease-lər), switch-in %LINK-3-UPDOWN və port-security mesajları, NAC/802.1X logları, firewall-da daxili \"east-west\" trafik, IDS skan alertləri, asset inventarı ilə müqayisə.\n"
          "Müdafiə: istifadə olunmayan portları shutdown edin və \"istifadəsiz\" VLAN-a qoyun; Port Security (maximum 1, mac-address sticky); 802.1X / NAC (cihaz autentifikasiyası); seqmentləşdirmə (VLAN-lar), fiziki giriş nəzarəti.\n"
          "İlkin araşdırma: 1) Naməlum MAC-ı switch portuna qədər izləyin (show mac address-table). 2) Portun fiziki yerini (patch panel → otaq) müəyyən edin. 3) Portu bağlayın, cihazı fiziki olaraq götürün (sübut zənciri — chain of custody). 4) Həmin cihazın şəbəkədə nə etdiyini DHCP, firewall, IDS loglarından zaman xətti üzrə bərpa edin.",
          "Boş rozetka ofisin kilidsiz arxa qapısıdır."),
        S("Port Security konfiqurasiyası",
          "Port Security 2960-da və Packet Tracer-də dəstəklənir. Pozuntu rejimləri:\n• shutdown (default) — port err-disabled olur, log və SNMP trap göndərilir.\n• restrict — icazəsiz MAC-ın trafiki atılır, pozuntu sayğacı artır, log yazılır; port açıq qalır.\n• protect — icazəsiz trafik səssizcə atılır (log yoxdur).",
          "Port security qapıda siyahı ilə dayanan mühafizəçidir: siyahıda olmayanı içəri buraxmır.",
          code="interface fastEthernet 0/1\n switchport mode access\n switchport port-security\n switchport port-security maximum 2\n switchport port-security mac-address sticky\n switchport port-security violation shutdown\n end\nshow port-security interface fastEthernet 0/1\n\nPort Security              : Enabled\nPort Status                : Secure-up\nViolation Mode             : Shutdown\nMaximum MAC Addresses      : 2\nTotal MAC Addresses        : 1\nSticky MAC Addresses       : 1\nLast Source Address:Vlan   : 0001.6400.000a:1\nSecurity Violation Count   : 0",
          table=[["Əmr", "Nə edir və nə üçün lazımdır?"],
                 ["switchport mode access", "Port Security yalnız access (və ya trunk) rejimində açıq təyin edilmiş portda işləyir; dinamik (DTP) portda işləmir."],
                 ["switchport port-security", "Port Security-ni aktivləşdirir (default: maksimum 1 MAC, violation shutdown)."],
                 ["switchport port-security maximum 2", "Bu portda maksimum 2 MAC ünvanına icazə verir (məs. IP telefon + PC)."],
                 ["switchport port-security mac-address sticky", "Öyrənilən MAC-ları avtomatik konfiqurasiyaya \"yapışdırır\" — yadda saxlanılır."],
                 ["switchport port-security violation shutdown", "Limit aşılarsa port err-disabled vəziyyətinə keçir (ən sərt rejim)."],
                 ["show port-security interface fastEthernet 0/1", "Portun təhlükəsizlik vəziyyəti, pozuntu sayı, son pozan MAC."]],
          note="SOC baxışı: %PORT_SECURITY-2-PSECURE_VIOLATION logunda \"caused by MAC address X\" hissəsi icazəsiz cihazın MAC-ını verir. İlk addım: o MAC-ın OUI-sini (istehsalçı) və DHCP lease tarixçəsini yoxlamaq.", kind="soc"),
        S("Troubleshooting ssenariləri",
          "Problem 1: Kabel qoşuludur, amma ilk 30 saniyə heç nə işləmir.\n• Simptom: switch portu narıncıdır, ping \"Request timed out\", sonra öz-özünə düzəlir.\n• Səbəb: Spanning Tree portu listening/learning vəziyyətindən keçirir (~30 s). PC DHCP istifadə edirsə, bu müddətdə IP ala bilmir və APIPA götürür.\n"
          "• Yoxlama: portun rəngi (PT), show spanning-tree interface fa0/1, show interfaces status.\n• Həll: son cihaz portlarında spanning-tree portfast. PT-də gözləmək və ya Fast Forward Time.\n• Test: port dərhal yaşıl olur; PC DHCP ilə IP alır; ping işləyir.\n"
          "Problem 2: Bir PC şəbəkəni tamamilə itirib — switch portu söndürülüb.\n• Simptom: PC-nin kabeli yaşıl deyil (PT-də qırmızı), istifadəçi \"dünən işləyirdi\" deyir; həmin portda başqa noutbuk qoşulub.\n• Səbəb: Port Security pozuntusu (icazə verilməyən MAC) → port err-disabled.\n"
          "• Yoxlama: show port-security interface fa0/5, show interfaces fa0/5 (\"err-disabled\"), show port-security address.\n• Həll: səbəbi araşdırın (icazəli cihazdırmı?). İcazəlidirsə: sticky MAC-ı yeniləyin; portu bərpa edin: interface fa0/5 → shutdown → no shutdown.\n• Test: port up olur, show port-security pozuntu sayğacı artmır, ping işləyir.\n"
          "Problem 3: Şəbəkə çox yavaşdır, switch-də MAC cədvəli \"dəli kimi\" dəyişir.\n• Simptom: bütün LAN-da gecikmə, switch işıqları fasiləsiz yanıb-sönür, logda \"MAC flapping\".\n• Səbəb: iki switch arasında ikinci kabel taxılıb və STP söndürülüb → switching loop, broadcast storm; və ya MAC flooding hücumu.\n"
          "• Yoxlama: show mac address-table count, show interfaces (input/broadcast sayğacları), show spanning-tree, logda %SW_MATM-4-MACFLAP_NOTIF.\n• Həll: loop-u yaradan artıq kabeli çıxarın, STP-ni aktiv saxlayın (spanning-tree mode rapid-pvst), access portlarında BPDU Guard; hücum varsa — Port Security.\n• Test: broadcast sayğacları normallaşır, MAC cədvəli sabitləşir.",
          "Hər problem: simptom → səbəb → yoxlama → həll → test."),
    ],
    [
        Q("q1", "Port Security-nin default pozuntu rejimi hansıdır?", ["protect", "restrict", "shutdown", "ignore"], 2, "Default rejim shutdown-dır: port err-disabled olur."),
        Q("q2", "IP telefon və arxasındakı PC eyni porta qoşulub. maximum neçə olmalıdır?", ["1", "2", "0", "100"], 1, "İki cihaz — iki MAC."),
        Q("q3", "sticky açar sözü nə edir?", ["Portu söndürür", "Öyrənilən MAC-ları konfiqurasiyaya yazır", "VLAN yaradır", "Şifrəni gizlədir"], 1, "Sticky MAC-lar running-config-ə əlavə olunur."),
        Q("q4", "Port Security niyə dinamik (DTP) portda işləmir?", ["PT xətasıdır", "Port açıq şəkildə access və ya trunk rejimində olmalıdır", "Şifrə lazımdır", "IP lazımdır"], 1, "switchport mode access yazılmadan port-security əmri qəbul edilmir."),
        Q("q5", "Bir istifadəçi portunda 3000 MAC görünür. Ən ehtimal olunan səbəb?", ["Normal vəziyyət", "MAC flooding hücumu", "DNS problemi", "Duplex mismatch"], 1, "Adi istifadəçi portunda minlərlə MAC MAC flooding əlamətidir."),
    ],
    [PT("t2-psec", "Port Security qur və pozuntunu yarat", "ok", [
        ("cmd", "Switch0(config)# interface fastEthernet 0/1 → switchport mode access → switchport port-security → switchport port-security mac-address sticky → switchport port-security violation shutdown → end"),
        ("do", "PC-B1-dən ping edin ki, MAC öyrənilsin (sticky)."),
        ("cmd", "Switch0# show port-security interface fastEthernet 0/1"),
        ("do", "PC-B1-in kabelini çıxarın və eyni Fa0/1 portuna yeni bir Laptop qoşun (eyni subnetdə IP verin) və ping edin."),
        ("look", "Port qırmızı olur. show port-security interface fa0/1 → Port Status: Secure-shutdown, Security Violation Count: 1. show ip interface brief → Fa0/1 down (err-disabled)."),
        ("cmd", "Bərpa: Laptop-u çıxarın, PC-B1-i geri qoşun → interface fa0/1 → shutdown → no shutdown"),
    ], "Pozuntu portu err-disabled etdi; icazəli cihaz geri qoşulub port bərpa olundu.")],
)

SOC_VIEW = L(
    "switch-soc", "Switch real həyatda və SOC-da",
    "Switch SOC üçün \"kim hansı portdadır?\" sualının cavabıdır. MAC cədvəli, port statusları və switch syslog-u insident zamanı cihazı fiziki olaraq tapmağa imkan verir. SPAN və TAP trafiki monitorinq sensorlarına verir.",
    [
        S("Real həyatda necə işləyir?",
          "• Evdə: ev routerinin arxasındakı 4 LAN portu əslində kiçik unmanaged switch-dir.\n"
          "• Universitet/ofis: hər mərtəbədə 24/48 portlu access switch-lər; çox vaxt PoE (Power over Ethernet) ilə IP telefonlara, kameralara, Wi-Fi access point-lərə enerji də verirlər. Switch-lər \"stack\" olunur və ya fiber uplink-lərlə distribution switch-lərə qoşulur.\n"
          "• Data mərkəzi: 10/25/100 Gbps \"leaf-spine\" switch-lər, cut-through ötürmə, çox böyük MAC cədvəlləri.\n"
          "• SOC və monitorinq: switch-in SPAN (port mirroring) funksiyası bir və ya bir neçə portun trafikinin surətini IDS/NDR sensoruna (Zeek, Suricata və s.) göndərir. Switch-lər Syslog ilə port up/down, port-security pozuntuları, MAC flapping kimi hadisələri SIEM-ə göndərir. show mac address-table isə \"şübhəli IP/MAC hansı fiziki rozetkadadır?\" sualının əsas alətidir.\n"
          "• Hub-lar demək olar ki, yoxdur; amma \"network TAP\" adlı passiv cihazlar trafikin surətini monitorinqə vermək üçün istifadə olunur.\n"
          "Packet Tracer vs real: PT-də switch MAC-ları dərhal və \"ideal\" öyrənir; real şəbəkədə MAC cədvəlinin ölçüsü məhduddur (2960-da ~8000 qeyd), STP konvergensiyası, MAC flapping (bir MAC-ın iki port arasında \"atlaması\" — loop əlaməti), duplex uyğunsuzluğu kimi problemlər olur.",
          "Switch binanın qapıçısıdır: kim hansı qapıdan girib — onun jurnalındadır.",
          "Gecə 02:47-də istifadə olunmayan rozetkaya cihaz qoşulur. Switch bunu syslog ilə SIEM-ə bildirir; SOC MAC-ı porta, portu otağa qədər izləyir."),
        S("SOC-da bu necə görünür?",
          "Normal və şübhəli vəziyyətlərin fərqini bilmək alertləri düzgün qiymətləndirməyin əsasıdır.",
          "Eyni jurnal qeydi gündüz plan üzrə olanda iş, gecə plansız olanda isə insidentdir.",
          table=[["", "Normal", "Şübhəli və ya xətalı"],
                 ["MAC table", "Hər access portda 1 MAC (IP telefon + PC-də 2)", "Bir portda onlarla/yüzlərlə MAC (MAC flooding, icazəsiz switch/AP); eyni MAC-ın iki portda növbə ilə görünməsi (MAC flapping — spoofing və ya döngü)"],
                 ["Port statusu", "İş saatlarında stabil up", "Gecə yarısı istifadə olunmayan portun qəfil up olması; err-disabled (port-security pozuntusu)"],
                 ["Broadcast həcmi", "Az, sabit", "Ani broadcast fırtınası — döngü (STP problemi) və ya ARP scan"],
                 ["Hub", "Müasir şəbəkədə olmamalıdır", "Hub/köhnə cihaz — trafiki hamıya paylayır, dinləmə imkanı yaradır"]],
          code="NÜMUNƏ LOG — tədris üçün hazırlanıb, real sistemdən götürülməyib\nDec 10 02:47:11 SW-ACCESS-3 %LINK-3-UPDOWN: Interface FastEthernet0/22, changed state to up\nDec 10 02:47:12 SW-ACCESS-3 %LINEPROTO-5-UPDOWN: Line protocol on Interface FastEthernet0/22, changed state to up\nDec 10 02:47:40 SW-ACCESS-3 %SW_MATM-4-MACFLAP_NOTIF: Host 00d0.ba00.0b03 in vlan 1 is flapping between port Fa0/3 and port Fa0/22\nDec 10 02:48:02 SW-ACCESS-3 %PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address 0bad.c0de.0001 on port FastEthernet0/22.\nDec 10 02:48:02 SW-ACCESS-3 %PM-4-ERR_DISABLE: psecure-violation error detected on Fa0/22, putting Fa0/22 in err-disable state\nDec 10 09:05:33 SW-ACCESS-3 %SYS-5-CONFIG_I: Configured from console by admin on vty0 (10.99.0.15)"),
        S("Səhv konfiqurasiya, yoxsa insident?",
          "Diqqət çəkməli anomaliyalar: iş saatından kənar UPDOWN hadisələri; MACFLAP (eyni MAC iki portda); PSECURE_VIOLATION; CONFIG_I — kimin, haradan (IP) konfiqurasiya etdiyi.\n"
          "SOC analitikinin ilk yoxlaması:\n1. Hansı switch və port? show mac address-table address <MAC> ilə MAC-ı porta bağlayın.\n2. Port hansı otağa/rozetkaya gedir (kabel jurnalı)?\n3. MAC-ın istehsalçısı (OUI) — korporativ noutbuk, yoxsa tanınmayan cihaz?\n4. Eyni vaxtda CONFIG_I varmı — kim nə dəyişib?",
          "\"Administratively down\" adətən insanın qərarıdır — həmin anda %SYS-5-CONFIG_I qeydi olmalıdır. Konfiqurasiya qeydi olmadan port statusu dəyişirsə və ya söndürülmüş port yenidən açılırsa, kimin cihaza daxil olduğunu (AAA/TACACS logları) yoxlayın.",
          table=[["Yanlış konfiqurasiya", "Təhlükəsizlik insidenti"],
                 ["shutdown sonrası port \"administratively down\" — change ticket var", "Port gecə qəfil açılıb, yeni MAC görünür, plan yoxdur"],
                 ["MAC flapping keçid zamanı bir dəfə (cihaz köçürülüb)", "Davamlı flapping və eyni vaxtda ARP anomaliyası"],
                 ["Err-disabled — işçi ev routerini qoşub (siyasət pozuntusu, amma qəsdsiz)", "Port-security pozuntusu + çoxlu MAC + skan trafiki"]],
          note="Ən çox edilən səhvlər: \"switch broadcast-ı bloklayır\" demək (bloklamır — router/VLAN bloklayır); learning-i Destination MAC ilə qarışdırmaq; hub-ı \"sadə switch\" hesab etmək; switch-ə məlumat ötürmək üçün IP vermək lazım olduğunu düşünmək; narıncı portu \"xəta\" sanıb kabeli dəyişmək (bu STP-dir).", kind="warn"),
    ],
    [
        Q("q1", "SPAN (port mirroring) nə üçündür?", ["Portu söndürmək", "Bir və ya bir neçə portun trafikinin surətini monitorinq sensoruna göndərmək", "VLAN yaratmaq", "IP vermək"], 1, "SPAN IDS/NDR sensorlarının trafiki görməsi üçün istifadə olunur."),
        Q("q2", "SIEM-də: \"192.168.10.1 üçün MAC 00:1A:2B:3C:4D:5E-dən A4:5E:60:11:22:33-ə dəyişdi\". Gateway router-dir və heç kim onu dəyişməyib. Bu nəyin əlamətidir?", ["Normal DHCP yenilənməsi", "ARP spoofing", "STP konvergensiyası", "Duplex mismatch"], 1, "Gateway IP-sinin MAC-ının plansız dəyişməsi ARP spoofing-in klassik əlamətidir. A4:5E:60... MAC-ını switch-də tapıb portu izolyasiya etmək, DAI-ni aktivləşdirmək lazımdır."),
        Q("q3", "%SYS-5-CONFIG_I qeydi nəyi göstərir?", ["Portun qalxmasını", "Kimin və haradan cihazın konfiqurasiyasını dəyişdiyini", "MAC flapping-i", "Şifrə səhvini"], 1, "CONFIG_I konfiqurasiya dəyişikliyini istifadəçi və mənbə IP ilə qeyd edir."),
        Q("q4", "Gecə 02:47-də istifadə olunmayan port up oldu, yeni MAC göründü və change ticket yoxdur. Bu nədir?", ["Normal iş", "Ehtimal olunan təhlükəsizlik insidenti — icazəsiz cihaz", "STP xətası", "DNS problemi"], 1, "İş saatından kənar, plansız, naməlum MAC — insident kimi araşdırılmalıdır."),
    ],
)

LESSONS = (HUB, SWITCH, COMPARE, COLLISION, BROADCAST, MAC_TABLE, FORWARDING, STP, SW_CONFIG, PORT_SEC, SOC_VIEW)

FAQ = (
    ("Switch ilə Router arasında əsas fərq nədir?", "Switch Layer 2-də işləyir: bir şəbəkə (broadcast domain) daxilində frame-ləri MAC ünvanına görə ötürür. Router Layer 3-də işləyir: fərqli şəbəkələri birləşdirir və paketləri IP ünvanına və routing table-a görə yönləndirir. Switch broadcast-ı ötürür, router dayandırır. Bənzətmə: switch — bir binanın daxili kuryeri, router — şəhərlərarası poçt."),
    ("Switch-in IP ünvanı olmalıdırmı?", "Frame ötürmək üçün yox — Layer 2 switch IP-siz də işləyir. IP yalnız switch-i uzaqdan idarə etmək (SSH, SNMP, Syslog) üçün lazımdır və interface vlan 1 (SVI) üzərində verilir, üstəlik ip default-gateway yazılır."),
    ("Niyə switch portları Packet Tracer-də əvvəlcə narıncı olur?", "Spanning Tree Protocol portu dərhal ötürmə vəziyyətinə keçirmir: əvvəlcə loop olub-olmadığını yoxlayır (listening → learning, ~30 saniyə). Son cihaz portlarında spanning-tree portfast bu gözləməni ləğv edir. PT-də Fast Forward Time ilə də sürətləndirmək olar."),
    ("Switch broadcast-ı da süzə bilirmi?", "Xeyr, adi switch broadcast-ı eyni VLAN-dakı bütün portlara göndərir. Broadcast domain-i kiçiltmək üçün VLAN (Modul 15) və ya router lazımdır. Həddən artıq broadcast-ın qarşısını almaq üçün isə storm-control funksiyası var."),
    ("MAC Address Table dolarsa nə olur?", "Yeni MAC-lar öyrənilə bilmir və onlara gedən frame-lər unknown unicast kimi bütün portlara flood olunur — switch faktiki olaraq hub-a çevrilir. Hücumçular bunu qəsdən edir (MAC Flooding). Müdafiə: Port Security."),
    ("Hub-da trafiki dinləmək asandırsa, switch-də dinləmək mümkün deyilmi?", "Passiv dinləmə çətinləşir, amma mümkündür: (1) MAC flooding ilə switch-i hub rejiminə salmaq, (2) ARP spoofing ilə trafiki özünə yönləndirmək, (3) SPAN portuna giriş. Buna görə \"switch = təhlükəsizlik\" düşüncəsi yanlışdır; şifrələmə və L2 müdafiə mexanizmləri lazımdır."),
    ("Eyni anda iki PC-dən ping edəndə hub-da toqquşmanı Packet Tracer-də görmək olarmı?", "Bəli: Simulation Mode-da eyni anda iki PC-dən göndərmə başladın — hub-da frame-lərin \"collision\" kimi işarələndiyini görə bilərsiniz. Switch-də isə hər port ayrı collision domain olduğu üçün bu baş vermir."),
    ("err-disabled portu necə açım?", "Əvvəlcə səbəbi tapın (show interfaces status err-disabled, show port-security, syslog). Səbəb aradan qalxandan sonra interfeys rejimində shutdown, sonra no shutdown yazın. Real şəbəkədə errdisable recovery ilə avtomatik bərpa da qurula bilər, amma təhlükəsizlik pozuntularında əl ilə yoxlama daha düzgündür."),
)

# Synthetic SW1 shown by the Cisco CLI simulator (frontend cliEngine 'sw1'); the lab answers below come from it.
LAB = (
    T("c1", "cli", "SW1-də show mac address-table: PC-ANALYST-in MAC-ı (001a.2b3c.4d25) hansı portdadır?", accept=("fa0/1", "fastethernet0/1", "f0/1", "fastethernet 0/1"),
      hint="SW1# show mac address-table", explanation="001a.2b3c.4d25 → Fa0/1 (DYNAMIC). Bu, PC-ANALYST-in qoşulduğu rozetkadır."),
    T("c2", "cli", "Gateway-in (R1) MAC-ı 000c.29aa.1001 hansı portda öyrənilib?", accept=("gi0/1", "gigabitethernet0/1", "g0/1", "gigabitethernet 0/1"),
      hint="show mac address-table address 000c.29aa.1001", explanation="Gi0/1 — router-ə gedən uplink portu."),
    T("c3", "cli", "show interfaces status: Fa0/5 portunun statusu nədir?", accept=("err-disabled", "errdisabled", "err disabled"),
      hint="SW1# show interfaces status", explanation="Fa0/5 err-disabled — switch portu özü bağlayıb."),
    T("c4", "cli", "show port-security interface fa0/5: pozuntuya səbəb olan son MAC hansıdır?", accept=("00e0.f7a1.33c2", "00-e0-f7-a1-33-c2", "00:e0:f7:a1:33:c2"),
      hint="SW1# show port-security interface fa0/5", explanation="Last Source Address 00E0.F7A1.33C2 — mühasibin şəxsi noutbuku; Maximum MAC 1, Violation Mode Shutdown."),
    T("c5", "cli", "Fa0/5 err-disabled olub. Portu (icazəsiz cihaz çıxarıldıqdan sonra) necə bərpa etmək lazımdır?",
      options=("reload", "interface fa0/5 → shutdown → no shutdown", "clear mac address-table dynamic", "no switchport port-security"), correct=1,
      explanation="Səbəb aradan qaldırıldıqdan sonra shutdown / no shutdown portu err-disabled-dan çıxarır. Port security-ni söndürmək problemi gizlədər, həll etməz."),
    T("c6", "cli", "show ip interface brief: Fa0/8 statusu nədir?", accept=("administratively down", "admin down", "disabled"),
      hint="SW1# show ip interface brief", explanation="administratively down — port shutdown əmri ilə söndürülüb."),
    T("c7", "cli", "Fa0/8-i açın (configure terminal → interface fa0/8 → no shutdown) və yenidən show ip interface brief yazın. Fa0/8-in Status sütunu indi nədir?",
      accept=("up",), hint="conf t / int fa0/8 / no shutdown / end / show ip interface brief", explanation="no shutdown portu açdı; PC qoşulu olduğu üçün Status up, Protocol up."),
    T("c8", "cli", "show interfaces fa0/10: port hansı duplex rejimindədir?", accept=("half", "half-duplex", "half duplex"),
      hint="SW1# show interfaces fa0/10", explanation="Half-duplex, 10Mb/s — və late collision / CRC sayğacları artır: qarşı tərəf full-dadır, duplex mismatch (Modul 3)."),
    T("c9", "cli", "MAC cədvəlində OUI-si b827.eb (Raspberry Pi) olan cihaz hansı portdadır?", accept=("fa0/22", "fastethernet0/22", "f0/22", "fastethernet 0/22"),
      hint="show mac address-table — b827.eb ilə başlayan sətri tapın", explanation="b827.eb12.3456 → Fa0/22. Korporativ inventarda Raspberry Pi yoxdursa, bu icazəsiz cihaz şübhəsidir."),
    T("c10", "evidence", "Router-in bir interfeysinə 4 PC-li switch, digərinə 3 PC-li hub qoşulub. Cəmi neçə collision domain var?", accept=("6",),
      evidence="R1 Gi0/0 ↔ SW (Fa0/1–Fa0/4: 4 PC) · R1 Gi0/1 ↔ HUB (3 PC)", explanation="Switch tərəf: 4 PC portu + router linki = 5; hub tərəf: hamısı birlikdə 1. Cəmi 6. Broadcast domain isə 2-dir."),
    T("c11", "evidence", "Eyni topologiyada neçə broadcast domain var?", accept=("2",), evidence="R1-in 2 interfeysi istifadə olunur.",
      explanation="Router-in hər interfeysi ayrıca broadcast domain-dir: 2."),
    T("c12", "evidence", "Break/Fix: PC-B1 ↔ PC-B2 ping işləyir, PC-B1 → PC-B3 (Fa0/3) Request timed out. MAC cədvəlində Fa0/3 yoxdur. show ip interface brief → FastEthernet0/3 administratively down / down. Kök səbəb?",
      options=("Kabel qırılıb", "PC-B3-ün IP-si səhvdir", "Port admin tərəfindən söndürülüb (shutdown)", "Switch-in MAC cədvəli doludur"), correct=2,
      evidence="interface fastEthernet 0/3\n description PC-B3\n shutdown",
      explanation="Fa0/3-də shutdown əmri var. Düzəliş: configure terminal → interface fastEthernet 0/3 → no shutdown → end → copy running-config startup-config. Test: ping 192.168.20.3 → 4 cavab; show mac address-table → Fa0/3 qeydi."),
)

SOC = Soc(
    "Gecə 02:47: istifadə olunmayan rozetkada naməlum cihaz",
    "SIEM gecə saatlarında SW-ACCESS-3-dən bir neçə hadisə topladı. Gündüz növbəsində araşdırma sizə verilib. Sübutlara baxın, cihazı porta və otağa qədər izləyin, bunun səhv konfiqurasiya, yoxsa təhlükəsizlik insidenti olduğunu qərarlaşdırın və ilk addımları yazın.",
    (
        ("SW-ACCESS-3 syslog (sintetik)", "Dec 10 02:47:11 SW-ACCESS-3 %LINK-3-UPDOWN: Interface FastEthernet0/22, changed state to up\nDec 10 02:47:12 SW-ACCESS-3 %LINEPROTO-5-UPDOWN: Line protocol on Interface FastEthernet0/22, changed state to up\nDec 10 02:47:40 SW-ACCESS-3 %SW_MATM-4-MACFLAP_NOTIF: Host 00d0.ba00.0b03 in vlan 1 is flapping between port Fa0/3 and port Fa0/22\nDec 10 02:48:02 SW-ACCESS-3 %PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address 0bad.c0de.0001 on port FastEthernet0/22.\nDec 10 02:48:02 SW-ACCESS-3 %PM-4-ERR_DISABLE: psecure-violation error detected on Fa0/22, putting Fa0/22 in err-disable state\nDec 10 09:05:33 SW-ACCESS-3 %SYS-5-CONFIG_I: Configured from console by admin on vty0 (10.99.0.15)"),
        ("Kabel jurnalı", "SW-ACCESS-3 Fa0/3  → Otaq 204, rozetka 204-A (PC-B3, mühasibat)\nSW-ACCESS-3 Fa0/22 → Otaq 211 (iclas otağı), rozetka 211-C — \"istifadə olunmur\""),
        ("DHCP server logu (sintetik)", "02:47:15 DHCPDISCOVER from 0b:ad:c0:de:00:01 via 192.168.10.1\n02:47:15 DHCPOFFER on 192.168.10.77 to 0b:ad:c0:de:00:01 (raspberrypi)"),
        ("IDS (sintetik)", "[IDS] 2026-12-10 02:47:52 ARP SCAN src=192.168.10.77 targets=192.168.10.1-254 window=9s"),
        ("Change management", "10 dekabr üçün SW-ACCESS-3 üzrə planlı dəyişiklik yoxdur. 09:05-də növbətçi şəbəkə mühəndisi err-disabled portu yoxladığını bildirib (ticket INC-2231)."),
    ),
    (
        T("s1", "evidence", "Naməlum cihaz hansı porta qoşulub?", accept=("fa0/22", "fastethernet0/22", "f0/22", "fastethernet 0/22"),
          explanation="LINK-3-UPDOWN və PSECURE_VIOLATION Fa0/22-yə aiddir; kabel jurnalına görə bu, iclas otağı 211-dəki istifadə olunmayan rozetkadır."),
        T("s2", "evidence", "Port security pozuntusunu yaradan MAC ünvanı hansıdır?", accept=("0bad.c0de.0001", "0b:ad:c0:de:00:01", "0b-ad-c0-de-00-01"),
          explanation="caused by MAC address 0bad.c0de.0001 — DHCP-də hostname raspberrypi kimi görünür."),
        T("s3", "evidence", "MACFLAP mesajında Fa0/3-ün cihazının (00d0.ba00.0b03) MAC-ı Fa0/22-də də görünür. Bu nəyi göstərir?",
          options=("Normal roaming", "Naməlum cihaz mühasibat PC-sinin MAC-ını təqlid etməyə (MAC spoofing) çalışıb", "STP konvergensiyası", "Kabel qırılması"), correct=1,
          explanation="İstifadə olunmayan portda qanuni cihazın MAC-ı görünür — port security-ni keçmək üçün MAC spoofing cəhdi. Sonra cihaz öz MAC-ı ilə də danışıb və pozuntu yaranıb."),
        T("s4", "evidence", "Bu hadisə səhv konfiqurasiyadır, yoxsa insident?",
          options=("Səhv konfiqurasiya — kimsə kabeli səhv porta taxıb", "Təhlükəsizlik insidenti — iş saatından kənar, plansız, naməlum cihaz, MAC spoofing və ARP scan",
                   "Normal gecə yedəkləməsi", "Port security xətası, nəzərə almamaq olar"), correct=1,
          explanation="Bütün göstəricilər insidentdir: gecə, plan yoxdur, istifadə olunmayan rozetka, Raspberry Pi, MAC spoofing, dərhal ARP scan."),
        T("s5", "evidence", "09:05-dəki CONFIG_I qeydi necə qiymətləndirilməlidir?",
          options=("Hücumçunun ikinci addımı", "Ehtimal ki, növbətçi mühəndisin yoxlamasıdır (INC-2231), amma AAA/TACACS logları ilə 10.99.0.15-in admin-ə məxsus olduğu təsdiqlənməlidir",
                   "Nəzərə alınmamalıdır", "Port özü konfiqurasiyanı dəyişib"), correct=1,
          explanation="Vaxt və ticket uyğun gəlir, amma SOC təsdiqsiz fərz etmir: kim daxil olub və nə dəyişib — yoxlanılır."),
        T("s6", "evidence", "İlk düzgün addım hansıdır?",
          options=("Fa0/22-ni dərhal no shutdown edib cihazın nə etdiyini izləmək", "Portu bağlı saxlamaq, loqları və cihazı sübut kimi qorumaq (chain of custody), otaq 211-ə fiziki baxış təşkil etmək",
                   "Bütün switch-i reload etmək", "Heç nə etməmək — port onsuz da bağlıdır"), correct=1,
          explanation="Port artıq err-disabled-dır; açmaq riskdir. Sübutlar saxlanılır, cihaz fiziki götürülür, 192.168.10.77-nin bütün fəaliyyəti zaman xətti üzrə bərpa olunur."),
    ),
    "Nə baş verdiyini (vaxt, port, otaq, MAC, IP), bunun niyə insident olduğunu, hücumçunun nə etməyə çalışdığını və ilk 3–4 addımınızı 4–7 cümlə ilə yazın.",
    "10 dekabr saat 02:47-də iclas otağındakı (211-C) istifadə olunmayan rozetkaya (SW-ACCESS-3 Fa0/22) naməlum cihaz qoşulub. Cihaz əvvəlcə mühasibat PC-sinin MAC-ını (00d0.ba00.0b03) təqlid edib (MACFLAP), sonra öz MAC-ı 0bad.c0de.0001 ilə DHCP-dən 192.168.10.77 alıb (hostname raspberrypi) və 9 saniyə ərzində bütün subnet-i ARP ilə skan edib. "
    "02:48-də port security pozuntusu portu err-disabled edib. Plansız, iş saatından kənar, naməlum cihaz, MAC spoofing və skan — bu, təhlükəsizlik insidentidir, konfiqurasiya səhvi deyil. "
    "İlk addımlar: portu bağlı saxlamaq, switch/DHCP/IDS loglarını sübut kimi qorumaq, otaq 211-də cihazı fiziki götürmək (chain of custody), 192.168.10.77-nin 02:47–02:48 arası bütün fəaliyyətini bərpa etmək, 09:05 CONFIG_I-ni AAA logları ilə təsdiqləmək və 802.1X / istifadə olunmayan portların söndürülməsini tövsiyə etmək.",
    ("Fa0/22 / otaq 211", "02:47", "0bad.c0de.0001", "192.168.10.77 / raspberrypi", "MAC spoofing (MACFLAP)", "ARP scan", "İnsident — səbəb", "Port bağlı qalır, sübut qorunur", "CONFIG_I yoxlanılır"),
)

MODULE = TrackModule(
    key="switching", num=4, category="basics", title="Hub vs Switch", title_az="Hub və Switch", icon="🔀",
    summary="Hub və switch, collision və broadcast domain, MAC Address Table, flooding/forwarding/filtering, STP (giriş), switch CLI, port security, MAC flooding və icazəsiz qoşulma, switch loglarının SOC analizi.",
    lessons=LESSONS, faq=FAQ, lab=LAB, cli="sw1", soc=SOC,
    real_tools=(
        ("Cisco IOS", "show mac address-table", "MAC ↔ port cədvəli"),
        ("Cisco IOS", "show mac address-table address <MAC>", "Şübhəli MAC-ın fiziki portu"),
        ("Cisco IOS", "show interfaces status", "Portların statusu, VLAN, duplex, sürət"),
        ("Cisco IOS", "show port-security interface <port>", "Port security vəziyyəti və pozuntular"),
        ("Cisco IOS", "show spanning-tree", "STP rolları və vəziyyətləri"),
        ("Wireshark", "eth.dst == ff:ff:ff:ff:ff:ff", "Broadcast frame-lər"),
        ("Wireshark", "arp.opcode == 2", "ARP cavabları (spoofing axtarışı)"),
    ),
    platform=(("Log Explorer — şəbəkə logları", "/logs"),),
)

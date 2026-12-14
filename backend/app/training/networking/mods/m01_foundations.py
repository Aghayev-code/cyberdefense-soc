"""Module 1: Network Foundations — 12 lessons (from the artifact topic 1 intro, sub-topics 1-3, lab 1, real life,
FAQ, troubleshooting, "see it yourself", break/fix, SOC view and the emergency incident; plus new material).

Deep IP/MAC/ARP/ICMP/port material lives in modules 5 and 8 (by the approved roadmap); here it is a first look.
All addresses, MACs, logs and captures are synthetic lab data.
"""
from __future__ import annotations

from app.training.networking.content_a import FOUNDATIONS as _V1
from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.track import Soc, TrackModule

# ---------------------------------------------------------------- 1. what is a network

WHAT = L(
    "network", "Şəbəkə nədir və hansı hissələrdən ibarətdir?",
    "Şəbəkə 4 hissədən ibarətdir: son cihazlar (məlumat orada yaranır), ara cihazlar (məlumatı daşıyır), media (kabel/Wi-Fi) və protokollar (qaydalar).",
    [
        S("Bu nədir və nə üçün yaradılıb?",
          "Kompüter şəbəkəsi (Computer Network) iki və ya daha çox cihazın məlumat mübadiləsi etmək və resursları (fayl, printer, internet) paylaşmaq üçün kabel və ya simsiz əlaqə ilə birləşdirilməsidir.\n"
          "Nə üçün yaradılıb? Məlumatı flaşkartla \"ayaqla daşımaq\" əvəzinə saniyələr içində istənilən məsafəyə ötürmək, bir printeri və ya serveri çox adamın istifadə etməsi, birgə işləmək üçün.\n"
          "Hansı problemi həll edir? Müxtəlif istehsalçıların cihazlarının bir-birini \"başa düşməsi\" problemini. Bunu ümumi qaydalar (protokollar) və ünvanlama (IP, MAC, port) təmin edir.\n"
          "Olmasaydı? İnternet, e-poçt, WhatsApp, onlayn bank, bulud, hətta universitetin elektron jurnalı olmazdı. Hər kompüter \"ada\" kimi tək qalardı.",
          "Şəbəkə poçt sisteminə bənzəyir. Məktub göndərmək üçün ünvan (şəhər, küçə, ev — IP ünvanı), mənzil sakini (evdəki konkret şəxs — port, yəni kompüterdəki konkret proqram), zərf (başlıqlar — header), poçtalyon və yollar (kabellər, switch-lər, router-lər) və ümumi qaydalar (zərfin necə yazılacağı — protokollar) lazımdır. Hər evin qapısında isə qapı nömrəsi lövhəsi var — o dəyişmir və binaya bağlıdır. Bu MAC ünvanıdır.",
          "Telefonunuzdan dostunuza WhatsApp mesajı göndərəndə mesaj telefonun Wi-Fi-ından ev routerinə, oradan provayderə, internetdən Meta serverlərinə və nəhayət dostunuzun telefonuna gedir. Bütün bu yol şəbəkələrdən ibarətdir."),
        S("Dörd əsas element",
          "Hər şəbəkədə dörd əsas element var:\n"
          "• End devices (son cihazlar) — istifadəçinin bilavasitə işlətdiyi və ya xidmət göstərən cihazlar: PC, laptop, smartfon, server, IP telefon, printer. Məlumat onlarda yaranır və onlarda bitir.\n"
          "• Intermediary devices (ara cihazlar) — məlumatı yönləndirənlər: hub, switch, router, access point, firewall.\n"
          "• Media (ötürmə mühiti) — mis kabel (UTP), optik lif (fiber), radio dalğaları (Wi-Fi).\n"
          "• Protokollar — \"danışıq qaydaları\": Ethernet, IP, TCP, UDP, HTTP, DNS və s.",
          "Son cihazlar məktubu yazan və oxuyan insanlardır, ara cihazlar poçt şöbələri, media yollar, protokollar isə poçtun qaydalarıdır.",
          code="Bir mesajın yolu: son cihaz → ara cihaz → son cihaz\n\n  [PC0]  ──UTP──  [Switch0]  ──UTP──  [PC1]\n  son cihaz        ara cihaz          son cihaz\n\n1. Mesaj PC0-da yaranır.\n2. Frame media (UTP kabel) üzərindən ara cihaza çatır.\n3. Switch frame-i protokol qaydalarına (Ethernet) görə hədəfə ötürür.\n4. Mesaj son cihazda (PC1) bitir."),
        S("Bu kurs necə qurulub?",
          "Bu modul bütün kursun əlifbasıdır. Switch (Modul 4) MAC ünvanları ilə, router (Modul 7) IP ünvanları ilə işləyir. DHCP (Modul 9) IP paylayır, DNS (Modul 10) adları IP-yə çevirir. Web, Mail, FTP (Modul 11, 13, 14) port nömrələri ilə fərqlənən tətbiqlərdir. VLAN (Modul 15) Layer 2 seqmentləri məntiqi olaraq bölür. Son modullarda (19–23) bütün bunlara SOC analitikinin gözü ilə baxacağıq.",
          "Hər modul eyni 5 hissədən ibarətdir: Nəzəriyyə → Bilik yoxlaması → Praktiki laboratoriya → SOC ssenarisi → Tamamlama.",
          note="SOC analitiki üçün şəbəkə biliyi \"dil\" kimidir: alertdəki IP, port, protokol və MAC sözlərini başa düşmədən heç bir hadisəni araşdırmaq mümkün deyil.", kind="soc"),
    ],
    [
        Q("q1", "Hansı cihaz son cihazdır (end device)?", ["Switch", "Router", "Printer", "Access point"], 2, "Printer məlumatın başladığı və ya bitdiyi cihazdır. Switch, router və AP ara cihazlardır."),
        Q("q2", "Protokol nədir?", ["Kabel növü", "Cihazların danışıq qaydaları", "Şəbəkə kartının adı", "Wi-Fi şifrəsi"], 1, "Protokol məlumatın necə formatlanacağını və ötürüləcəyini müəyyən edən razılaşdırılmış qaydalardır."),
        Q("q3", "Wi-Fi şəbəkənin hansı elementinə aiddir?", ["Media", "Son cihaz", "Protokol (yalnız)", "Server"], 0, "Radio dalğaları ötürmə mühitidir (media). Wi-Fi-ın öz protokolu da var (802.11), amma burada daşıyıcı rolundadır."),
        Q("q4", "Poçt bənzətməsində \"mənzildəki konkret şəxs\" nəyə uyğundur?", ["IP ünvanı", "MAC ünvanı", "Port nömrəsi", "Kabel"], 2, "Port kompüterdəki konkret proqramı (xidməti) göstərir, IP isə binanı (kompüteri)."),
    ],
    [PT("t1-a", "Şəbəkənin 4 hissəsini Packet Tracer-də tap", "ok", [
        ("do", "Packet Tracer-i açın. Aşağı sol paneldə End Devices kateqoriyasından 2 ədəd PC sürükləyin — bunlar son cihazlardır."),
        ("do", "Network Devices → Switches → 2960 seçib ortaya qoyun — bu ara cihazdır."),
        ("do", "Connections (ildırım ikonu) → Copper Straight-Through seçin; PC0 FastEthernet0 → Switch0 FastEthernet0/1, PC1 FastEthernet0 → FastEthernet0/2. Bu mediadır."),
        ("look", "Kabel uclarındakı üçbucaqlara baxın: əvvəl narıncı (switch portu STP ilə qalxır), ~30 saniyədən sonra yaşıl olur."),
        ("look", "Switch0-a klik → Config tabı → sol siyahıda portları görün. Bu cihaz protokolları (Ethernet, STP) işlədir."),
    ], "Topologiyada 2 son cihaz, 1 ara cihaz və 2 yaşıl kabel var. Bu topologiyanı saxlayın (File → Save As → m1-esas.pkt) — növbəti tapşırıqlarda istifadə edəcəyik.")],
)

# ---------------------------------------------------------------- 2. devices

DEVICES = L(
    "devices", "Son cihazlar və ara cihazlar",
    "Hər cihazın şəbəkədə bir rolu var: PC və server məlumat yaradır, switch LAN daxilində, router şəbəkələr arasında daşıyır, AP simsiz qoşur, firewall isə süzgəcdən keçirir.",
    [
        S("Ara cihazlar və onların işi",
          "Ara cihazları hansı ünvana baxıb qərar verdiklərinə görə ayırmaq ən asan yoldur. Bu kursda hər birini ayrıca modulda dərindən öyrənəcəyik.",
          "Hub hamıya qışqırır, switch adı ilə çağırır, router şəhərlər arasında yol tapır, firewall isə qapıda keşikçidir.",
          "Evdəki \"modem\" adətən bir qutuda router, switch, Wi-Fi access point, DHCP server və firewall-un birləşməsidir.",
          table=[["Cihaz", "OSI layer", "Nəyə baxır?", "Əsas işi", "Modul"],
                 ["Hub", "L1", "Heç nəyə (siqnalı təkrarlayır)", "Gələn siqnalı bütün portlara ötürür", "4"],
                 ["Switch", "L2", "MAC ünvanı", "Frame-i yalnız hədəf porta ötürür (LAN daxilində)", "4, 15"],
                 ["Router", "L3", "IP ünvanı", "Şəbəkələr arasında paket yönləndirir, default gateway olur", "7, 16"],
                 ["Access Point (AP)", "L1–L2", "MAC (simsiz)", "Simsiz cihazları kabelli LAN-a qoşur", "12"],
                 ["Firewall", "L3–L7", "IP, port, tətbiq", "Qaydalara görə trafikə icazə verir və ya bloklayır", "19"],
                 ["Modem / ONT", "L1–L2", "—", "Provayder xəttinin (DSL, fiber) siqnalını Ethernet-ə çevirir", "12"],
                 ["Multilayer switch", "L2–L3", "MAC və IP", "Switch + VLAN-lar arası routing", "15"]]),
        S("Son cihazların növləri",
          "• İstifadəçi cihazları: PC, laptop, smartfon, planşet.\n• Serverlər: veb, mail, DNS, DHCP, fayl, domen nəzarətçisi (Active Directory).\n• Şəbəkə ilə işləyən periferiya: printer, IP kamera, IP telefon.\n"
          "• IoT cihazları: ağıllı televizor, termostat, sensor, ağıllı lampa.\n• Sənaye cihazları (OT): PLC, SCADA panelləri.",
          "Son cihaz şəbəkənin \"sakinidir\": ya xidmət istəyir (client), ya da xidmət göstərir (server).",
          "Ofisdə \"bütün printerlər işləmir\" şikayəti çox vaxt printerlərin özündə deyil, onları birləşdirən ara cihazda (switch, VLAN) olur.",
          note="SOC baxışı: IoT və köhnə cihazlar (kamera, printer) çox vaxt ən zəif həlqədir — yenilənmir, standart parolla qalır. Asset inventarı (hansı cihaz hansı IP/MAC-dadır) SOC-un əsas alətlərindən biridir.", kind="soc"),
        S("Packet Tracer-də cihaz kateqoriyaları",
          "Packet Tracer-in aşağı sol panelində cihazlar kateqoriyalara bölünüb:\n• Network Devices → Routers (1941, 2911, ISR4331), Switches (2960, 3560), Hubs, Wireless Devices (Access Point, Home Router), Security (ASA firewall), WAN Emulation (Cloud, DSL modem).\n"
          "• End Devices → PC, Laptop, Server, Printer, IP Phone, Tablet, Smartphone.\n• Components → modullar (HWIC-2T, WIC).\n• Connections → kabellər (ildırım ikonu).\n• Miscellaneous və IoT → ağıllı ev və sənaye cihazları.",
          "Kateqoriyalar alət qutusunun bölmələri kimidir: hər tapşırıq üçün lazım olan cihazı oradan götürürük."),
    ],
    [
        Q("q1", "Hansı cihaz şəbəkələr arasında IP ünvanına görə yönləndirmə edir?", ["Hub", "Switch", "Router", "Access point"], 2, "Router L3 cihazıdır və fərqli IP şəbəkələri arasında paket daşıyır."),
        Q("q2", "Switch qərarı hansı ünvana görə verir?", ["IP", "MAC", "Port nömrəsi (80, 443)", "URL"], 1, "Switch L2 cihazıdır və frame-dəki hədəf MAC ünvanına baxır."),
        Q("q3", "Ev \"modemi\" adətən hansı funksiyaları birləşdirir?", ["Yalnız kabel", "Router, switch, Wi-Fi AP, DHCP və firewall", "Yalnız DNS server", "Yalnız printer serveri"], 1, "Ev routerləri çoxfunksiyalıdır. Bunu Modul 12-də ətraflı öyrənəcəyik."),
    ],
    [PT("t1-dev", "Packet Tracer-də cihaz kateqoriyalarını araşdır", "ok", [
        ("do", "Network Devices → Routers, Switches, Hubs, Wireless Devices, Security bölmələrini bir-bir açın."),
        ("look", "Hər cihazın üzərinə mausu gətirin — modelin adı görünür (məs. 2960-24TT, 1941)."),
        ("do", "m1-esas.pkt topologiyasına bir Hub-PT və bir Router 1941 əlavə edin (hələ qoşmayın)."),
        ("look", "Router 1941-ə klik → Physical tabında portları (GigabitEthernet0/0, 0/1) və boş modul yuvalarını görün."),
    ], "Hub, switch və router-in fiziki görünüşünü və portlarını gördünüz.")],
)

# ---------------------------------------------------------------- 3. media

MEDIA = L(
    "media", "Ötürmə mühiti: mis kabel, fiber, simsiz",
    "Məlumat üç yolla daşınır: mis kabeldə elektrik siqnalı, fiber-də işıq, simsiz şəbəkədə radio dalğaları. Seçim məsafəyə, sürətə və qiymətə bağlıdır.",
    [
        S("Üç növ media",
          "Burada ilk baxış veririk. Kabel növləri, standartlar və pin düzülüşü Modul 3-də (Fiziki qat və Ethernet), Wi-Fi isə Modul 12-də ətraflı öyrənilir.",
          "Mis kabel su borusu, fiber işıq tuneli, Wi-Fi isə havada yayılan səs kimidir.",
          table=[["Media", "Siqnal", "Tipik məsafə", "Üstünlük", "Çatışmazlıq"],
                 ["Mis (UTP, RJ-45)", "Elektrik", "100 m-ə qədər", "Ucuz, quraşdırması asan", "Elektromaqnit maneələrə həssas"],
                 ["Fiber (optik lif)", "İşıq", "Yüzlərlə m – onlarla km", "Çox sürətli, maneəyə dözümlü", "Bahalı, xüsusi alət tələb edir"],
                 ["Simsiz (Wi-Fi, 802.11)", "Radio", "Onlarla metr", "Kabelsiz hərəkət", "Paylaşılan mühit, maneə, təhlükəsizlik riski"]]),
        S("Media seçimi və təhlükəsizlik",
          "Kabeli qoşmaq üçün binaya fiziki daxil olmaq lazımdır, Wi-Fi isə divardan kənara, hətta küçəyə qədər yayılır. Ona görə simsiz şəbəkələr şifrələnməli (WPA2/WPA3) və qonaqlar ayrıca şəbəkədə saxlanmalıdır.",
          "Kabeldə danışmaq telefonda danışmaqdır, Wi-Fi-da danışmaq isə meydanda danışmaq.",
          "Ofisin dayanacağında oturan biri zəif qorunan Wi-Fi-a qoşulub daxili şəbəkəyə çıxa bilər — fiziki qapı bağlı olsa da.",
          note="Wi-Fi-da \"əlaqə tez-tez kəsilir\" şikayəti həm siqnal problemi, həm də deauthentication hücumu ola bilər. Fərqi Modul 12-də öyrənəcəyik.", kind="soc"),
    ],
    [
        Q("q1", "Hansı media işıqla məlumat daşıyır?", ["UTP", "Fiber", "Wi-Fi", "Koaksial"], 1, "Fiber optik lif işıq impulsları ilə işləyir."),
        Q("q2", "UTP kabelin tipik maksimum seqment uzunluğu nə qədərdir?", ["10 m", "100 m", "1 km", "40 km"], 1, "Ethernet UTP seqmenti 100 metrə qədərdir."),
        Q("q3", "Simsiz şəbəkə niyə əlavə təhlükəsizlik tələb edir?", ["Daha bahalıdır", "Siqnal bina divarlarından kənara yayılır", "Kabel lazımdır", "IP ünvanı yoxdur"], 1, "Radio dalğaları fiziki sərhəd tanımır, ona görə şifrələmə və autentifikasiya vacibdir."),
    ],
    [PT("t1-media", "Kabel növlərini Packet Tracer-də gör", "ok", [
        ("do", "Connections (ildırım ikonu) bölməsini açın."),
        ("look", "Copper Straight-Through (düz qara xətt), Copper Cross-Over (kəsik xətt), Fiber (narıncı), Serial DCE/DTE (qırmızı, saat ikonu ilə), Console (göy) kabellərini tapın."),
        ("do", "Mausu hər kabelin üzərinə gətirin və adını oxuyun. Automatically Choose Connection Type (ildırım) kabelini də görün — o, düzgün kabeli özü seçir, amma öyrənərkən onu istifadə etməyin."),
    ], "PT-dəki kabel növlərini tanıdınız; onların fərqini Modul 3-də praktiki öyrənəcəksiniz.")],
)

# ---------------------------------------------------------------- 4. topologies

TOPOLOGY = L(
    "topology", "Topologiyalar: bus, star, ring, mesh, hybrid",
    "Topologiya cihazların necə birləşdiyinin xəritəsidir. Fiziki topologiya kabellərin yerini, məntiqi topologiya isə məlumatın necə axdığını göstərir. Bu gün LAN-lar demək olar ki, həmişə star topologiyadır.",
    [
        S("Əsas topologiyalar",
          "• Bus (şin) — bütün cihazlar bir ümumi kabelə qoşulur. Köhnədir (koaksial Ethernet). Kabel bir yerdə qırılsa, hamı əlaqəni itirir.\n"
          "• Star (ulduz) — hər cihaz mərkəzi switch-ə ayrıca kabellə qoşulur. Bir kabel qırılsa, yalnız o cihaz təsirlənir. Müasir LAN-ların standartıdır.\n"
          "• Ring (halqa) — hər cihaz iki qonşusuna qoşulur və halqa yaranır. Köhnə Token Ring, bəzi provayder fiber halqaları.\n"
          "• Mesh (tor) — cihazlar bir-birinə çoxlu yolla qoşulur. Full mesh-də hər cihaz hər cihaza. Ehtiyatlılıq (redundancy) yüksəkdir, amma bahalıdır. İnternetin nüvəsi və data mərkəzləri partial mesh-dir.\n"
          "• Hybrid — yuxarıdakıların qarışığı. Məsələn, hər mərtəbədə star, mərtəbə switch-ləri arasında isə mesh.",
          "Star — hər evin şəhər mərkəzinə ayrıca yolu var. Bus — bütün evlər bir küçədədir. Mesh — hər evdən hər evə yol var.",
          "Universitetdə hər laboratoriya star-dır (PC-lər otağın switch-inə qoşulur), binalar arası fiber isə çox vaxt halqa və ya mesh qurulur ki, bir xətt qırılanda əlaqə kəsilməsin.",
          code="Star:            Bus:                         Mesh (full, 4 cihaz):\n   PC  PC        PC   PC   PC                  A ─── B\n    \\  /          |    |    |                  │ ╲ ╱ │\n    [SW]  ─ PC   ═╧════╧════╧═══ (bir kabel)   │ ╱ ╲ │\n    /  \\                                       C ─── D\n   PC  PC"),
        S("Full mesh-də kabel sayı",
          "Full mesh-də n cihaz üçün lazım olan link sayı n × (n − 1) / 2 düsturu ilə hesablanır. 4 cihaz → 6 link, 10 cihaz → 45 link, 50 cihaz → 1225 link. Ona görə full mesh yalnız kiçik, kritik qruplarda (məs. core router-lər) istifadə olunur.",
          "Sinifdə hər şagirdin hər şagirdlə əl sıxması: 30 şagird 435 dəfə əl sıxmalıdır.",
          table=[["Cihaz sayı (n)", "Full mesh link sayı"], ["3", "3"], ["4", "6"], ["5", "10"], ["10", "45"]]),
        S("Fiziki və məntiqi topologiya",
          "Fiziki topologiya kabellərin və cihazların real yerləşməsidir (hansı otaqda, hansı rəfdə). Məntiqi topologiya məlumatın axdığı yoldur — IP şəbəkələri, VLAN-lar, routing. Məsələn, köhnə hub şəbəkəsi fiziki olaraq star görünür, amma məntiqi olaraq bus kimi işləyir: hub siqnalı hamıya ötürür.",
          "Fiziki xəritə şəhərin küçələridir, məntiqi xəritə isə metro sxemi.",
          note="Packet Tracer-də yuxarı sol küncdə Logical (məntiqi) və Physical (fiziki) görünüşlər var.", kind="pt"),
    ],
    [
        Q("q1", "Müasir ofis LAN-ı adətən hansı fiziki topologiyadadır?", ["Bus", "Star", "Ring", "Full mesh"], 1, "Hər PC ayrıca kabellə switch-ə qoşulur — star."),
        Q("q2", "Full mesh topologiyada 5 cihaz üçün neçə link lazımdır?", ["5", "8", "10", "20"], 2, "5 × 4 / 2 = 10."),
        Q("q3", "Bus topologiyanın əsas çatışmazlığı nədir?", ["Çox bahalıdır", "Ümumi kabel qırılanda hamı əlaqəni itirir", "Mərkəzi cihaz lazımdır", "Wi-Fi tələb edir"], 1, "Bütün cihazlar bir kabeli paylaşır — o, tək nasazlıq nöqtəsidir (single point of failure)."),
        Q("q4", "Star topologiyada tək nasazlıq nöqtəsi hansıdır?", ["Hər PC", "Mərkəzi switch", "Kabel rəngi", "IP ünvanı"], 1, "Mərkəzi switch sıradan çıxsa, ona qoşulan bütün cihazlar əlaqəni itirir. Ona görə vacib switch-lər ehtiyatlı qurulur."),
    ],
    [PT("t1-topo", "Star və mesh topologiya qur", "ok", [
        ("do", "Yeni faylda 1 switch (2960) və 4 PC qoyun, hər PC-ni Straight-Through ilə switch-ə qoşun — bu star-dır."),
        ("do", "Kənarda 3 router (1941) qoyun və onları bir-birinə Cross-Over ilə qoşun (R1 Gi0/0 ↔ R2 Gi0/0, R2 Gi0/1 ↔ R3 Gi0/0, R3 Gi0/1 ↔ R1 Gi0/1) — bu 3 cihazlıq full mesh-dir."),
        ("look", "Router portları qırmızıdır, çünki router interfeysləri default olaraq söndürülüb (shutdown). Bunu Modul 7-də açacağıq."),
        ("do", "Yuxarı soldakı Physical düyməsinə basın, sonra Logical-a qayıdın."),
    ], "Star topologiyada 4 yaşıl link, mesh-də isə 3 link (n=3 → 3) gördünüz.")],
)

# ---------------------------------------------------------------- 5. network types

TYPES = L(
    "types", "Şəbəkə növləri: PAN, LAN, WLAN, MAN, WAN",
    "Fərq ölçüdədir: PAN (bir nəfər) → LAN (bina) → MAN (şəhər) → WAN (ölkələr). İnternet ən böyük WAN-dır.",
    [
        S("Növlər cədvəli",
          "Şəbəkələr əhatə dairəsinə görə adlanır. Ölçü böyüdükcə sürət adətən azalır, qiymət və mürəkkəblik artır, şəbəkəni isə çox vaxt başqası (provayder) idarə edir.",
          "PAN → LAN → MAN → WAN: otaq → bina → şəhər → dünya.",
          "Telefonunuz Bluetooth qulaqlıqla — PAN. Universitetin kompüter otağı — LAN. Universitetin şəhərdəki 3 binası fiber ilə birləşibsə — MAN. Bankın Bakı və Gəncə filialları — WAN.",
          table=[["Növ", "Tam adı", "Əhatə dairəsi", "Nümunə", "Kim idarə edir?"],
                 ["PAN", "Personal Area Network — şəxsi şəbəkə", "1–10 metr", "Telefon + Bluetooth qulaqlıq + smart saat", "Şəxsin özü"],
                 ["LAN", "Local Area Network — lokal şəbəkə", "Bir otaq, mərtəbə, bina", "Evdəki Wi-Fi, universitet kompüter laboratoriyası, ofis", "Təşkilat / ev sahibi"],
                 ["WLAN", "Wireless LAN — simsiz lokal şəbəkə", "LAN ilə eyni", "Kafedə Wi-Fi", "Təşkilat"],
                 ["MAN", "Metropolitan Area Network — şəhər şəbəkəsi", "Bir şəhər", "Universitetin şəhərin müxtəlif yerlərindəki binalarını fiber ilə birləşdirən şəbəkə, şəhər Wi-Fi-ı", "Provayder / bələdiyyə / böyük təşkilat"],
                 ["WAN", "Wide Area Network — geniş şəbəkə", "Ölkələr, qitələr", "Bankın Bakı və Gəncə filiallarını birləşdirən şəbəkə; ən böyük WAN — İnternet", "Telekom operatorları"]]),
        S("Real həyatda necə işləyir?",
          "• Evdə: provayderin fiber (GPON) və ya mis xətti ONT/modem-ə gəlir, oradan ev routeri (router + switch + Wi-Fi + DHCP + NAT) bütün cihazlara private IP (192.168.x.x) paylayır. Evdəki bütün cihazlar bir LAN-dır, internet isə WAN-dır.\n"
          "• Universitetdə: hər mərtəbədə access switch-lər, binanın mərkəzində distribution/core switch-lər, binalar arasında fiber xətlər (MAN), internetə çıxışda firewall və router. Laboratoriyalar ayrıca VLAN-larda olur (Modul 15).\n"
          "• Bulud serverləri (AWS, Azure, Google Cloud): virtual maşınlar private IP (məs. 10.0.1.25) alır, internetə public IP və ya NAT gateway ilə çıxır. Bulud \"VPC\" (Virtual Private Cloud) şəbəkələri məhz bu kursdakı subnet və IP prinsipləri ilə qurulur.\n"
          "• Şirkət filialları: WAN üzərindən VPN tunelləri və ya provayderin MPLS/SD-WAN xidməti ilə birləşir (Modul 19).",
          "Ev LAN-ı mənzilin daxili dəhlizləridir, WAN isə şəhərlərarası magistral yol.",
          "Bank filialı Gəncədə, data mərkəzi Bakıdadır. Filial işçisinin hər əməliyyatı WAN üzərindən Bakıya gedir — ona görə WAN xəttinin kəsilməsi filialın işini dayandırır."),
        S("İntranet, ekstranet, internet",
          "• İnternet — hamıya açıq qlobal şəbəkələr şəbəkəsi.\n• İntranet — təşkilatın daxili, yalnız işçilər üçün olan şəbəkəsi və xidmətləri (məs. intranet.netlab.local portalı).\n• Ekstranet — intranetin tərəfdaşlara və təchizatçılara nəzarətli şəkildə açılmış hissəsi.",
          "İnternet şəhərin meydanı, intranet şirkətin daxili ofisi, ekstranet isə qonaqlar üçün ayrılmış görüş otağıdır.",
          note="SOC baxışı: daxili (intranet) IP-dən xarici (internet) IP-yə gedən trafik \"outbound\", əksi \"inbound\" adlanır. Alertdə ilk sual: bu trafik hansı istiqamətdədir?", kind="soc"),
    ],
    [
        Q("q1", "Universitetin şəhərdəki 3 binasını birləşdirən şəbəkə hansı növdür?", ["PAN", "LAN", "MAN", "WLAN"], 2, "Bir şəhər miqyasında binaları birləşdirən şəbəkə MAN-dır."),
        Q("q2", "Ən böyük WAN hansıdır?", ["Ofis Wi-Fi", "İnternet", "Bluetooth", "Intranet"], 1, "İnternet dünyanın ən böyük WAN-ıdır."),
        Q("q3", "Smart saatın telefonla Bluetooth əlaqəsi hansı şəbəkədir?", ["PAN", "LAN", "MAN", "WAN"], 0, "Bir neçə metrlik şəxsi şəbəkə PAN-dır."),
        Q("q4", "Yalnız şirkət işçilərinin daxil ola bildiyi daxili portal necə adlanır?", ["Ekstranet", "İntranet", "İnternet", "DMZ"], 1, "Daxili, işçilər üçün olan şəbəkə və xidmətlər intranetdir."),
    ],
    [PT("t1-b", "LAN və WAN-ı Packet Tracer-də vizual ayırd et", "lim", [
        ("do", "Yuxarı sol küncdə Logical görünüşündən Physical görünüşə keçin (Ctrl+Shift+P də işləyə bilər) — şəhər/bina/otaq iyerarxiyasını görün."),
        ("look", "Intercity → City → Building → Wiring Closet səviyyələrinə klikləyin: LAN bir otaqda/binada, WAN isə şəhərlər arasında qurulur."),
        ("do", "Yenidən Logical görünüşə qayıdın. Place Note (N düyməsi) ilə switch-in yanına LAN 1 yazın."),
    ], "Physical görünüşdə LAN-ın bina daxilində, WAN-ın şəhərlər arasında olduğunu gördünüz.",
       "Packet Tracer məsafəni (metr/km) modelləşdirmir: \"LAN\" və \"WAN\" PT-də yalnız məntiqi fərqdir — router-lər arası link WAN kimi düşünülür. PAN (Bluetooth) PT-də praktiki olaraq öyrədilmir.")],
)

# ---------------------------------------------------------------- 6. client-server

CLIENT_SERVER = L(
    "client-server", "Client-Server və Peer-to-Peer",
    "Client soruşur (request), server cavab verir (response). Server sorğunu gözləyir və adətən static IP-yə malikdir. P2P-də hər cihaz həm client, həm server ola bilər.",
    [
        S("Client və server",
          "Server (xidmət göstərən) sorğuları gözləyən və cavab verən proqram və ya kompüterdir: veb server, mail server, DNS server, fayl server. Adətən 7/24 işləyir və sabit (static) IP ünvanına malikdir.\n"
          "Client (müştəri) sorğu göndərən tərəfdir: brauzer, Outlook, WhatsApp tətbiqi, ping əmri.\n"
          "Client-Server modeli: client \"istəyir\", server \"verir\". Bir server minlərlə client-ə xidmət edə bilər.\n"
          "Peer-to-Peer (P2P): hər cihaz həm client, həm server ola bilər (məs. torrent, iki kompüterin birbaşa fayl paylaşması).",
          "Restoran: müştəri (client) menyudan sifariş verir (request), mətbəx (server) hazırlayıb qaytarır (response). Mətbəx müştərinin yanına özü gəlmir — həmişə sorğunu gözləyir.",
          "Brauzerdə saytı açanda brauzer client, saytın kompüteri isə serverdir.",
          code="Client → Server sorğu-cavab\n\n  [PC0 client] ── Request: \"səhifəni ver\" ──▶ [Server0]\n                                              ⚙ HTTP xidməti sorğunu emal edir\n  [PC0 client] ◀── Response: HTML ────────── [Server0]"),
        S("Rol \"kompüter\" deyil, \"proqram\"dır",
          "Eyni kompüter eyni anda həm client, həm server ola bilər: noutbukunuzda brauzer (client) açıqdır və eyni zamanda fayl paylaşımı (server, port 445) aktivdir. Server rolunu proqram dinlədiyi port müəyyən edir: veb server 80/443-ü, DNS server 53-ü dinləyir (Modul 8).",
          "Eyni adam həm müştəri ola bilər (kafedə qəhvə alır), həm də satıcı (öz dükanında).",
          table=[["", "Client-Server", "Peer-to-Peer"],
                 ["Kim xidmət göstərir?", "Mərkəzi server", "Hər iştirakçı"],
                 ["İdarəetmə və təhlükəsizlik", "Mərkəzləşdirilmiş, asan", "Dağınıq, çətin"],
                 ["Miqyas", "Server gücü ilə məhdud", "İştirakçı artdıqca artır"],
                 ["Nümunə", "Veb sayt, e-poçt, Active Directory", "Torrent, kiçik ofisdə qovluq paylaşımı"]],
          note="SOC baxışı: adi istifadəçi kompüteri (client) birdən çoxlu gələn bağlantı qəbul etməyə başlasa (server kimi davranarsa), bu, icazəsiz xidmət və ya arxa qapı (backdoor) əlaməti ola bilər.", kind="soc"),
    ],
    [
        Q("q1", "Kim sorğunu başladır?", ["Server", "Client", "Switch", "Router"], 1, "Client request göndərir, server response qaytarır."),
        Q("q2", "Serverlər adətən hansı IP növündən istifadə edir?", ["Dynamic (DHCP)", "Static", "APIPA", "Loopback"], 1, "Client-lər serveri həmişə eyni ünvanda tapa bilsin deyə serverlərə static IP verilir."),
        Q("q3", "Torrent hansı modelə nümunədir?", ["Client-Server", "Peer-to-Peer", "Mainframe", "Bus"], 1, "Torrentdə hər iştirakçı həm yükləyir, həm paylaşır."),
    ],
    [PT("t1-c", "PC → Server: ilk client-server əlaqəsi", "ok", [
        ("do", "m1-esas.pkt-ə End Devices → Server əlavə edin və Switch0 Fa0/3-ə Straight-Through ilə qoşun."),
        ("do", "Server0 → Desktop → IP Configuration → Static: 192.168.1.100 / 255.255.255.0. PC0: 192.168.1.10 / 255.255.255.0."),
        ("look", "Server0 → Services tabı: HTTP, DNS, DHCP, FTP, EMAIL... — server xidmət göstərən cihazdır. HTTP-nin On olduğunu görün."),
        ("do", "PC0 → Desktop → Web Browser → URL: http://192.168.1.100 → Go."),
    ], "PC0-un brauzerində Packet Tracer-in standart veb səhifəsi açılır — client sorğu göndərdi, server cavab verdi.")],
)

# ---------------------------------------------------------------- 7. performance

PERF = L(
    "performance", "Bandwidth, latency, throughput, jitter, packet loss",
    "Bandwidth yolun enidir (maksimum tutum), throughput faktiki keçən məlumatdır, latency gecikmədir, jitter gecikmənin dəyişkənliyidir, packet loss isə itən paketlərin payıdır.",
    [
        S("Beş əsas göstərici",
          "• Bandwidth (zolaq genişliyi) — linkin nəzəri maksimum tutumu, saniyədə bit ilə (Mbps, Gbps). Məsələn, FastEthernet 100 Mbps-dir.\n"
          "• Throughput (faktiki ötürmə) — real vaxtda keçən məlumat. Həmişə bandwidth-dən azdır (başlıqlar, toqquşmalar, tıxac, ən zəif link).\n"
          "• Latency (gecikmə) — paketin mənbədən hədəfə çatma müddəti, millisaniyə (ms) ilə. ping-in göstərdiyi time= dəyəri gediş-gəliş (RTT) müddətidir.\n"
          "• Jitter — gecikmənin paketdən-paketə dəyişməsi. Səsli və video zənglərdə \"robot səsi\" yaradır.\n"
          "• Packet loss — itən paketlərin faizi. ping-in sonunda \"Lost = 1 (25% loss)\" kimi görünür.",
          "Bandwidth magistralın zolaq sayıdır, throughput isə tıxacda faktiki keçən maşın sayı. Latency evdən işə nə qədər vaxtda çatmağınızdır, jitter isə bu vaxtın hər gün fərqli olmasıdır.",
          "Provayder \"100 Mbps\" vəd edir (bandwidth), speedtest isə 63 Mbps göstərir (throughput). Oyunda ping 20 ms-dirsə yaxşıdır, 200 ms-dirsə oyun \"donur\" (latency).",
          table=[["Göstərici", "Vahid", "Necə ölçülür?", "Kimə ən çox təsir edir?"],
                 ["Bandwidth", "Mbps, Gbps", "Interfeys sürəti (show interfaces, BW)", "Böyük fayl yükləmələri"],
                 ["Throughput", "Mbps", "Speedtest, iperf, NetFlow", "Hamıya"],
                 ["Latency (RTT)", "ms", "ping, tracert", "Oyun, VoIP, interaktiv tətbiqlər"],
                 ["Jitter", "ms", "VoIP monitorinqi, ping ardıcıllığı", "Səs və video zənglər"],
                 ["Packet loss", "%", "ping statistikası, interfeys xətaları", "Hamıya (TCP yenidən göndərir, UDP itirir)"]]),
        S("Bit və bayt",
          "Şəbəkə sürətləri bit ilə (Mbps — megabit), fayl ölçüləri isə bayt ilə (MB — megabayt) ölçülür. 1 bayt = 8 bit. Ona görə 100 Mbps xətt ideal halda saniyədə təxminən 12.5 MB yükləyir.",
          "Bit tək kərpicdir, bayt isə 8 kərpiclik blok.",
          "1 GB-lıq faylı 100 Mbps xəttlə yükləmək: 1 GB ≈ 8000 Mbit → 8000 / 100 = 80 saniyə (ideal halda).",
          code="1 bayt (B)       = 8 bit (b)\n100 Mbps ÷ 8     ≈ 12.5 MB/s\n1 Gbps   ÷ 8     ≈ 125 MB/s",
          note="SOC baxışı: gecə saatlarında bir istifadəçi kompüterindən xaricə qeyri-adi böyük throughput (gigabaytlarla outbound trafik) məlumat sızmasının (exfiltration) əlaməti ola bilər. Bunu Modul 21-də NetFlow loglarında araşdıracağıq.", kind="soc"),
    ],
    [
        Q("q1", "ping-in göstərdiyi time=20ms dəyəri nəyi ölçür?", ["Bandwidth", "Gediş-gəliş gecikməsi (RTT, latency)", "Packet loss", "Throughput"], 1, "ping Echo Request göndərib Echo Reply-in qayıtmasına qədər keçən vaxtı ölçür."),
        Q("q2", "100 Mbps xətt ideal halda saniyədə təxminən neçə megabayt ötürür?", ["100 MB", "50 MB", "12.5 MB", "1 MB"], 2, "100 / 8 = 12.5 MB/s."),
        Q("q3", "Səsli zəngdə \"robot səsi\" ən çox hansı göstəricidən yaranır?", ["Yüksək bandwidth", "Jitter", "Static IP", "MTU"], 1, "Gecikmənin dəyişkənliyi (jitter) səs paketlərini qeyri-bərabər çatdırır."),
        Q("q4", "Throughput niyə bandwidth-dən az olur?", ["Həmişə bərabərdir", "Başlıqlar, tıxac, toqquşmalar və yolun ən zəif linki səbəbindən", "IP ünvanına görə", "Kabelin rənginə görə"], 1, "Bandwidth nəzəri maksimumdur; real şərtlər faktiki ötürməni azaldır."),
    ],
)

# ---------------------------------------------------------------- 8. protocols

PROTOCOLS = L(
    "protocols", "Protokol anlayışı və standartlar",
    "Protokol cihazların necə danışacağını müəyyən edən razılaşmadır: mesajın formatı, ardıcıllığı, ünvanlanması və xətaların necə idarə olunacağı. Standartları IEEE, IETF (RFC) və digər təşkilatlar yazır.",
    [
        S("Protokol nəyi müəyyən edir?",
          "• Format — mesajın hansı sahələrdən ibarət olduğu (başlıq, məlumat, yoxlama cəmi).\n• Ünvanlama — kim göndərir, kimə gedir (MAC, IP, port).\n• Ardıcıllıq və vaxt — kim birinci danışır, cavab nə qədər gözlənilir (məs. TCP 3-way handshake).\n"
          "• Xəta idarəsi — itən və ya zədələnmiş məlumat nə olur (FCS, yenidən göndərmə).\n• Ölçü — mesaj nə qədər böyük ola bilər (MTU).",
          "Protokol diplomatik protokol kimidir: kim kimə necə müraciət edir, kim birinci əl uzadır, nə vaxt danışmaq olar.",
          "Telefon zəngində də protokol var: \"Alo\" → \"Salam, mən Əliyəm\" → söhbət → \"Sağ ol\" → dəstəyi qoymaq. Biri qaydanı pozsa (cavab gözləmədən danışsa), söhbət alınmır."),
        S("Kim standart yazır?",
          "• IEEE — Ethernet (802.3), Wi-Fi (802.11), VLAN (802.1Q), 802.1X standartları.\n• IETF — internet protokolları: IP, TCP, UDP, DNS, HTTP. Onların sənədləri RFC (Request for Comments) adlanır, məsələn, RFC 791 (IPv4), RFC 1918 (private IP-lər).\n"
          "• ISO — OSI modeli.\n• IANA — port nömrələrinin və IP ünvan bloklarının qeydiyyatı.\n• W3C — veb (HTML) standartları.\n"
          "Açıq standartlar müxtəlif istehsalçıların (Cisco, Huawei, Juniper) cihazlarının bir-biri ilə işləməsinə imkan verir. Cisco-ya məxsus protokollar da var (məs. CDP), onlar yalnız Cisco cihazlarında işləyir.",
          "Standart elektrik rozetkası kimidir: hansı firmanın cihazı olursa olsun, eyni rozetkaya taxılır.",
          table=[["Protokol", "Nə edir?", "Layer", "Modul"],
                 ["Ethernet", "LAN-da frame ötürmə", "L2", "3"], ["ARP", "IP → MAC tapma", "L2/L3", "5"], ["IP", "Ünvanlama və yönləndirmə", "L3", "5, 7"],
                 ["ICMP", "Diaqnostika (ping, tracert)", "L3", "5"], ["TCP / UDP", "Etibarlı / sürətli ötürmə, portlar", "L4", "8"],
                 ["DHCP", "Avtomatik IP paylama", "L7", "9"], ["DNS", "Ad → IP", "L7", "10"], ["HTTP / HTTPS", "Veb", "L7", "11"],
                 ["SMTP / IMAP / POP3", "E-poçt", "L7", "13"], ["FTP / SMB", "Fayl ötürmə", "L7", "14"], ["SSH / Syslog / SNMP / NTP", "İdarəetmə və loglar", "L7", "18"]]),
        S("Protokollar və təhlükəsizlik",
          "Bir çox köhnə protokol (ARP, DHCP, Telnet, FTP, HTTP) etibarlı daxili şəbəkə üçün yazılıb: autentifikasiya və şifrələmə yoxdur. Hücumların çoxu da məhz bu \"güvənən\" qaydalardan istifadə edir. Müasir alternativlər: Telnet → SSH, FTP → SFTP, HTTP → HTTPS.",
          "Köhnə protokollar açıq kartla göndərilən məktublar kimidir: yolda hər kəs oxuya bilər.",
          note="SOC baxışı: şirkət şəbəkəsində Telnet (TCP 23) və ya şifrəsiz FTP trafikinin görünməsi özlüyündə bir tapıntıdır — parollar açıq mətnlə gedir.", kind="soc"),
    ],
    [
        Q("q1", "İnternet protokollarının standart sənədləri necə adlanır?", ["ISO", "RFC", "IEEE 802", "CVE"], 1, "IETF-in sənədləri RFC (Request for Comments) adlanır."),
        Q("q2", "Wi-Fi hansı standart ailəsinə aiddir?", ["IEEE 802.3", "IEEE 802.11", "RFC 1918", "ISO 27001"], 1, "802.11 simsiz LAN, 802.3 isə Ethernet standartıdır."),
        Q("q3", "Telnet-in əsas təhlükəsizlik problemi nədir?", ["Çox yavaşdır", "Parol və əmrləri şifrəsiz ötürür", "UDP istifadə edir", "IPv6 dəstəkləmir"], 1, "Telnet məlumatı açıq mətnlə göndərir; əvəzinə SSH istifadə olunmalıdır."),
    ],
)

# ---------------------------------------------------------------- 9. addressing (first look)

ADDRESSING = L(
    "addressing", "Ünvanlamaya ilk baxış: IP, MAC, port",
    "Hər paketdə üç ünvan səviyyəsi var: MAC (bu LAN-da hansı kart?), IP (hansı kompüter, hansı şəbəkə?), port (kompüterdə hansı proqram?). Dərin məlumat Modul 5 (IP, MAC, ARP) və Modul 8-dədir (portlar).",
    [
        S("Üç ünvan",
          "• MAC ünvanı — şəbəkə kartının fiziki ünvanı (48 bit, məs. 00-1A-2B-3C-4D-25). Yalnız lokal şəbəkədə (LAN) işləyir. Switch-lər ona baxır.\n"
          "• IP ünvanı — cihazın məntiqi ünvanı (IPv4: 32 bit, məs. 192.168.10.25). Şəbəkələr arasında işləyir. Router-lər ona baxır.\n"
          "• Port nömrəsi — kompüterin içində konkret proqramı göstərir (məs. 443 — HTTPS veb server, 53 — DNS). Firewall-lar çox vaxt ona baxır.",
          "MAC qapıdakı nömrə lövhəsi, IP poçt ünvanı (şəhər, küçə, ev), port isə mənzil nömrəsidir.",
          "Brauzerdə https://intranet.netlab.local açanda kompüteriniz serverin IP-sinə (192.168.20.80), 443-cü porta müraciət edir, frame isə ilk olaraq gateway-in MAC ünvanına göndərilir.",
          table=[["Ünvan", "Layer", "Uzunluq", "Nümunə", "Nə vaxt dəyişir?"],
                 ["MAC", "L2", "48 bit", "00-1A-2B-3C-4D-25", "Hər router-də frame-in MAC-ları yenidən yazılır"],
                 ["IP", "L3", "32 bit (IPv4)", "192.168.10.25", "Yol boyu dəyişmir (NAT istisna)"],
                 ["Port", "L4", "16 bit (0–65535)", "443", "Yol boyu dəyişmir (NAT/PAT istisna)"]]),
        S("Port ≠ switch portu",
          "Eyni söz, tamamilə fərqli anlayışlar: switch portu (Fa0/1, Gi0/1) fiziki yuvadır, Layer 1–2. TCP/UDP portu (80, 443) kompüterin daxilində proqramı göstərən məntiqi nömrədir, Layer 4.",
          "Switch portu binanın giriş qapısıdır, TCP portu isə binanın içindəki mənzil nömrəsi."),
        S("SOC üçün \"5-tuple\" vərdişi",
          "SOC analitiki gündə minlərlə bağlantı qeydi (flow log, firewall log) görür. Hər qeyd bu ünvanlardan ibarətdir: Source IP, Source Port, Destination IP, Destination Port, Protocol (TCP/UDP), bytes, action. Bu 5 sahə (5-tuple) olmadan heç bir hadisəni analiz etmək mümkün deyil.\n"
          "Hər alert-də əvvəlcə 5 sahəni yazın, sonra soruşun: bu IP daxilidir, yoxsa xarici (private/public)? Port hansı xidmətə aiddir? TCP handshake tamamlanıb (SYN → SYN-ACK → ACK), yoxsa yalnız SYN göndərilib (skan)?",
          "5-tuple bir telefon zənginin qeydi kimidir: kim (IP), hansı daxili nömrədən (port), kimə, hansı daxili nömrəyə və hansı xətlə (protokol) zəng edib.",
          code="Nümunə firewall qeydi (sintetik):\n2026-12-10 10:42:17 ALLOW TCP 192.168.10.25:51544 -> 192.168.20.80:443 bytes=18234\n\nSource IP   = 192.168.10.25   (daxili, private)\nSource Port = 51544           (client-in təsadüfi portu)\nDest IP     = 192.168.20.80   (daxili server)\nDest Port   = 443             (HTTPS)\nProtocol    = TCP", kind="soc",
          note="Bu vərdiş bütün SOC modullarının (19–23) əsasıdır."),
    ],
    [
        Q("q1", "Router paketi hansı ünvana görə yönləndirir?", ["MAC", "IP", "Port", "Hostname"], 1, "Router L3 cihazıdır və hədəf IP-yə baxır."),
        Q("q2", "Paket iki router-dən keçərək hədəfə çatır. Yol boyu hansı sahələr DƏYİŞMİR (NAT yoxdursa)?", ["Source MAC və Destination MAC", "Source IP və Destination IP", "Destination MAC və TTL", "Bütün sahələr dəyişir"], 1, "IP ünvanları uçdan-uca qalır; MAC ünvanları hər router-də yenidən yazılır, TTL isə hər router-də 1 azalır."),
        Q("q3", "Fa0/1 nədir?", ["TCP portu", "Switch-in fiziki portu (interfeysi)", "IP ünvanı", "MAC ünvanı"], 1, "Fa0/1 FastEthernet interfeysidir — fiziki yuva. TCP portu isə məntiqi nömrədir."),
        Q("q4", "5-tuple-a hansı daxil deyil?", ["Source IP", "Destination Port", "Protocol", "MAC ünvanı"], 3, "5-tuple: Source IP, Source Port, Destination IP, Destination Port, Protocol."),
    ],
)

# ---------------------------------------------------------------- 10. the packet's journey

JOURNEY = L(
    "packet-path", "Paketin yolu: mesaj başdan sona necə gedir?",
    "Mesaj tətbiqdə yaranır, başlıqlarla bükülür, lokal şəbəkədə MAC ilə, şəbəkələr arasında isə IP ilə daşınır. Hər router-də MAC-lar yenidən yazılır və TTL 1 azalır, IP-lər isə sabit qalır.",
    [
        S("Addım-addım: PC-ANALYST → intranet serveri",
          "1. İstifadəçi brauzerdə intranet.netlab.local yazır.\n2. DNS: kompüter adı IP-yə çevirir → 192.168.20.80 (Modul 10).\n3. Qərar: hədəf mənim şəbəkəmdə (192.168.10.0/24) deyil → paketi default gateway-ə (192.168.10.1) göndərməliyəm (Modul 7).\n"
          "4. ARP: gateway-in MAC-ını bilmirəm → broadcast ilə soruşuram: \"192.168.10.1 kimdir?\" → cavab: 00-0c-29-aa-10-01 (Modul 5).\n"
          "5. Frame: Src MAC = mənim kartım, Dst MAC = router; Src IP = 192.168.10.25, Dst IP = 192.168.20.80; Dst Port = 443.\n"
          "6. Switch frame-i hədəf MAC-a görə router-in portuna ötürür (Modul 4).\n7. Router TTL-i 1 azaldır, routing cədvəlinə baxır, yeni frame qurur: Src MAC = router, Dst MAC = server. IP-lər dəyişmir.\n"
          "8. Server paketi açır (decapsulation), 443-cü portdakı veb server cavab qaytarır. Cavab eyni yolla geri gəlir.",
          "Məktub poçt şöbəsindən şöbəyə keçəndə zərfin üstündəki \"kimdən → kimə\" (IP) dəyişmir, amma hər şöbədə yeni kuryer (MAC) götürür.",
          code="[PC-ANALYST 192.168.10.25] → [SW1] → [R1 .10.1 | .20.1] → [SW2] → [intranet 192.168.20.80]\n\nHop 1 (LAN 10): Src MAC 00-1A-2B-3C-4D-25  Dst MAC 00-0c-29-aa-10-01 (R1)\n                Src IP 192.168.10.25  Dst IP 192.168.20.80  TTL 128\nHop 2 (LAN 20): Src MAC 00-0c-29-aa-20-01 (R1)  Dst MAC 00-0c-29-bb-20-80\n                Src IP 192.168.10.25  Dst IP 192.168.20.80  TTL 127"),
        S("WhatsApp mesajı OSI-də",
          "• L7 — WhatsApp protokolu və mesajın özü.\n• L6 — uçdan-uca şifrələmə (Signal protokolu).\n• L4 — TCP/TLS (mesajlar) və ya UDP (səsli zəng).\n• L3 — telefonunuzun IP-si → Meta serverlərinin IP-si.\n"
          "• L2 — Wi-Fi (802.11) və ya mobil şəbəkənin radio frame-ləri.\n• L1 — radio dalğaları, provayderin fiber xətləri, okean altındakı kabellər.",
          "Bir mesaj yeddi mərtəbəli binadan enib, dünyanı dolaşıb, başqa binaya qalxır.",
          "OSI modelini Modul 2-də ətraflı öyrənəcəyik."),
        S("TTL — paketin \"ömrü\"",
          "TTL (Time To Live) IP başlığındakı sayğacdır. Hər router onu 1 azaldır; 0 olanda paket atılır və göndərənə ICMP \"Time Exceeded\" mesajı qayıdır. Bu, döngüdə ilişən paketlərin şəbəkəni sonsuza qədər doldurmasının qarşısını alır. tracert məhz bu mexanizmdən istifadə edir.\n"
          "Default TTL əməliyyat sisteminə görə dəyişir: Windows 128, Linux 64, Cisco cihazları 255. ping cavabındakı TTL-dən hədəfin təxmini OS-unu və aradakı router sayını təxmin etmək olar: Linux server (64) 1 router arxasındadırsa, TTL=63 görünür.",
          "TTL bileti kimidir: hər stansiyada bir deşik vurulur; deşiklər bitəndə sərnişin qatardan düşürülür.",
          note="SOC baxışı: eyni hostdan gələn paketlərdə TTL qəfil dəyişirsə (məs. 128 → 64), trafiki başqa cihaz göndərə bilər (spoofing, NAT, proxy). Bu, araşdırma üçün kiçik, amma faydalı göstəricidir.", kind="soc"),
    ],
    [
        Q("q1", "Hədəf başqa şəbəkədədirsə, PC frame-i hansı MAC ünvanına göndərir?", ["Hədəf serverin MAC-ına", "Default gateway-in (router-in) MAC-ına", "FF:FF:FF:FF:FF:FF", "DNS serverin MAC-ına"], 1, "Başqa şəbəkəyə gedən paket əvvəlcə gateway-ə çatmalıdır, ona görə frame-in hədəf MAC-ı router-indir."),
        Q("q2", "Router paketi ötürərkən IP başlığında nəyi dəyişir?", ["Source IP", "Destination IP", "TTL", "Heç nəyi"], 2, "Router TTL-i 1 azaldır (və checksum-u yeniləyir). IP ünvanları NAT yoxdursa dəyişmir."),
        Q("q3", "Linux serverə ping-də TTL=62 gəlir. Arada təxminən neçə router var?", ["0", "1", "2", "64"], 2, "Linux default TTL 64-dür: 64 − 62 = 2 router."),
        Q("q4", "Paketin yolunda ilk addım (ad yazıldıqda) hansıdır?", ["ARP", "DNS ilə adın IP-yə çevrilməsi", "TCP handshake", "Router TTL azaldır"], 1, "Əvvəlcə ad IP-yə çevrilir; sonra qərar (lokal/gateway), ARP, və nəhayət bağlantı."),
    ],
    [PT("t1-path", "Paketin yolunu Simulation Mode-da izlə", "ok", [
        ("do", "m1-esas.pkt-də PC0 → Desktop → Command Prompt açın."),
        ("sim", "Simulation rejiminə keçin, Edit Filters → yalnız ARP və ICMP."),
        ("cmd", "PC0> ping 192.168.1.100"),
        ("sim", "▶| Capture/Forward ilə addım-addım irəliləyin. Zərfin PC0 → Switch0 → Server0 yolunu izləyin."),
        ("look", "Switch0 üzərindəki ICMP zərfinə klikləyin: Out Layers-də switch-in yalnız Layer 2-də işlədiyini görün."),
    ], "Paketin hər cihazdan keçdiyini və switch-in yalnız MAC-a baxdığını gördünüz.")],
)

# ---------------------------------------------------------------- 11. first diagnostics

DIAG = L(
    "first-diagnostics", "İlk diaqnostika: ipconfig, ping, arp, tracert, nslookup",
    "Beş əmr şəbəkə problemlərinin çoxunu göstərir: ipconfig (mənim ünvanım), ping (əlaqə varmı?), arp -a (MAC öyrənilibmi?), tracert (yol harada qırılır?), nslookup (ad işləyirmi?). Problemi OSI üzrə aşağıdan yuxarı yoxlayın.",
    [
        S("Beş əsas əmr",
          "Bu əmrləri Windows Command Prompt-da, Packet Tracer PC-sinin Desktop → Command Prompt-unda və platformanın Lab Terminalında işlədə bilərsiniz.",
          "Həkim xəstəyə ilk dəfə baxanda temperatur, təzyiq və nəbzi ölçür. Şəbəkə mühəndisi də ilk olaraq bu beş əmri işlədir.",
          table=[["Əmr", "Nə edir və nə üçün lazımdır?"],
                 ["ipconfig", "Interfeysin IP, Subnet Mask və Default Gateway məlumatını göstərir — IP-nin düzgün yazıldığını yoxlamaq üçün."],
                 ["ipconfig /all", "Əlavə olaraq MAC ünvanını (Physical Address), DNS serveri və DHCP vəziyyətini göstərir."],
                 ["arp -a", "ARP cache-i göstərir. Ping-dən əvvəl boş ola bilər (\"No ARP Entries Found\"); ping-dən sonra qarşı tərəfin IP → MAC uyğunluğu görünməlidir."],
                 ["ping <IP>", "4 ədəd ICMP Echo Request göndərir və cavabları (Echo Reply) gözləyir. Əlaqənin Layer 3-ə qədər işlədiyini yoxlayır."],
                 ["ping 127.0.0.1", "Loopback: öz TCP/IP stack-inizin işlədiyini yoxlayır (kabeldən asılı deyil)."],
                 ["tracert <IP|ad>", "Paketin keçdiyi router-ləri (hop-ları) göstərir — yolun harada qırıldığını tapmaq üçün."],
                 ["nslookup <ad>", "DNS serverdən adın IP-sini soruşur — \"internet var, amma sayt açılmır\" problemləri üçün."]],
          code="C:\\>ping 192.168.1.20\n\nPinging 192.168.1.20 with 32 bytes of data:\n\nReply from 192.168.1.20: bytes=32 time<1ms TTL=128\nReply from 192.168.1.20: bytes=32 time<1ms TTL=128\nReply from 192.168.1.20: bytes=32 time<1ms TTL=128\nReply from 192.168.1.20: bytes=32 time<1ms TTL=128\n\nPing statistics for 192.168.1.20:\n    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),"),
        S("Çıxışları necə oxumalı?",
          "• Reply from ... — əlaqə var.\n• Request timed out — cavab gəlmədi: hədəf sönülüdür, firewall ICMP-ni bloklayır və ya yol yoxdur.\n• Destination host unreachable — adətən lokal cihaz və ya router hədəfə yol (və ya ARP cavabı) tapa bilmir.\n"
          "• Ping request could not find host — ad IP-yə çevrilmədi (DNS problemi).\n• IP 169.254.x.x — APIPA: kompüter DHCP-dən IP ala bilməyib və özünə avtomatik ünvan verib. Belə kompüter yalnız eyni 169.254.0.0/16 şəbəkəsindəki digər APIPA cihazları ilə danışa bilər, internetə çıxa bilməz. Səbəb: DHCP server yoxdur/işləmir, kabel/Wi-Fi problemi, VLAN səhvi.\n"
          "• İlk ping-də birinci cavabın \"Request timed out\" olması — ARP prosesi ilk ICMP paketini gecikdirir. Bu, xəta deyil.",
          "Ping qapını döyməkdir: cavab gəlirsə kimsə evdədir; gəlmirsə ya evdə yoxdur, ya da qapını açmaq istəmir (firewall)."),
        S("OSI üzrə aşağıdan yuxarı yoxlama",
          "Niyə ping keçmədi? Ən çox rast gəlinən səbəbləri OSI üzrə aşağıdan yuxarı yoxlayın:\n"
          "1. L1: kabel yoxdur, səhv kabel (PT-də PC↔PC Straight-Through qırmızı olur), port söndürülüb.\n"
          "2. L3: IP-lər fərqli şəbəkələrdədir (məs. 192.168.1.10/24 və 192.168.2.20/24) və router yoxdur; Subnet Mask səhvdir; eyni IP iki cihazdadır (IP conflict).\n"
          "3. Host firewall: real Windows-da gələn ping default olaraq bloklana bilər.\n"
          "4. Yoxlama: ipconfig (IP/mask), arp -a (MAC öyrənilibmi?), Simulation Mode (paket harada itir?).",
          "Lampa yanmırsa, əvvəl rozetkanı, sonra kabeli, sonra lampanı yoxlayırsınız — elektrik stansiyasına zəng etmirsiniz.",
          note="\"Ping keçmir = əlaqə yoxdur\" nəticəsinə tələsməyin: firewall ICMP-ni bloklaya bilər. Bu, SOC üçün də vacib dərsdir.", kind="warn"),
        S("Troubleshooting ssenariləri",
          "Problem 1: İki PC arasında ping keçmir — kabel qırmızıdır.\n• Simptom: Packet Tracer-də kabelin uclarında qırmızı üçbucaq; ping → \"Request timed out\".\n• Mümkün səbəblər: PC ↔ PC Straight-Through kabel ilə birləşdirilib; Port Config-də \"Port Status\" söndürülüb; kabel səhv porta qoşulub (məs. RS-232).\n"
          "• Yoxlama: kabelin üzərinə mausu gətirin (tip və portlar görünür); PC → Config → FastEthernet0 → Port Status; ipconfig.\n• Həll: kabeli silin (X — Delete aləti) və Copper Cross-Over ilə yenidən qoşun; Port Status → On.\n• Test: kabel uclarının yaşıl olduğunu görün, ping 192.168.1.20 → 4/4 Reply.\n"
          "Problem 2: Kabel yaşıldır, amma ping keçmir — IP planı səhvdir.\n• Simptom: \"Request timed out\" və ya \"Destination host unreachable\".\n• Mümkün səbəblər: PC0: 192.168.1.10/24, PC1: 192.168.2.20/24 — fərqli şəbəkələr, router yoxdur; Subnet Mask səhvdir (məs. 255.255.0.0 vs 255.255.255.0 — bir tərəf hədəfi \"öz şəbəkəsində\" sayır, digəri yox); hər iki PC-yə eyni IP verilib (IP conflict).\n"
          "• Yoxlama: hər iki PC-də ipconfig — IP və mask-ı müqayisə edin; şəbəkə hissəsini hesablayın (IP AND mask).\n• Həll: hər iki cihazı eyni subnet-ə salın: 192.168.1.10/24 və 192.168.1.20/24; maskları eyni edin; dublikat IP-ni dəyişin.\n• Test: ping uğurlu, arp -a-da qarşı tərəfin MAC-ı görünür.\n"
          "Problem 3: Real Windows kompüterlərində ping keçmir, amma fayl paylaşımı işləyir.\n• Simptom: laboratoriyada iki real noutbuk eyni Wi-Fi-dadır, IP-lər düzgündür, amma ping cavabsızdır.\n• Mümkün səbəblər: Windows Defender Firewall gələn ICMPv4 Echo Request-i bloklayır (xüsusilə \"Public\" şəbəkə profilində); Wi-Fi-da client isolation (AP-də müştəriləri bir-birindən ayırma) aktivdir.\n"
          "• Yoxlama: ipconfig, arp -a (MAC öyrənilibsə L2 işləyir), firewall qaydaları, Test-NetConnection <IP> -Port 445 (PowerShell).\n• Həll: laboratoriya üçün firewall-da \"File and Printer Sharing (Echo Request – ICMPv4-In)\" qaydasını aktivləşdirin; şəbəkə profilini \"Private\" edin; AP-də client isolation-ı söndürün.\n• Test: ping uğurlu olur.",
          "Hər problem üçün eyni ardıcıllıq: simptom → mümkün səbəblər → yoxlama → həll → test."),
        S("Ən çox edilən səhvlər",
          "• IP ilə MAC-ı qarışdırmaq; \"switch IP-yə görə ötürür\" demək (yox — MAC-a görə).\n• Switch portu (Fa0/1) ilə TCP portunu (80) qarışdırmaq.\n• PC ↔ Router arasında Straight-Through istifadə etmək (Cross-Over olmalıdır).\n"
          "• Eyni LAN-da Default Gateway-i boş saxlamağın problem olduğunu düşünmək (eyni LAN-da lazım deyil, başqa şəbəkə üçün lazımdır).\n• \"Ping keçmir = əlaqə yoxdur\" nəticəsinə tələsmək (firewall ICMP-ni bloklaya bilər).",
          "Bu siyahını yadda saxlasanız, ilk laboratoriyalarda vaxtın yarısına qənaət edəcəksiniz."),
    ],
    [
        Q("q1", "Kompüterinizin IP-si 169.254.33.7-dir. Bu nə deməkdir?", ["Kompüter public IP alıb", "Bu loopback ünvanıdır", "Kompüter DHCP serverdən cavab ala bilməyib (APIPA)", "Bu IPv6 ünvanıdır"], 2, "169.254.0.0/16 APIPA aralığıdır — DHCP uğursuz olanda Windows özünə avtomatik verir."),
        Q("q2", "Hansı əmr kompüterin MAC ünvanını da göstərir?", ["ipconfig", "ipconfig /all", "ping", "tracert"], 1, "ipconfig /all Physical Address sətrini göstərir."),
        Q("q3", "\"Ping request could not find host\" xətası adətən nəyi göstərir?", ["Kabel qırılıb", "Ad IP-yə çevrilmədi (DNS problemi)", "MAC ünvanı səhvdir", "TTL bitib"], 1, "ping adı əvvəlcə DNS ilə IP-yə çevirməlidir; bu mərhələ uğursuz olub."),
        Q("q4", "ping 127.0.0.1 nəyi yoxlayır?", ["İnternet əlaqəsini", "Default gateway-i", "Öz TCP/IP stack-inizi", "DNS serveri"], 2, "Loopback ünvanı kompüterin özüdür; kabel lazım deyil."),
        Q("q5", "İki real Windows noutbukda IP-lər düzgündür, fayl paylaşımı işləyir, amma ping keçmir. Ən ehtimal olunan səbəb?", ["Kabel səhvdir", "Windows Firewall gələn ICMP Echo-nu bloklayır", "DNS işləmir", "MAC ünvanları eynidir"], 1, "L2–L3 işləyir (fayl paylaşımı var); ICMP firewall tərəfindən bloklanır."),
    ],
    [PT("t1-lab1", "Laboratoriya 1: İki kompüterin birləşdirilməsi, IP verilməsi və ping testi", "ok", [
        ("do", "2 × End Devices → PC (PC-PT) əlavə edin (PC-PT standart PC-dir; FastEthernet0 portu var)."),
        ("do", "Connections → Copper Cross-Over (kəsik qara xətt) seçin; PC0 FastEthernet0 ↔ PC1 FastEthernet0. Səbəb: PC ↔ PC eyni qrup cihazlardır. Bir neçə saniyədən sonra kabelin hər iki ucunda yaşıl üçbucaq görünməlidir."),
        ("do", "PC0 → Desktop → IP Configuration → Static → IPv4 Address 192.168.1.10, Subnet Mask 255.255.255.0 (mask avtomatik dolur). Default Gateway və DNS boş qalır: router yoxdur."),
        ("do", "PC1 üçün eynisi: 192.168.1.20 / 255.255.255.0. Alternativ: Config → FastEthernet0 pəncərəsindən də IP yazmaq olar; orada Port Status On, Bandwidth/Duplex Auto olduğunu görün."),
        ("cmd", "PC0> ipconfig   |   ipconfig /all   |   arp -a   |   ping 192.168.1.20   |   arp -a   |   ping 127.0.0.1"),
        ("sim", "Realtime → Simulation; Edit Filters → yalnız ARP və ICMP; ping 192.168.1.20 yazıb Capture/Forward (▶|) ilə addım-addım irəliləyin. Hər zərfə klikləyin: OSI Model və Inbound/Outbound PDU Details tablarına baxın."),
        ("check", "Əlavə: 2960 switch əlavə edin, hər iki PC-ni Straight-Through ilə switch-ə qoşun (PC0 → Fa0/1, PC1 → Fa0/2). Portların əvvəlcə narıncı (STP, ~30 san.), sonra yaşıl olduğunu görün və ping-i təkrarlayın — IP-lər dəyişmədən işləyir."),
    ], "ping 192.168.1.20 → 4 cavab, 0% itki. arp -a cədvəlində 192.168.1.20 → 0001.xxxx.xxxx dynamic. Simulation Mode-da əvvəlcə ARP Request (broadcast), sonra ARP Reply, sonra ICMP Echo Request/Reply görünür. Switch \"şəffaf\" Layer 2 cihazıdır: IP konfiqurasiyası tələb etmir.",
       "Subnet Mask niyə 255.255.255.0? Çünki hər iki ünvan eyni 192.168.1.0/24 şəbəkəsində olmalıdır — ilk üç oktet eyni, son oktet fərqli. İlk ping-də bəzən birinci cavab \"Request timed out\" olur — ARP prosesi ilk ICMP paketini gecikdirir; bu xəta deyil."),
     PT("t1-selfcheck", "Üç PC, bir switch və mask təcrübəsi", "ok", [
        ("do", "192.168.50.0/24 şəbəkəsində 3 PC qurun (.11, .12, .13) və bir switch-ə qoşun. Hər birindən digər ikisinə ping edin."),
        ("do", "PC3-ün mask-ını 255.255.0.0 edin və hansı ping-lərin işlədiyini/işləmədiyini izah edin. İpucu: hər iki tərəfin \"eyni şəbəkə\" qərarını ayrıca hesablayın."),
        ("sim", "PC0 → PC1 ping zamanı ilk ICMP paketinin Outbound PDU Details bölməsini açın və Ethernet II, IP və ICMP başlıqlarındakı sahələri (Source/Destination MAC, TTL, Protocol=1, Type=8) cədvələ yazın."),
    ], "/16 mask-lı PC3 digərlərini öz şəbəkəsində sayır (192.168.0.0/16) və birbaşa ARP göndərir — buna görə ping çox vaxt işləyir, çünki hamısı fiziki olaraq eyni seqmentdədir və digərləri də 192.168.50.13-ü öz /24 şəbəkələrində görür. Bu, \"mask fərqli olsa da həmişə işləməz\" dərsidir: hədəf router arxasında olsaydı, səhv mask problem yaradardı.")],
)

# ---------------------------------------------------------------- 12. first tools: Packet Tracer Simulation Mode and Wireshark

TOOLS = L(
    "first-tools", "İlk alətlər: Packet Tracer Simulation Mode və Wireshark",
    "Packet Tracer şəbəkəni qurub paketləri \"dondurub\" baxmağa imkan verir, Wireshark isə real kompüterdə keçən paketləri tutub sahə-sahə göstərir. Hər ikisində eyni şeyi görürsünüz: Ethernet → IP → ICMP/TCP başlıqları.",
    [
        S("Simulation Mode-un idarə paneli",
          "Sağ aşağı küncdə Realtime ↔ Simulation keçidi (saat / qaçan adam ikonları) var. Simulation panelində:\n"
          "• Event List — hər PDU hadisəsi bir sətir: Vis., Time (sec), Last Device, At Device, Type, Info.\n"
          "• Play Controls: ◀ Back (bir addım geri), ▶ Play / Auto Capture (avtomatik), ▶| Capture / Forward (bir addım irəli). Bu kursda \"Next Step\" dedikdə ▶| nəzərdə tutulur.\n"
          "• Reset Simulation — Event List-i təmizləyir (ARP cədvəllərini təmizləmir!).\n"
          "• Edit Filters (və ya Event List Filters) — yalnız seçilmiş protokolları göstərir. Həmişə yalnız lazım olanları seçin, əks halda STP/CDP kimi xidməti paketlər siyahını doldurur.\n"
          "• Topologiyadakı rəngli zərfə və ya Event List-dəki rəngli kvadrata klikləyəndə PDU Information at Device: X pəncərəsi açılır: tablar OSI Model, Inbound PDU Details, Outbound PDU Details.\n"
          "Düymə adları PT versiyasına görə bir qədər fərqlənə bilər (bu kurs PT 8.x əsasında yazılıb).",
          "Simulation Mode futbol matçının təkrarını yavaş çəkilişdə izləmək kimidir: hər addımı dayandırıb baxa bilərsiniz.", kind="pt",
          note="Bu panel bütün modullarda istifadə olunacaq."),
        S("BUNU ÖZÜN GÖR — ARP və ICMP paketlərini açmaq",
          "Laboratoriyanın qurulması: 2 × PC-PT (PC0, PC1), yan-yana; kabel Copper Cross-Over (PC ↔ PC eyni qrup cihazlardır); PC0 FastEthernet0 ↔ PC1 FastEthernet0; IP: PC0 192.168.1.10 / 255.255.255.0, PC1 192.168.1.20 / 255.255.255.0; gateway və DNS boş. Kabelin hər iki ucunda yaşıl üçbucaq görünənə qədər gözləyin.\n"
          "Simulation Mode-a keçid:\n1. PC0 → Desktop → Command Prompt → arp -d (ARP cədvəlini təmizləyir ki, ARP-ı görə bilək). PT arp -d-ni dəstəkləmirsə, faylı yenidən açın və ya PC-ləri yeni yerləşdirin.\n"
          "2. Simulation rejiminə keçin → Edit Filters → Show None → yalnız ARP və ICMP ✓.\n3. PC0 Command Prompt: ping 192.168.1.20 → Enter. Pəncərəni kənara çəkin ki, topologiya görünsün.\n4. ▶| Capture / Forward düyməsini bir-bir basın.\n"
          "PDU Information-da: OSI Model tabında sol sütun In Layers, sağ sütun Out Layers-dir. ARP Request-də PC0-da yalnız Layer 2 sətri aktivdir (\"ARP request… broadcast\"), ICMP-də isə Layer 3 (\"The ping process starts the next ping request\") və Layer 2 dolu olur. Layer 4 boşdur — ICMP və ARP port istifadə etmir.",
          "Oxumaq yox, görmək: hər paketin içini sahə-sahə açacaqsınız.",
          table=[["Sıra", "Type", "At Device", "Niyə seçirik?"],
                 ["1", "ARP", "PC0", "Broadcast frame — IP header-in olmadığını görmək üçün"],
                 ["2", "ARP", "PC1", "Reply — OPCODE 2 və axtarılan MAC"],
                 ["3", "ICMP", "PC0", "Echo Request — tam Ethernet + IP header"],
                 ["4", "ICMP", "PC1", "Echo Reply — Source/Destination-un yer dəyişməsi"]]),
        S("ARP Request — PC0, Outbound PDU Details",
          "ARP birbaşa Ethernet üzərində işləyir: onun IP başlığı, portu və TCP/UDP başlığı yoxdur. IP ünvanları ARP-ın öz məlumat hissəsinin (payload) içindədir.",
          "ARP sorğusu meydanda bağırılan sualdır: \"192.168.1.20 kimdir? MAC-ını de!\"",
          table=[["Sahə", "Bu paketdə nə görəcəksiniz?", "PT-də harada baxmalı?"],
                 ["Ethernet Header", "DEST ADDR FFFF.FFFF.FFFF, SRC ADDR 0001.6400.000A, TYPE 0x0806", "Outbound PDU Details → Ethernet II"],
                 ["ARP Operation", "OPCODE 0x1 (Request)", "ARP bölməsi"],
                 ["Source MAC", "0001.6400.000A", "Ethernet II → SRC ADDR və ARP → SOURCE MAC"],
                 ["Destination MAC", "FFFF.FFFF.FFFF (broadcast); ARP daxilində TARGET MAC 0000.0000.0000", "Ethernet II / ARP"],
                 ["Source IP", "192.168.1.10 — amma ARP payload-ında (SOURCE IP), IP header-də yox", "ARP bölməsi"],
                 ["Destination IP", "192.168.1.20 — ARP TARGET IP kimi", "ARP bölməsi"],
                 ["IP Header", "✕ yoxdur: ARP birbaşa Ethernet üzərindədir", "—"],
                 ["Source/Destination Port", "✕ yoxdur: ARP Layer 4 istifadə etmir", "—"],
                 ["TCP/UDP Header, TCP Flags", "✕ yoxdur", "—"],
                 ["Protocol", "ARP (Ethernet TYPE 0x0806 ilə müəyyən olunur)", "Event List → Type"]]),
        S("ICMP Echo Request — PC0, Outbound PDU Details",
          "ICMP IP-nin içindədir (IP başlığında PRO = 1), amma portu yoxdur.",
          "ICMP ping \"qapını döymək\"dir: IP ünvanı var, mənzil (port) yoxdur.",
          table=[["Sahə", "Bu paketdə nə görəcəksiniz?", "PT-də harada baxmalı?"],
                 ["Ethernet Header", "DEST ADDR 0001.6400.0020 (artıq unicast), TYPE 0x0800", "Ethernet II"],
                 ["IP Header", "VER 4, IHL 5, TTL 128, PRO 0x01 (ICMP), SRC IP 192.168.1.10, DST IP 192.168.1.20", "IP bölməsi"],
                 ["Protocol", "ICMP — IP header-in PRO sahəsi = 1", "IP → PRO"],
                 ["ICMP sahələri", "TYPE 0x08, CODE 0x00, ID, SEQ NUMBER", "ICMP bölməsi"],
                 ["Source/Destination Port", "✕ yoxdur: ICMP port istifadə etmir", "—"],
                 ["TCP/UDP Header, TCP Flags", "✕ yoxdur", "—"],
                 ["ARP Operation", "✕ yoxdur (bu ARP paketi deyil)", "—"]]),
        S("Gözlənilən nəticə və yoxlama addımları",
          "Event List-də ardıcıllıq: ARP (PC0) → ARP (PC1) → ICMP (PC0) → ICMP (PC1), sonrakı ping-lər üçün isə yalnız ICMP. PC0 Command Prompt: Reply from 192.168.1.20: bytes=32 time<1ms TTL=128. Realtime-a qayıdıb arp -a yazanda 192.168.1.20 → 0001.6400.0020 (dynamic) görünür.\n"
          "Nəticə alınmadıqda:\n1. Kabel uclarında yaşıl üçbucaq varmı? Qırmızıdırsa — kabel tipini yoxlayın (PC↔PC = Cross-Over).\n2. Hər iki PC-də ipconfig — IP-lər eyni şəbəkədədirmi, mask eynidirmi?\n"
          "3. Event List-də ARP görünmürsə — filtrdə ARP seçilməyib və ya ARP cache artıq doludur (Reset Simulation ARP-ı təmizləmir).\n4. ARP Reply gəlmirsə — PC1-in IP-si hədəflə üst-üstə düşürmü (rəqəm səhvi)?\n5. ICMP Reply gəlmirsə — PC1-in Desktop → Firewall bölməsində ICMP bloklanıbmı?",
          "Nəticəni gözlənilənlə müqayisə etmək — mühəndisin ən vacib vərdişidir."),
        S("Wireshark ilə ilk tanışlıq",
          "Wireshark real kompüterdə şəbəkə kartından keçən paketləri tutan (capture) və hər birini sahə-sahə açan pulsuz alətdir. Ekran üç hissədir: yuxarıda paket siyahısı (No., Time, Source, Destination, Protocol, Length, Info), ortada seçilmiş paketin başlıq ağacı (Frame → Ethernet II → Internet Protocol → ICMP/TCP), aşağıda isə xam baytlar (hex).\n"
          "İlk filtrlər (Display filter sətrinə yazılır): arp, icmp, arp || icmp, ip.addr == 192.168.10.1, dns, tcp.port == 443.\n"
          "İlk təcrübə (öz kompüterinizdə, yalnız öz şəbəkənizdə): Wireshark-da Wi-Fi və ya Ethernet interfeysini seçib capture başladın → Command Prompt-da ping <gateway IP> → filtr icmp → Echo request/reply cütlərini və TTL-i görün → capture-u dayandırın.\n"
          "Platformanın Capture Viewer aləti eyni görünüşü sintetik lab paketləri ilə verir — real Wireshark olmadan da məşq edə bilərsiniz.",
          "Packet Tracer laboratoriya maketidir, Wireshark isə real yolun kamerası.",
          table=[["Packet Tracer", "Real şəbəkə"],
                 ["Kabel tipi qaydası sərtdir", "Auto-MDIX səbəbindən çox vaxt hər kabel işləyir"],
                 ["Siqnal zəifləməsi, kabel uzunluğu, elektromaqnit maneə yoxdur", "100 m limiti, keyfiyyətsiz konnektor, zədələnmiş kabel real problemlərdir"],
                 ["MAC-lar təsadüfi və \"təmiz\"dir", "Real MAC-larda istehsalçı OUI-si var; telefonlar MAC-ı təsadüfiləşdirir"],
                 ["Windows Firewall yoxdur (PC-də ayrıca \"Firewall\" tətbiqi var)", "Windows default olaraq gələn ICMP Echo-nu bloklaya bilər — ping keçməyə bilər"],
                 ["Simulation Mode hər paketi \"dondurur\"", "Real şəbəkədə saniyədə minlərlə paket; analiz üçün Wireshark lazımdır"]],
          note="Wireshark-ı yalnız öz kompüterinizdə, öz və ya icazə verilmiş şəbəkədə işlədin. Başqalarının trafikini icazəsiz tutmaq qanunsuzdur.", kind="warn"),
    ],
    [
        Q("q1", "Simulation Mode-da Reset Simulation nəyi təmizləmir?", ["Event List-i", "ARP cədvəllərini", "Zərfləri", "Filtrləri"], 1, "Reset Simulation yalnız Event List-i təmizləyir; ARP cache-i qalır."),
        Q("q2", "ARP Request-in Ethernet başlığında TYPE dəyəri nədir?", ["0x0800", "0x0806", "0x86DD", "0x8100"], 1, "0x0806 ARP-dır, 0x0800 IPv4."),
        Q("q3", "ICMP Echo Request-də hansı sahə yoxdur?", ["Source IP", "TTL", "Destination Port", "TYPE 8"], 2, "ICMP port istifadə etmir."),
        Q("q4", "Wireshark-da yalnız ARP və ping paketlərini göstərən filtr hansıdır?", ["arp && icmp", "arp || icmp", "port 80", "ip.ttl == 0"], 1, "|| (və ya) operatoru hər iki protokolu göstərir; && isə hər ikisinin eyni paketdə olmasını tələb edərdi."),
    ],
    [PT("t1-see", "BUNU ÖZÜN GÖR — Simulation Mode-da ARP və ICMP", "ok", [
        ("do", "Yuxarıdakı laboratoriyanı qurun (2 PC, Cross-Over, 192.168.1.10 və .20 /24)."),
        ("cmd", "PC0> arp -d"),
        ("sim", "Simulation → Edit Filters → Show None → ARP ✓, ICMP ✓."),
        ("cmd", "PC0> ping 192.168.1.20"),
        ("sim", "▶| ilə irəliləyin; Event List-də ARP (PC0), ARP (PC1), ICMP (PC0), ICMP (PC1) sətirlərinə klikləyin."),
        ("look", "ARP Request-də DEST ADDR FFFF.FFFF.FFFF və TYPE 0x0806; ICMP-də TTL 128, PRO 0x01, TYPE 0x08 olduğunu yoxlayın."),
        ("check", "Realtime-a qayıdın: arp -a → 192.168.1.20 → 0001.6400.0020 dynamic."),
    ], "Event List: ARP → ARP → ICMP → ICMP. Ping cavabı TTL=128.")],
)

LESSONS = (WHAT, DEVICES, MEDIA, TOPOLOGY, TYPES, CLIENT_SERVER, PERF, PROTOCOLS, ADDRESSING, JOURNEY, DIAG, TOOLS)

FAQ = (
    ("Niyə ping keçmədi?", "Ən çox rast gəlinən səbəbləri OSI üzrə aşağıdan yuxarı yoxlayın. L1: kabel yoxdur, səhv kabel (PT-də PC↔PC Straight-Through qırmızı olur), port söndürülüb. L3: IP-lər fərqli şəbəkələrdədir (məs. 192.168.1.10/24 və 192.168.2.20/24) və router yoxdur; Subnet Mask səhvdir; eyni IP iki cihazda (IP conflict). Host firewall: real Windows-da gələn ping default olaraq bloklana bilər. Yoxlama: ipconfig (IP/mask), arp -a (MAC öyrənilibmi?), Simulation Mode (paket harada itir?)."),
    ("Əgər IP ünvanı var, niyə MAC ünvanı da lazımdır?", "IP ünvanı son hədəfi göstərir, amma lokal şəbəkədə frame-i fiziki olaraq çatdırmaq üçün növbəti cihazın (hədəfin özü və ya router) MAC-ı lazımdır. Ethernet IP-ni \"başa düşmür\" — o yalnız MAC ünvanları ilə işləyir. ARP bu iki dünyanı birləşdirir."),
    ("TCP-ni, yoxsa UDP-ni nə vaxt istifadə etmək lazımdır?", "Məlumatın tam və düzgün çatması vacibdirsə (veb səhifə, e-mail, fayl, bank əməliyyatı) — TCP. Sürət və aşağı gecikmə vacibdirsə, bəzi itkilər dözülə biləndirsə (səsli/video zəng, canlı yayım, oyun) və ya sorğu çox kiçikdirsə (DNS, DHCP) — UDP. Qeyd: müasir QUIC (HTTP/3) protokolu UDP üzərində işləyir, amma etibarlılığı özü təmin edir."),
    ("OSI modeli real həyatda istifadə olunurmu, yoxsa yalnız nəzəriyyədir?", "Protokol yığını kimi real həyatda TCP/IP işləyir. Amma OSI ortaq dil kimi hər yerdə istifadə olunur: \"L2 problemi\", \"L7 firewall\", \"L4 load balancer\", \"L3 switch\" ifadələri OSI-dən gəlir. Troubleshooting də OSI üzrə aparılır."),
    ("Mənim kompüterimin IP-si 192.168.1.5-dir, qonşumun da. Bu necə mümkündür?", "Hər ikisi private IP-dir və hər biri öz evinin LAN-ında unikaldır. İnternetə hər ev öz routerinin public IP-si ilə çıxır (NAT). Public IP-lər isə dünyada unikaldır."),
    ("Bu gün Cross-Over kabel hələ də lazımdırmı?", "Real avadanlıqda Auto-MDIX sayəsində əksər hallarda yox. Amma (1) köhnə cihazlarda, (2) Packet Tracer-də, (3) imtahanlarda qaydanı bilmək lazımdır. Qayda: eyni qrup → Cross-Over, fərqli qrup → Straight-Through."),
    ("169.254.x.x ünvanı nə deməkdir?", "Bu APIPA ünvanıdır: kompüter DHCP-dən IP almağa çalışıb, cavab ala bilməyib və özünə avtomatik ünvan verib. Belə kompüter yalnız eyni 169.254.0.0/16 şəbəkəsindəki digər APIPA cihazları ilə danışa bilər, internetə çıxa bilməz. Səbəb: DHCP server yoxdur/işləmir, kabel/Wi-Fi problemi, VLAN səhvi."),
    ("Port nömrəsi ilə switch portu (Fa0/1) eyni şeydirmi?", "Xeyr! Switch portu (Fa0/1, Gi0/1) — fiziki yuva, Layer 1–2. TCP/UDP portu (80, 443) — kompüterin daxilində proqramı göstərən məntiqi nömrə, Layer 4. Eyni söz, tamamilə fərqli anlayışlar."),
    ("Packet Tracer-də öyrəndiklərim real şəbəkədə də keçərlidirmi?", "Bəli, prinsiplər eynidir: IP planı, ARP, ping, switch və router məntiqi. Fərqlər fiziki detallardadır (Auto-MDIX, kabel uzunluğu, real firewall-lar, saniyədə minlərlə paket). Ona görə bu kursda hər mövzunu həm PT-də, həm də platformanın lab alətlərində (terminal, capture, CLI) məşq edirik."),
    ("Ev şəbəkəsində Wireshark işlətmək təhlükəsizdirmi?", "Öz kompüterinizdə, öz ev şəbəkənizdə öyrənmək məqsədilə bəli. Wireshark yalnız sizin kartınızdan keçən trafiki göstərir. İşdə və ya ictimai şəbəkədə başqalarının trafikini icazəsiz tutmaq isə qanunsuzdur və etik deyil."),
)

LAB = (
    T("l1", "terminal", "Analitik kompüterinin (PC-ANALYST) IP ünvanı nədir?", accept=("192.168.10.25",), hint="Terminalda: ipconfig",
      explanation="ipconfig çıxışında IPv4 Address 192.168.10.25 sətri."),
    T("l2", "terminal", "Default gateway ünvanı nədir?", accept=("192.168.10.1",), hint="Terminalda: ipconfig",
      explanation="Default Gateway 192.168.10.1 — bu, R1 router-idir. Başqa şəbəkəyə gedən bütün paketlər ona göndərilir."),
    T("l3", "terminal", "Kompüterin öz MAC ünvanı (Physical Address) nədir?", accept=("00-1a-2b-3c-4d-25", "00:1a:2b:3c:4d:25", "001a.2b3c.4d25"),
      hint="ipconfig /all", explanation="ipconfig /all → Physical Address 00-1A-2B-3C-4D-25."),
    T("l4", "terminal", "DNS server hansı IP-dədir?", accept=("192.168.10.53",), hint="ipconfig /all",
      explanation="DNS Servers 192.168.10.53 — adları IP-yə çevirən server."),
    T("l5", "terminal", "nslookup intranet.netlab.local — intranet serverinin IP-si nədir?", accept=("192.168.20.80",), hint="nslookup intranet.netlab.local",
      explanation="DNS cavabı: 192.168.20.80. Bu server başqa şəbəkədədir (192.168.20.0/24)."),
    T("l6", "terminal", "ping 192.168.20.80 — cavabda TTL neçədir?", accept=("63",), hint="ping 192.168.20.80",
      explanation="Intranet serveri Linux-dur (TTL 64) və arada 1 router (R1) var: 64 − 1 = 63."),
    T("l7", "terminal", "Ping-dən sonra arp -a cədvəlində intranet serverinin (192.168.20.80) MAC-ı yox, hansı IP-nin MAC-ı görünür?",
      accept=("192.168.10.1",), hint="ping 192.168.20.80, sonra arp -a",
      explanation="Başqa şəbəkəyə gedən frame gateway-ə göndərilir, ona görə ARP yalnız gateway-in (192.168.10.1) MAC-ını öyrənir."),
    T("l8", "terminal", "tracert www.example.com — hədəfə qədər neçə hop (sətir) var?", accept=("4",), hint="tracert www.example.com",
      explanation="3 router (192.168.10.1, 198.51.100.1, 203.0.113.1) və 4-cü sətirdə hədəfin özü (203.0.113.10)."),
    T("l9", "capture", "ARP Request (paket 1) hansı MAC ünvanına göndərilir?", accept=("ff-ff-ff-ff-ff-ff", "ff:ff:ff:ff:ff:ff", "ffff.ffff.ffff", "broadcast"),
      hint="Capture-da filtr: arp", explanation="ARP Request broadcast-dır (ff:ff:ff:ff:ff:ff): IP-nin sahibini hələ bilmirik, ona görə hamıdan soruşuruq."),
    T("l10", "capture", "ICMP Echo request (paket 3) Ethernet səviyyəsində hansı cihaza göndərilir?", options=("Birbaşa intranet serverinə", "R1 router-inə (gateway)", "Hamıya (broadcast)", "DNS serverə"),
      correct=1, hint="Paket 3 → Ethernet II → Destination", explanation="Destination MAC 00:0c:29:aa:10:01 (R1). IP hədəfi isə 192.168.20.80-dir: MAC növbəti hop-u, IP son hədəfi göstərir."),
    T("l11", "capture", "Capture-da hansı IP ünvanına iki fərqli MAC cavab verir?", accept=("192.168.10.31",), hint="Filtr: arp — paket 7 və 8-i müqayisə edin",
      explanation="192.168.10.31 üçün iki fərqli MAC cavab verir — IP konflikti (və ya ARP spoofing) əlaməti."),
    T("l12", "evidence", "Mini Break/Fix: iki PC (192.168.1.10/24 və 192.168.1.20/24) Straight-Through kabellə birbaşa qoşulub, ipconfig düzgündür, ping → Request timed out, kabel ucları qırmızıdır. Kök səbəb hansı OSI layer-dədir?",
      options=("Layer 3 — IP ünvanları səhvdir", "Layer 1 — kabel növü səhvdir", "Layer 2 — MAC ünvanları təkrarlanır", "Layer 7 — ping proqramı işləmir"), correct=1,
      evidence="PC0> ipconfig → 192.168.1.10 / 255.255.255.0 · PC1> ipconfig → 192.168.1.20 / 255.255.255.0 · Kabel: Copper Straight-Through, FastEthernet0 ↔ FastEthernet0 · Link: qırmızı",
      explanation="IP konfiqurasiyası düzgündür → L3 istisna olunur. Kabel işıqları qırmızıdır → L1. PC ↔ PC eyni qrupdur, Copper Cross-Over lazımdır; PT PC-PT üçün Auto-MDIX-i simulyasiya etmir."),
    T("l13", "evidence", "Break/Fix davamı: PC0 ↔ PC1 üçün düzgün kabel növünün Packet Tracer-dəki adını yazın.", accept=("copper cross-over", "cross-over", "crossover", "cross over"),
      evidence="Qayda: eyni qrup cihazlar (PC, server, router) → ?; fərqli qrup (PC ↔ switch) → Straight-Through",
      explanation="Copper Cross-Over. Taxıldıqdan sonra üçbucaqlar yaşıl olur, Simulation-da ARP → ARP → ICMP → ICMP görünür."),
)

SOC = Soc(
    "Incident #1: “PC-A ilə PC-C eyni anda işləmir”",
    "NOC, 09:05. 3 kompüterlik kiçik ofis, bir switch (SW1). İstifadəçilər deyir: “Səhər PC-C-ni yandıranda PC-A-nın şəbəkəsi kəsildi. PC-A-nı yenidən başladanda bu dəfə PC-C getdi.” Kabellər yoxlanılıb — link işıqları yanır. "
    "PC-B → PC-A ping-i gah keçir, gah Request timed out olur. Windows-da “IP address conflict” bildirişi görünüb. Sübutları araşdırın, kök səbəbi tapın və bunun səhv konfiqurasiya, yoxsa hücum olduğunu əsaslandırın.",
    (
        ("Ünvan cədvəli (inventar)", "Cihaz  IP / Mask            MAC              Kabel\nPC-A   192.168.1.20 /24     0001.6400.000A   SW1 Fa0/1\nPC-B   192.168.1.11 /24     0001.6400.000B   SW1 Fa0/2\nPC-C   192.168.1.20 /24     0001.6400.000C   SW1 Fa0/3"),
        ("PC-B — arp -a (iki ölçmə arası 30 san.)", "C:\\>arp -a\n  Internet Address      Physical Address      Type\n  192.168.1.20          0001.6400.000a        dynamic\nC:\\>arp -a\n  Internet Address      Physical Address      Type\n  192.168.1.20          0001.6400.000c        dynamic"),
        ("SW1 syslog (sintetik)", "Dec 10 09:01:44 SW1 %LINK-3-UPDOWN: Interface FastEthernet0/3, changed state to up\nDec 10 09:01:46 SW1 %LINEPROTO-5-UPDOWN: Line protocol on Interface FastEthernet0/3, changed state to up"),
        ("PC-A Windows System log (sintetik)", "Event ID 4199 Tcpip: The system detected an address conflict for IP address 192.168.1.20 with the system having network hardware address 00-01-64-00-00-0C."),
        ("Change ticket", "CHG-1042 (dünən 18:30): \"PC-C yenidən quraşdırıldı, IP əl ilə verildi.\" Planlı dəyişiklik, texnik: IT helpdesk."),
    ),
    (
        T("s1", "evidence", "Problemin kök səbəbi nədir?", options=("Cross-over kabel lazımdır", "İki cihazda eyni IP ünvanı (duplicate IP / IP conflict)", "Switch-in MAC cədvəli doludur", "Subnet mask səhvdir"), correct=1,
          explanation="PC-A və PC-C eyni IP-ni (192.168.1.20) istifadə edir. Hər cihaz ARP ilə “192.168.1.20 məndəyəm” deyəndə qonşuların ARP cədvəli son cavab verənin MAC-ına yenilənir."),
        T("s2", "evidence", "Hansı əlamət bunu ən dəqiq sübut edir?", options=("Link işıqları yanır", "Eyni IP üçün ARP cədvəlində növbə ilə iki fərqli MAC görünür", "Ping-də TTL 128-dir", "Switch portu up-dır"), correct=1,
          explanation="PC-B-nin ARP cədvəlində 192.168.1.20 üçün MAC 000a → 000c dəyişir; Event 4199 da eyni şeyi deyir."),
        T("s3", "evidence", "Konflikti yaradan ikinci cihazın MAC ünvanı hansıdır (Event 4199-a görə)?", accept=("00-01-64-00-00-0c", "0001.6400.000c", "00:01:64:00:00:0c"),
          explanation="00-01-64-00-00-0C = 0001.6400.000C, yəni PC-C (SW1 Fa0/3)."),
        T("s4", "evidence", "PC-C-yə hansı boş IP-ni verərdiniz? (cədvəldə istifadə olunmayan, .1–.254 arası, məs. 192.168.1.13)",
          accept=("192.168.1.12", "192.168.1.13", "192.168.1.14", "192.168.1.15", "192.168.1.30"),
          explanation="İnventarda .11 və .20 istifadə olunur. Real şirkətdə IPAM/DHCP reservation ilə yoxlanılır; burada .12–.15 və ya .30 qəbul olunur."),
        T("s5", "evidence", "Bu hadisə hücumdur, yoxsa səhv konfiqurasiya?", options=(
            "Hücum — ARP spoofing, çünki MAC dəyişir",
            "Səhv konfiqurasiya — planlı dəyişiklik (CHG-1042) vaxtı ilə üst-üstə düşür, yalnız iki məlum ofis cihazı iştirak edir, dəyişən IP gateway deyil",
            "Fiziki kabel nasazlığı",
            "DNS hücumu"), correct=1,
          explanation="Dəyişiklik vaxtı ilə üst-üstə düşür, cihazlar məlum inventardadır, link stabildir. Spoofing-də dəyişən MAC adətən gateway-in IP-sinə aiddir, naməlum cihazdan gəlir və davamlıdır."),
    ),
    "Kök səbəbi, sübutu (ARP cədvəli və Event 4199), təsirlənən cihazları, həll addımlarını və bunun niyə hücum deyil, konfiqurasiya səhvi olduğunu 3–6 cümlə ilə yazın.",
    "Kök səbəb IP konfliktidir: PC-C dünən (CHG-1042) əl ilə 192.168.1.20 alıb və bu ünvan artıq PC-A-dadır. Sübut: PC-B-nin ARP cədvəlində 192.168.1.20 üçün MAC 0001.6400.000A ilə 0001.6400.000C arasında növbə ilə dəyişir, PC-A-da Event ID 4199 konflikti PC-C-nin MAC-ı ilə göstərir. "
    "Həll: PC-C-yə boş ünvan (məs. 192.168.1.13/24) və ya DHCP verilir, sonra PC-B-də arp -d və ping ilə yoxlanılır. Bu, hücum deyil: planlı dəyişikliklə üst-üstə düşür, yalnız məlum ofis cihazları iştirak edir və gateway IP-si təsirlənməyib. "
    "Təkrarlanmaması üçün: DHCP + IP reservation, IPAM sənədləşməsi, switch-də Dynamic ARP Inspection.",
    ("IP konflikti / duplicate IP", "192.168.1.20", "ARP cədvəlində iki MAC", "Event 4199", "PC-C / Fa0/3 / 0001.6400.000C", "CHG-1042 planlı dəyişiklik", "Boş IP və ya DHCP", "Hücum deyil — səbəb"),
)

MODULE = TrackModule(
    key="foundations", num=1, category="basics", title="Network Foundations", title_az="Şəbəkə əsasları", icon="🌐",
    summary="Şəbəkə nədir, cihazlar, media, topologiyalar, şəbəkə növləri, client-server, performans göstəriciləri, protokollar, ünvanlamaya ilk baxış, paketin yolu, ilk diaqnostika və ilk alətlər (Packet Tracer, Wireshark).",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=_V1.capture, soc=SOC,
    real_tools=(
        ("Windows CMD", "ipconfig /all", "IP, mask, gateway, DNS, MAC və DHCP server"),
        ("Windows CMD", "ping 127.0.0.1", "Öz TCP/IP stack-inizin işləməsi"),
        ("Windows CMD", "ping <gateway IP>", "Lokal şəbəkəyə çıxış, gecikmə və TTL"),
        ("Windows CMD", "arp -a", "ARP cədvəli: IP ↔ MAC"),
        ("Windows CMD", "tracert 8.8.8.8", "Paketin keçdiyi router-lər"),
        ("Windows CMD", "nslookup example.com", "DNS-in adı IP-yə çevirməsi"),
        ("PowerShell", "Test-NetConnection <IP> -Port 445", "Ping bloklananda TCP portu ilə əlaqə testi"),
        ("Wireshark", "arp || icmp", "ARP və ping paketləri"),
    ),
    platform=(("Log Explorer — şəbəkə logları", "/logs"),),
)

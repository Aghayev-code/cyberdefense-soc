"""Module 12: Wi-Fi & NAT (artifact topic 6: modem/router/switch/AP, SSID/BSSID, bands and channels, WEP..WPA3, home router DHCP,
NAT/PAT, extender/repeater/mesh, how a Wi-Fi client gets online, lab 6, real life, FAQ, evil twin / rogue AP / weak PSK, troubleshooting,
"see it yourself", break/fix, SOC view, incident and quiz; plus the v1 home-router module and its tasks, and new material on port
forwarding, UPnP, double NAT, CGNAT, guest networks, WPA3/PMF and enterprise Wi-Fi). All addresses, MACs and logs are synthetic."""
from __future__ import annotations

from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.model import P
from app.training.networking.track import Soc, TrackModule

DEVICES = L(
    "devices", "Modem, Router, Switch, Access Point — bir qutuda 5 cihaz",
    "Modem provayder xəttini Ethernet-ə çevirir, router LAN-ı internetə bağlayır (NAT, DHCP), switch kabelli portları, AP isə Wi-Fi-ı verir. Ev routeri hamısını bir qutuda birləşdirir.",
    [
        S("Bu nədir və nə üçün yaradılıb?",
          "Ev və kiçik ofis şəbəkəsində adətən tək bir qutu görürsünüz — \"ev routeri\". Əslində onun içində bir neçə ayrı cihazın funksiyası var:\n"
          "• Router — ev şəbəkəsini (LAN) provayderə (WAN) bağlayır, default gateway-dir, NAT edir.\n"
          "• Switch — arxadakı 4 LAN portu; kabelli cihazları eyni şəbəkədə birləşdirir.\n"
          "• Access Point (AP) — antenalar; Wi-Fi client-lərini kabelli LAN-a körpü ilə qoşur.\n"
          "• DHCP server — cihazlara 192.168.x.x ünvanı, gateway və DNS paylayır.\n"
          "• Çox vaxt DNS forwarder və sadə firewall da var; provayderin qurğusunda isə modem/ONT da bu qutunun içindədir.\n"
          "Nə üçün? Evdə 4–5 ayrı cihaz almaq, qoşmaq və idarə etmək əvəzinə hər şey bir qutuda, bir veb paneldən idarə olunur.",
          "Ev routeri çoxfunksiyalı mətbəx kombaynıdır: bir qutuda doğrayıcı, qarışdırıcı, sıxıcı — hər biri ayrı alətin işini görür.",
          "Router-in admin səhifəsində WAN IP 198.51.100.7, LAN IP 192.168.10.1 görünür."),
        S("Cihazlar arasındakı fərq",
          "Provayderin verdiyi qurğu çox vaxt \"modem + router + Wi-Fi\" birləşməsidir (GPON ONT router). Bəzən istifadəçi öz Wi-Fi routerini provayderin modem-routerinin arxasına qoşur — onda iki NAT (double NAT) yaranır.",
          table=[["Cihaz", "Layer", "Vəzifəsi", "Bənzətmə"],
                 ["Modem (DSL/kabel) / ONT (fiber)", "L1–L2", "Provayder xəttinin siqnalını (telefon xətti, koaksial, optik işıq) Ethernet-ə çevirir", "Tərcüməçi"],
                 ["Router", "L3", "LAN-ı WAN-a bağlayır, NAT edir, default gateway-dir", "Mühafizə məntəqəsi"],
                 ["Switch", "L2", "Kabelli cihazları LAN daxilində birləşdirir", "Bina dəhlizi"],
                 ["Wireless Access Point", "L2", "Wi-Fi client-lərini kabelli LAN-a körpü ilə qoşur", "Həyətdəki radio stansiyası"],
                 ["Home Router (combo)", "L1–L7", "Hamısı birlikdə + DHCP + firewall + bəzən modem", "Hər şeyi bilən idarəçi"]],
          note="Digər modullarla əlaqə: içindəki switch — 4-cü modul, router və default gateway — 7-ci modul, DHCP server — 9-cu modul, DNS forwarder — 10-cu modul. AP Layer 2 cihazıdır — Wi-Fi client-lər switch-ə qoşulmuş kimi eyni broadcast domain-də olur və VLAN-lara (15-ci modul) bağlana bilir.", kind="tip"),
        S("Paket ev routerinin içində necə gedir?",
          "1) Laptop Wi-Fi frame-i AP hissəsinə göndərir (802.11).\n"
          "2) AP frame-i Ethernet formatına çevirib daxili switch hissəsinə, oradan router hissəsinə ötürür.\n"
          "3) Router private IP-ni public IP ilə əvəz edir (NAT) və paketi WAN portundan provayderə göndərir.\n"
          "WAN portu (\"Internet\") provayderə, LAN portları (1–4) ev cihazlarına baxır. Bu iki tərəfi qarışdırmaq ən çox rast gəlinən kabel səhvidir.",
          example="Laptop → AP (Wi-Fi) → SW (LAN) → Router (NAT) → ISP"),
    ],
    [
        Q("q1", "Ev routerinin hansı portu provayderə qoşulur?", ["LAN1", "WAN/Internet", "Console", "USB"], 1, "WAN (Internet) portu provayderə baxır. (V1 sualı.)"),
        Q("q2", "Access Point OSI modelinin əsasən hansı layer-ində işləyir?", ["Layer 1", "Layer 2", "Layer 3", "Layer 7"], 1,
          "AP 802.11 frame-lərini Ethernet frame-lərinə körpüləyən Layer 2 cihazıdır; routing etmir və öz-özünə IP paylamır."),
        Q("q3", "Modemin əsas vəzifəsi nədir?", ["IP paylamaq", "Provayder xəttinin siqnalını Ethernet-ə çevirmək", "NAT etmək", "Wi-Fi yayımlamaq"], 1,
          "Modem/ONT provayderin fiziki xəttini (DSL, kabel, fiber) Ethernet-ə çevirir; şəbəkəni router qurur."),
    ],
    [PT("t6-a", "WRT300N-in portlarını və rollarını tanı", "ok", [
        ("do", "Network Devices → Wireless Devices → WRT300N qoyun. Üzərinə klik → Physical tabı."),
        ("look", "Arxa paneldə Internet portu (WAN — router hissəsi) və 4 Ethernet portu (switch hissəsi) görünür; antenalar — AP hissəsi."),
        ("do", "GUI tabı → Setup səhifəsində Internet Setup (WAN) və Network Setup (LAN, 192.168.0.1, DHCP Server) bölmələrinə baxın."),
    ], "Bir cihazda router (WAN/LAN), switch (4 port), AP (Wireless) və DHCP server funksiyaları var. Modem PT-də ayrıca cihazdır (Cable Modem / DSL Modem).")],
)

WIFI = L(
    "wifi-ssid", "Wi-Fi, SSID, BSSID və wireless client",
    "SSID — Wi-Fi-ın adı (HOME-NET). BSSID — AP radiosunun MAC-ı. Client qoşulur: scan → authentication → association → WPA2/3 4-way handshake → DHCP.",
    [
        S("Əsas terminlər",
          "• Wi-Fi — IEEE 802.11 standartlar ailəsinin ticarət adı: 802.11n (Wi-Fi 4), 802.11ac (Wi-Fi 5), 802.11ax (Wi-Fi 6/6E), 802.11be (Wi-Fi 7).\n"
          "• SSID (Service Set Identifier) — şəbəkənin adı (\"HOME-NET\"), 32 simvola qədər, böyük-kiçik hərfə həssasdır. Bir AP bir neçə SSID yayımlaya bilər (məs. əsas və qonaq).\n"
          "• BSSID (Basic SSID) — AP radiosunun MAC ünvanı; eyni SSID-ni yayımlayan bir neçə AP fərqli BSSID-lərə malikdir.\n"
          "• Beacon — AP-nin SSID, təhlükəsizlik və kanal məlumatını ~100 ms-dən bir yayımladığı frame.\n"
          "• Probe Request / Response — client \"burada X şəbəkəsi varmı?\" deyə soruşur, AP cavab verir.\n"
          "• Wireless client — Wi-Fi adapteri olan cihaz (laptop, telefon).",
          "SSID mağazanın vitrindəki adıdır, BSSID isə konkret filialın ünvanı: eyni adlı mağazanın şəhərdə bir neçə filialı ola bilər.",
          "SSID=HOME-NET  BSSID=00:d0:ba:11:22:01  Channel=6  RSN: WPA2-PSK, CCMP"),
        S("Client şəbəkəyə necə qoşulur?",
          "1) Scan — Beacon-ları dinləyir və ya Probe Request göndərir → SSID siyahısı.\n"
          "2) Authentication (802.11 Open System — hələ parol yoxlanmır).\n"
          "3) Association — AP client-i qeydiyyata alır (Association ID verir).\n"
          "4) WPA2/WPA3 4-way handshake (EAPOL) — parol əsasında sessiya açarları çıxarılır.\n"
          "5) DHCP — IP, gateway, DNS.\n"
          "Wi-Fi half duplex-dir və mühit paylaşılır: toqquşmaların qarşısını almaq üçün CSMA/CA (Collision Avoidance) istifadə olunur — kabelli Ethernet-dəki CSMA/CD-dən fərqli olaraq toqquşmanı aşkarlamır, ondan qaçmağa çalışır.",
          note="SSID broadcast-ı söndürmək şəbəkəni gizlətmir: client-lər qoşulmaq üçün adı Probe Request-lərdə açıq göndərir və istənilən Wi-Fi analizatoru onu görür.", kind="warn"),
    ],
    [
        Q("q1", "BSSID nədir?", ["Wi-Fi şəbəkəsinin adı", "Wi-Fi parolu", "AP radiosunun MAC ünvanı", "Client-in IP ünvanı"], 2,
          "SSID — ad; BSSID — həmin SSID-ni yayımlayan konkret AP radiosunun MAC ünvanı."),
        Q("q2", "Client-in qoşulma ardıcıllığı hansıdır?", ["DHCP → Association → Handshake", "Scan → Authentication → Association → 4-way handshake → DHCP",
                                                         "Handshake → Scan → DHCP", "DNS → DHCP → Association"], 1, "Əvvəl Layer 2 (802.11 + WPA2), sonra Layer 3 (DHCP)."),
        Q("q3", "SSID-ni gizlətmək təhlükəsizliyi əhəmiyyətli dərəcədə artırırmı?", ["Bəli, şəbəkə görünmür", "Xeyr — ad Probe Request-lərdə görünür",
                                                                                   "Bəli, şifrələmə güclənir", "Yalnız 5 GHz-də"], 1,
          "Gizli SSID-yə qoşulan telefon adı hər yerdə \"qışqırır\" — bu, evil twin üçün də əlverişlidir. Əsl qoruma güclü WPA2/WPA3-dür."),
    ],
    [PT("t6-b", "SSID təyin et və laptopu simsiz qoş", "lim", [
        ("do", "WRT300N → GUI → Wireless → Basic Wireless Settings: Network Name (SSID) HOME-NET → Save Settings."),
        ("do", "Laptop qoyun → Physical → güc düyməsini söndürün → PT-LAPTOP-NM-1CFE (Ethernet) modulunu çıxarın → WPC300N modulunu yerinə sürükləyin → gücü yandırın."),
        ("do", "Laptop → Desktop → PC Wireless → Connect tabı → Refresh → HOME-NET → Connect."),
        ("look", "Laptop ilə WRT300N arasında simsiz xətt (dalğa) görünür. Link Information tabında Signal Strength və AP-nin MAC ünvanı (BSSID) var."),
    ], "Laptop SSID-yə qoşuldu.",
        "PT beacon, association və WPA2 4-way handshake (EAPOL) frame-lərini Simulation-da PDU kimi göstərmir — qoşulmanı yalnız nəticədən görürsünüz. Frame ardıcıllığını bu modulun Wireshark capture-ında görəcəksiniz.")],
)

BANDS = L(
    "bands", "2.4 GHz, 5 GHz, 6 GHz və kanallar",
    "2.4 GHz uzağa çatır, divarlardan yaxşı keçir, amma yavaş və sıxdır (üst-üstə düşməyən kanallar 1/6/11). 5 GHz sürətli, az müdaxiləli, amma qısa məsafəlidir. 6 GHz — Wi-Fi 6E/7.",
    [
        S("Bandların müqayisəsi",
          "Müasir routerlər dual-band/tri-band-dır; \"band steering\" cihazı uyğun banda yönləndirir.",
          table=[["", "2.4 GHz", "5 GHz", "6 GHz (Wi-Fi 6E/7)"], ["Əhatə", "Daha uzaq, divarlardan yaxşı keçir", "Daha qısa", "Ən qısa"],
                 ["Sürət", "Aşağı", "Yüksək", "Ən yüksək"], ["Kanallar", "1–13; üst-üstə düşməyən: 1, 6, 11", "Çoxlu, üst-üstə düşməyən", "Çox geniş"],
                 ["Maneə", "Mikrodalğalı soba, Bluetooth, qonşu Wi-Fi-lar", "Az", "Ən az"], ["Uyğun", "IoT, uzaq otaqlar", "Video, oyun, sıx mühit", "Yeni cihazlar"]]),
        S("Niyə 1, 6, 11?",
          "2.4 GHz kanalları bir-birindən 5 MHz aralıqdadır, hər kanal isə ~20 MHz genişlikdədir — qonşu kanallar üst-üstə düşür və maneə yaradır. 1, 6 və 11 bir-birinə toxunmayan yeganə üçlükdür.\n"
          "Qonşunuz kanal 6-dadırsa, siz 7-ni seçsəniz, daha pis olar: həm 6-nın, həm də 8-in siqnalı sizə maneə yaradır. Ya eyni kanalı paylaşın (CSMA/CA növbəni idarə edir), ya da üst-üstə düşməyən kanala keçin.",
          "Kanallar yan-yana avtomobil zolaqlarıdır, amma 2.4 GHz-də zolaqlar o qədər darıdır ki, maşın iki-üç zolağı birdən tutur.",
          "Uzaq otaqdakı smart lampa → 2.4 GHz. Routerin yanında 4K video/oyun → 5 GHz. Binada 2.4-də 20 şəbəkə görünürsə → 5 GHz-ə keçmək müdaxiləni azaldır."),
        S("Siqnal gücü (RSSI)",
          "Siqnal gücü dBm ilə ölçülür və mənfi ədəddir: 0-a yaxın = güclü.\n"
          "• −30…−50 dBm — əla\n• −50…−67 dBm — yaxşı (video, səs zəngləri üçün kifayət)\n• −67…−75 dBm — zəif, qırılmalar\n• −80 dBm və aşağı — praktik olaraq istifadəyararsız\n"
          "Windows-da netsh wlan show interfaces əmri SSID, BSSID, kanal, radio tipi və siqnalı (%) göstərir.",
          code="C:\\> netsh wlan show interfaces\n    SSID                   : HOME-NET\n    BSSID                  : 00:d0:ba:11:22:01\n    Radio type             : 802.11ax\n    Authentication         : WPA2-Personal\n    Cipher                 : CCMP\n    Channel                : 6\n    Signal                 : 82%"),
    ],
    [
        Q("q1", "2.4 GHz-də bir-birini örtməyən kanallar hansılardır?", ["1, 2, 3", "1, 6, 11", "1, 5, 9, 13", "6, 7, 8"], 1, "Hər kanal ~20 MHz-dir, aralıq 5 MHz — yalnız 1/6/11 toxunmur."),
        Q("q2", "Routerdən iki divar arxadakı smart lampa üçün hansı band daha uyğundur?", ["2.4 GHz", "5 GHz", "6 GHz", "Fərq etmir"], 0, "2.4 GHz uzağa çatır və divarlardan yaxşı keçir; IoT cihazlarına sürət lazım deyil."),
        Q("q3", "Hansı siqnal gücü ən yaxşıdır?", ["−85 dBm", "−72 dBm", "−45 dBm", "−67 dBm"], 2, "dBm mənfidir; 0-a yaxın olan daha güclüdür."),
    ],
    [PT("t6-c", "Kanalı və rejimi dəyiş", "lim", [
        ("do", "WRT300N → GUI → Wireless → Basic Wireless Settings → Standard Channel: 1, sonra 11 seçin → Save."),
        ("look", "Network Mode siyahısını açın: Mixed, BG-Mixed, Wireless-N Only... — hamısı 2.4 GHz standartlarıdır."),
        ("do", "(Varsa) HomeRouter-PT-AC qoyun və GUI-də 5 GHz bölməsinin ayrıca SSID ilə olduğunu görün."),
    ], "Kanal və rejim parametrlərini tapdınız; 5 GHz üçün AC modeli lazım olduğunu gördünüz.",
        "WRT300N yalnız 2.4 GHz işləyir; 5 GHz üçün PT 8.x-də HomeRouter-PT-AC (və ya AccessPoint-PT-AC) istifadə edin. PT siqnal gücünü sadə modelləşdirir, divar/müdaxilə effektlərini göstərmir.")],
)

SECURITY = L(
    "wifi-security", "Wireless Security: WEP, WPA, WPA2, WPA3",
    "WEP sındırılıb — istifadə etməyin. WPA (TKIP) köhnədir. WPA2-AES minimum standartdır. WPA3 (SAE) ən yaxşısıdır. Parol ən azı 12 simvol, WPS söndürülməli.",
    [
        S("Standartlar",
          "Wi-Fi radio dalğasıdır — divardan kənarda da eşidilir. Ona görə şifrələmə və autentifikasiya burada kabelli şəbəkədən daha vacibdir.",
          table=[["Standart", "Şifrələmə", "Vəziyyət"], ["Open", "Yoxdur", "Hər kəs trafiki görə bilər (OWE/\"Enhanced Open\" istisna)"],
                 ["WEP", "RC4", "Sındırılıb — dəqiqələr ərzində; istifadə etməyin"], ["WPA (TKIP)", "RC4/TKIP", "Köhnəlib"],
                 ["WPA2-Personal (PSK)", "AES-CCMP", "Geniş yayılıb; təhlükəsizlik parolun gücündən asılıdır (handshake ələ keçirilib oflayn sındırıla bilər)"],
                 ["WPA2-Enterprise", "AES + 802.1X/RADIUS", "Hər istifadəçinin öz login-i; şirkətlər, universitetlər (eduroam)"],
                 ["WPA3-Personal (SAE)", "AES, SAE (Simultaneous Authentication of Equals)", "Oflayn parol sındırmaya davamlı, forward secrecy"],
                 ["WPA3-Enterprise", "192-bit rejim", "Yüksək təhlükəsizlik tələbləri"]]),
        S("WPA2 4-way handshake — parol havada getmir",
          "1) Hər iki tərəf parol + SSID-dən eyni PMK (Pairwise Master Key) hesablayır.\n"
          "2) EAPOL 1/4: AP təsadüfi ANonce göndərir.\n"
          "3) EAPOL 2/4: client öz SNonce-unu və MIC (bütövlük yoxlaması) göndərir — artıq PTK sessiya açarını hesablayıb.\n"
          "4) EAPOL 3/4: AP də PTK-nı hesablayıb MIC ilə təsdiqləyir, qrup açarını (GTK) şifrəli göndərir.\n"
          "5) EAPOL 4/4: client təsdiqləyir → trafik AES ilə şifrələnir.\n"
          "Parolun özü heç vaxt göndərilmir. Amma handshake-i qeydə alan hücumçu oflayn olaraq lüğətdən parol sınayıb MIC-i yoxlaya bilər — ona görə WPA2-PSK-da parolun uzunluğu həlledicidir. WPA3-SAE bu oflayn hücumu mümkünsüz edir.",
          "Handshake iki nəfərin ortaq sirri bildiklərini sirri deməden sübut etməsidir: hər biri sirrdən hesablanmış \"imza\" göstərir.",
          note="Əlavə risklər: WPS (PIN ilə qoşulma — brute-force-a həssasdır, söndürün), default admin parolu (admin/admin), köhnə firmware, WAN tərəfdən açıq idarəetmə paneli. WPA3 ilə birlikdə gələn 802.11w (Protected Management Frames) saxta deauthentication frame-lərinə qarşı qoruyur.", kind="warn"),
        S("Ev routerini necə qorumalı? (yoxlama siyahısı)",
          "• WPA2-AES və ya WPA3; WEP/TKIP qadağan.\n• 12–16+ simvollu passphrase (\"H0me-Net#2026\" kimi, amma daha uzun).\n• WPS söndürülsün.\n"
          "• Admin parolu dəyişdirilsin, Remote Management (WAN-dan idarə) Off.\n• Firmware yenilənsin.\n• Qonaq şəbəkəsi ayrıca SSID + client isolation.\n"
          "• UPnP lazım deyilsə söndürülsün; port forwarding-lər mütəmadi yoxlanılsın."),
    ],
    [
        Q("q1", "Hansı Wi-Fi təhlükəsizlik rejimi tövsiyə olunur?", ["WEP", "Açıq şəbəkə", "WPA2/WPA3", "WPS"], 2, "WEP sındırılıb; WPA2-AES və ya WPA3 istifadə edin. (V1 sualı.)"),
        Q("q2", "WPA2-Personal şəbəkəsinin təhlükəsizliyi əsasən nədən asılıdır?", ["SSID-nin gizli olmasından", "Parolun uzunluğu və mürəkkəbliyindən", "Kanal nömrəsindən", "2.4 və ya 5 GHz seçimindən"], 1,
          "Handshake ələ keçirilib oflayn sındırıla bildiyi üçün zəif parol əsas risktir; WPA3-SAE bu hücuma davamlıdır."),
        Q("q3", "WPA2 4-way handshake zamanı parol necə ötürülür?", ["Açıq mətnlə", "Base64 ilə", "Ümumiyyətlə ötürülmür — açarlar hər iki tərəfdə hesablanır", "RC4 ilə şifrələnib"], 2,
          "Hər tərəf paroldan PMK, sonra nonce-larla PTK hesablayır; havada yalnız nonce və MIC gedir."),
        Q("q4", "Saxta deauthentication frame-lərinə qarşı hansı mexanizm qoruyur?", ["WPS", "802.11w (Protected Management Frames)", "SSID gizlətmə", "MAC filter"], 1,
          "PMF idarəetmə frame-lərini imzalayır; WPA3-də məcburidir."),
    ],
    [PT("t6-d", "WPA2-Personal + AES qur və səhv parolu yoxla", "lim", [
        ("do", "WRT300N → GUI → Wireless → Wireless Security: Security Mode WPA2 Personal, Encryption AES, Passphrase H0me-Net#2026 → Save Settings."),
        ("look", "Laptop-un simsiz xətti itir — artıq parol tələb olunur."),
        ("do", "Laptop → PC Wireless → Connect → HOME-NET → Security WPA2-Personal, Pre-shared Key-ə səhv parol yazın → Connect."),
        ("look", "Qoşulma alınmır. İndi düzgün parolla təkrarlayın."),
    ], "Yalnız düzgün parol və eyni şifrələmə (AES) ilə qoşulma alınır.",
        "PT-də WPA3 yoxdur (WRT300N-də WEP, WPA, WPA2 var). EAPOL handshake PDU kimi görünmür.")],
)

HOME_DHCP = L(
    "home-dhcp", "Ev routeri və DHCP: iki rol",
    "Ev routeri LAN-da DHCP server-dir (192.168.0.100+, gateway 192.168.0.1, DNS), WAN-da isə özü provayderdən DHCP client kimi (və ya PPPoE/static) IP alır.",
    [
        S("İki istiqamətdə DHCP",
          "1) WAN tərəfdə DHCP client — provayderdən public IP, gateway və DNS alır (və ya PPPoE login/parol, və ya static IP).\n"
          "2) LAN tərəfdə DHCP server — ev cihazlarına private IP (192.168.0.100+), gateway = routerin LAN IP-si (192.168.0.1), DNS = routerin özü (DNS proxy) və ya provayderin DNS-i.\n"
          "Ona görə ev routerində iki fərqli \"gateway\" var: client-lər üçün 192.168.0.1, routerin özü üçün isə provayderin ünvanı (məs. 203.0.113.1).",
          "Router həm ev sahibidir (otaqları kirayəçilərə paylayır), həm də kirayəçidir (özü binanı provayderdən kirayələyib).",
          "Laptop: IP 192.168.0.100, GW 192.168.0.1\nRouter WAN: IP 203.0.113.2, GW 203.0.113.1"),
        S("DHCP pool, rezervasiya və tipik səhvlər",
          "• Start IP + Maximum Users pool-u müəyyən edir (192.168.0.100, 50 → .100–.149).\n"
          "• Printer, NAS, kamera kimi cihazlar üçün DHCP rezervasiyası (MAC → sabit IP) və ya pool-dan kənar statik IP istifadə edin — yoxsa port forwarding və çap \"itir\".\n"
          "• İki router eyni LAN-da DHCP server olsa (məs. ikinci routeri LAN portundan qoşub DHCP-ni söndürməmək) — iki DHCP server konflikti, bəzi cihazlar səhv gateway alır (9-cu moduldakı rogue DHCP-nin \"günahsız\" variantı).\n"
          "• İkinci routeri AP kimi istifadə edirsinizsə: DHCP Off, LAN IP əsas şəbəkədən, kabel LAN portuna.",
          note="SOC: ev routerinin DHCP client siyahısı (hostname, MAC, IP) \"kim şəbəkəmdədir?\" sualına ilk cavabdır. Tanınmayan hostname və ya istehsalçısı gözlənilməz MAC (OUI) — araşdırma səbəbidir.", kind="soc"),
    ],
    [
        Q("q1", "Ev routeri WAN tərəfdə hansı DHCP rolundadır?", ["DHCP server", "DHCP client", "DHCP relay", "Heç biri"], 1, "WAN-da provayderdən IP alır — client-dir; LAN-da isə server."),
        Q("q2", "Start IP 192.168.0.150, Maximum Users 20 olsa, ilk client hansı IP-ni alacaq?", ["192.168.0.100", "192.168.0.150", "192.168.0.20", "192.168.0.170"], 1, "Pool Start IP-dən başlayır."),
        Q("q3", "Evdə ikinci routeri AP kimi qoşanda nə etmək lazımdır?", ["Onun DHCP serverini söndürmək və kabeli LAN portuna qoşmaq", "Hər iki DHCP-ni açıq saxlamaq", "NAT-ı ikiqat etmək", "SSID-ni gizlətmək"], 0,
          "Əks halda iki DHCP server konflikti və ya double NAT yaranır."),
    ],
    [PT("t6-e", "Ev routerinin DHCP-sini yoxla və dəyiş", "ok", [
        ("do", "Laptop → Desktop → IP Configuration → DHCP."),
        ("look", "IP 192.168.0.100, Gateway 192.168.0.1 görünür."),
        ("do", "WRT300N → GUI → Setup → Network Setup → Start IP Address 150 edin, Maximum number of Users 20 → Save Settings."),
        ("cmd", "Laptop > Command Prompt: ipconfig /renew"),
    ], "Laptop indi 192.168.0.150 alır — DHCP pool dəyişdi.")],
)

NAT = L(
    "nat-pat", "NAT və PAT",
    "NAT private IP-ni public IP ilə əvəz edir. PAT (NAT overload) çox cihazın bir public IP-ni fərqli portlarla paylaşmasıdır — ev routeri bunu avtomatik edir.",
    [
        S("Bir public IP — çox cihaz",
          "Private ünvanlar (10/8, 172.16/12, 192.168/16) internetdə marşrutlaşdırılmır. PAT hər daxili bağlantını public IP + ayrıca port nömrəsinə tərcümə edir və cədvəldə saxlayır; cavab gələndə geri tərcümə edir. Kənardan baxanda bütün ev bir IP kimi görünür.\n"
          "Terminlər:\n• Inside local — daxili cihazın private ünvanı (192.168.0.100).\n• Inside global — onun internetdə göründüyü public ünvan (203.0.113.2).\n• Outside — internetdəki server (198.51.100.10).",
          "NAT ofisin qəbul masasıdır: bütün məktublar ofisin ünvanı ilə gedir, cavab gələndə katibə hansı otağa aid olduğunu jurnaldan tapır.",
          "192.168.10.25:50123 → 198.51.100.7:61001 → 203.0.113.10:443"),
        S("NAT növləri",
          "Daxildən başlanan bağlantılar üçün cavablar NAT cədvəli sayəsində geri gəlir; xaricdən başlanan bağlantılar default olaraq bloklanır (yalnız port forwarding varsa keçir) — bu, NAT-ın təsadüfi \"firewall\" effektidir, amma əsl firewall-u əvəz etmir.",
          table=[["Növ", "Necə işləyir?", "Harada?"], ["Static NAT", "1 private ↔ 1 public, daimi", "Xaricdən əlçatan server"],
                 ["Dynamic NAT", "Private → public pool-dan boş ünvan", "Köhnə korporativ şəbəkələr"],
                 ["PAT / NAT Overload", "Bir public IP + fərqli source port-lar", "Ev routerləri, ofislər, bulud NAT Gateway"],
                 ["Port forwarding (DNAT)", "public_IP:port → daxili_IP:port, xaricdən başlanan bağlantı üçün", "Ev kamerası, oyun serveri, RDP (təhlükəli!)"]]),
        S("Cisco IOS-da PAT və NAT cədvəli",
          "Ev routerinin GUI-si NAT cədvəlini göstərmir, amma Cisco routerdə eyni məntiq əmrlərlə qurulur və cədvələ baxmaq olur:",
          code="R1(config)# access-list 1 permit 192.168.10.0 0.0.0.255\nR1(config)# interface g0/0\nR1(config-if)# ip nat inside\nR1(config)# interface g0/1\nR1(config-if)# ip nat outside\n"
               "R1(config)# ip nat inside source list 1 interface g0/1 overload\n\nR1# show ip nat translations\nPro  Inside local          Inside global          Outside global\n"
               "tcp  192.168.10.25:50123   198.51.100.7:61001     203.0.113.10:443\ntcp  192.168.10.31:51877   198.51.100.7:61002     203.0.113.10:443",
          note="SOC: \"Bu public IP:port o vaxt hansı daxili cihaz idi?\" — xarici şikayət (abuse report) və ya TI hit gələndə cavab yalnız NAT loglarındadır. Provayderlər CGNAT-da (100.64.0.0/10) eyni sualı öz NAT logları ilə cavablandırır. NAT log saxlanmırsa, daxili mənbəni tapmaq çox çətinləşir.", kind="soc"),
    ],
    [
        Q("q1", "İnternetdəki server ev kompüterinizin hansı ünvanını görür?", ["192.168.10.25", "Router-in public IP-si", "MAC ünvanını", "127.0.0.1"], 1, "NAT sayəsində kənardan yalnız router-in public (WAN) IP-si görünür. (V1 sualı.)"),
        Q("q2", "PAT bir neçə daxili cihazı necə ayırır?", ["MAC ilə", "Port nömrələri ilə", "VLAN ilə", "DNS ilə"], 1, "Hər bağlantıya ayrıca public port verilir. (V1 sualı.)"),
        Q("q3", "Ev şəbəkəsindəki 5 cihaz internetə eyni public IP ilə çıxır. Bunu hansı texnologiya təmin edir?", ["DHCP", "DNS", "PAT (NAT Overload)", "VLAN"], 2,
          "PAT bir public IP-ni fərqli source port nömrələri ilə çoxlu daxili cihaz arasında paylaşdırır."),
        Q("q4", "NAT varsa, firewall lazımdırmı?", ["Xeyr, NAT kifayətdir", "Bəli — NAT çıxan zərərli trafiki, forward edilmiş portları, UPnP və IPv6-nı qorumur", "Yalnız 5 GHz-də", "Yalnız serverlər üçün"], 1,
          "NAT təsadüfi qoruma effekti verir, amma stateful firewall ayrıca təhlükəsizlik funksiyasıdır."),
    ],
    [PT("t6-f", "Router-də Src IP-nin dəyişdiyini Simulation-da gör", "lim", [
        ("do", "Laboratoriya 6-dakı kimi WRT300N Internet portunu ISP-R-ə qoşun və Internet-Server (198.51.100.10) qurun."),
        ("sim", "Simulation → filter ICMP. Laptop-dan ping 198.51.100.10."),
        ("sim", "Paket WRT300N-ə çatanda zərfə klik → OSI Model."),
        ("look", "In Layers Layer 3: Src IP 192.168.0.100; Out Layers Layer 3: Src IP 203.0.113.2 — NAT burada baş verdi."),
    ], "İnternetdəki server private ünvanı heç vaxt görmür — yalnız routerin public IP-sini.",
        "WRT300N NAT cədvəlini göstərmir. Tam NAT cədvəli (show ip nat translations) üçün NAT-ı IOS router-də (ip nat inside source ... overload) konfiqurasiya etmək lazımdır.")],
)

PORTFWD = L(
    "port-forwarding", "Port forwarding, UPnP, double NAT və CGNAT",
    "Port forwarding xaricdən gələn bağlantını daxili cihaza ötürür — hər açılmış port internetə açılmış qapıdır. UPnP proqramlara portu özləri açmağa icazə verir. Double NAT və CGNAT isə xaricdən əlçatanlığı çətinləşdirir.",
    [
        S("Port forwarding",
          "NAT xaricdən başlanan bağlantıları bloklayır. Evdə kamera, NAS və ya oyun serverinə xaricdən çatmaq üçün routerdə qayda yazılır: \"203.0.113.2:8443 → 192.168.0.50:443\".\n"
          "Risk: həmin port bütün internet üçün açılır. İnternet daim avtomatik skan olunur — açıq RDP (3389), SMB (445), Telnet (23), köhnə kamera panelləri dəqiqələr ərzində tapılır və brute force/exploit hədəfinə çevrilir.\n"
          "Daha təhlükəsiz alternativ: VPN (evə VPN ilə qoşulub daxildən istifadə etmək) və ya bulud vasitəçisi.",
          "Port forwarding binanın qapıçısına \"8443 nömrəli qapıdan gələn hər kəsi birbaşa 50 nömrəli mənzilə burax\" demək kimidir — gələnin kim olduğunu soruşmadan.",
          "Rule: WAN TCP 3389 → 192.168.0.20:3389 (RDP)  ← SOC üçün qırmızı bayraq"),
        S("UPnP",
          "UPnP (Universal Plug and Play) IGD — daxili proqramın routerə \"mənim üçün port aç\" deməsinə imkan verir (oyun konsolları, P2P). Rahatdır, amma zərərli proqram da eyni yolla öz portunu aça bilər və istifadəçi bundan xəbər tutmaz. Lazım deyilsə söndürün; açıqdırsa routerin UPnP cədvəlini mütəmadi yoxlayın."),
        S("Double NAT və CGNAT",
          "• Double NAT — provayderin modem-routeri NAT edir, arxasındakı sizin routeriniz də NAT edir. İnternet işləyir, amma port forwarding, VPN server, bəzi oyunlar problem yaradır. Həll: provayder qurğusunu bridge rejimə keçirmək və ya öz routerinizi AP rejimində işlətmək.\n"
          "• CGNAT (Carrier-Grade NAT) — provayder özü də yüzlərlə müştərini bir public IP arxasına toplayır. Routerinizin WAN IP-si 100.64.0.0/10 aralığındadırsa (məs. 100.72.15.9), siz CGNAT arxasındasınız — port forwarding ümumiyyətlə işləməyəcək.\n"
          "• Bulud: AWS/Azure NAT Gateway — private subnet-lərdəki serverlərin internetə çıxması eyni PAT prinsipi ilə.",
          table=[["WAN IP", "Nə deməkdir?"], ["203.0.113.2 (public)", "Birbaşa public IP — port forwarding mümkündür"],
                 ["192.168.1.x / 10.x", "Qarşıda başqa NAT var — double NAT"], ["100.64.0.0 – 100.127.255.255", "Provayder CGNAT edir"]],
          note="SOC: abuse şikayəti \"203.0.113.2 bizi skan edir, 14:05:31 UTC, mənbə port 61002\" kimi gəlir. Ev/ofis routerinin NAT logu yoxdursa, həmin vaxt hansı daxili cihazın olduğunu tapmaq çətindir. Korporativ şəbəkədə NAT/firewall loglarını vaxt sinxronizasiyası (NTP) ilə saxlamaq vacibdir.", kind="soc"),
    ],
    [
        Q("q1", "Routerdə \"WAN TCP 3389 → 192.168.0.20\" qaydası görürsünüz. Ən böyük risk nədir?", ["Wi-Fi yavaşlayır", "RDP bütün internetə açılıb — brute force və exploit hədəfi", "DHCP işləməz", "Heç bir risk yoxdur"], 1,
          "İnternet daim skan olunur; açıq RDP ən çox hücum olunan xidmətlərdəndir. VPN istifadə edin."),
        Q("q2", "Routerin WAN IP-si 100.72.15.9-dur. Bu nə deməkdir?", ["Public IP-dir", "Provayder CGNAT edir — port forwarding işləməyəcək", "IPv6-dır", "APIPA-dır"], 1, "100.64.0.0/10 CGNAT üçün ayrılmış aralıqdır."),
        Q("q3", "UPnP niyə təhlükəli ola bilər?", ["Wi-Fi parolunu dəyişir", "Zərərli proqram da istifadəçidən xəbərsiz routerdə port aça bilər", "DHCP-ni söndürür", "SSID-ni gizlədir"], 1, "UPnP autentifikasiyasız port açma imkanı verir."),
    ],
)

EXTEND = L(
    "extenders", "Extender, Repeater, Mesh, Wired AP və Wireless Uplink",
    "Extender/Repeater siqnalı simsiz təkrarlayır (sürət itkisi). Mesh — bir SSID, çox node, avtomatik roaming. Wired AP — kabellə switch-ə qoşulur (ən etibarlı).",
    [
        S("Həllərin müqayisəsi",
          "Wireless uplink — AP/extender-in əsas şəbəkəyə Wi-Fi vasitəsilə qoşulması; wired uplink (Ethernet backhaul) həmişə daha sürətli və stabildir.",
          table=[["Həll", "Necə qoşulur?", "Üstünlük", "Çatışmazlıq"],
                 ["Wired Access Point", "AP routerə/switch-ə Ethernet kabel ilə", "Tam sürət, sabit, ən yaxşı həll", "Kabel çəkmək lazımdır"],
                 ["Repeater", "Mövcud Wi-Fi-ı qəbul edib eyni radio ilə yenidən yayımlayır", "Kabelsiz, ucuz", "Bant genişliyi ~yarıya düşür, gecikmə artır"],
                 ["Extender", "Wireless uplink, çox vaxt ayrıca SSID (\"HOME-NET_EXT\")", "Kabelsiz əhatə genişlənir", "Sürət itkisi, SSID-lər arasında keçid çətinliyi"],
                 ["Mesh Wi-Fi", "Node-lar öz aralarında (ayrıca backhaul radiosu və ya kabel ilə), bir SSID", "Rahat roaming, mərkəzi idarə", "Bahalı; wireless backhaul-da yenə sürət itkisi"]]),
        S("Ən yaxşı seçim hansıdır?",
          "Kabel çəkmək mümkündürsə — wired AP (eyni SSID və parol ilə). Mümkün deyilsə — mesh. Extender ən ucuz, amma ən zəif həlldir.\n"
          "AP Layer 2 körpüdür: arxasındakı client-lər IP-ni yenə əsas routerin DHCP-sindən alır, çünki AP-nin öz DHCP-si yoxdur (və ya söndürülməlidir).",
          "Repeater bir nəfərin eyni anda həm dinləyib, həm də danışmağa çalışmasıdır — növbə ilə etməli olur, ona görə yavaşdır."),
    ],
    [
        Q("q1", "Repeater istifadə edəndə niyə sürət tez-tez azalır?", ["Repeater DHCP serverdir", "Eyni radio ilə qəbul və ötürmə növbə ilə edildiyi üçün bant genişliyi ~yarıya düşür", "Repeater NAT edir", "Yalnız 2.4 GHz-də işləyir"], 1,
          "Single-radio repeater eyni kanalda növbə ilə dinləyib ötürür; kabelli AP və ya ayrıca backhaul bu problemi aradan qaldırır."),
        Q("q2", "Wired AP-yə qoşulan laptop IP-ni haradan alır?", ["AP-nin öz DHCP-sindən", "Əsas routerin DHCP-sindən — AP L2 körpüdür", "APIPA", "Statik olmalıdır"], 1, "AP IP paylamır, routing etmir."),
        Q("q3", "Mesh sisteminin əsas üstünlüyü nədir?", ["Ən ucuzdur", "Bir SSID, mərkəzi idarə və rahat roaming", "NAT etmir", "Kabel tələb edir"], 1, "Node-lar bir sistem kimi işləyir."),
    ],
    [PT("t6-g", "Eyni SSID ilə ikinci (wired) AP əlavə et", "lim", [
        ("do", "Wireless Devices → AccessPoint-PT qoyun və onu WRT300N-in Ethernet portuna Straight-Through ilə qoşun."),
        ("do", "AccessPoint-PT → Config → Port 1: SSID HOME-NET, WPA2-PSK, eyni parol, Encryption AES."),
        ("do", "İkinci laptopu (WPC300N ilə) AccessPoint-PT-nin yanına sürükləyin və PC Wireless ilə qoşun."),
        ("look", "Laptop hansı AP-yə qoşuldusa, simsiz xətt ona çəkilir; IP-ni yenə WRT300N-in DHCP-sindən alır (192.168.0.x)."),
    ], "Bir SSID iki AP ilə yayımlanır, hər iki client eyni LAN-dadır.",
        "PT-də extender/repeater rejimi və mesh backhaul real həyatdakı kimi tam modelləşdirilmir. Ən yaxşı işləyən ssenari — AccessPoint-PT-ni kabellə şəbəkəyə qoşmaq.")],
)

JOIN = L(
    "join-flow", "Wi-Fi cihazı IP-ni necə alır və internetə necə çıxır?",
    "Ardıcıllıq: SSID-yə qoşul → WPA2 açar → DHCP (IP, gateway, DNS) → DNS sorğusu → NAT ilə internetə çıxış → cavab NAT cədvəli ilə geri.",
    [
        S("Addım-addım",
          "1) Laptop Beacon-ları dinləyir (və ya Probe Request göndərir) → SSID siyahısı.\n"
          "2) Authentication + Association → AP laptopu qeydiyyata alır.\n"
          "3) WPA2 4-way handshake (EAPOL) → PMK, sonra unikal PTK sessiya açarı. Parol havada göndərilmir.\n"
          "4) DHCP DORA (artıq şifrəli Wi-Fi üzərində) → IP 192.168.0.100, GW 192.168.0.1, DNS.\n"
          "5) DNS sorğusu (gateway vasitəsilə).\n"
          "6) Laptop internetdəki serverə paket göndərir (Source 192.168.0.100:50500).\n"
          "7) Router PAT edir: Source → 203.0.113.2:1025 və NAT cədvəlinə yazır.\n"
          "8) Cavab 203.0.113.2:1025-ə gəlir → router geri tərcümə edir → 192.168.0.100:50500.\n"
          "1–3-cü addımlarda paketlərin IP-si yoxdur — bunlar 802.11 idarəetmə və EAPOL frame-ləridir (Layer 2).",
          "Otelə gəliş: resepsiyada qeydiyyat (association), açar kartı (WPA2 açarı), otaq nömrəsi (DHCP), sonra şəhərə çıxış — qapıçı hər çıxanı otelin adı ilə qeyd edir (NAT).",
          "Phone → WRT300N (Wi-Fi+WPA2) → DHCP → DNS → NAT → ISP-R → Server"),
        S("\"Connected, no internet\" — harada qırılıb?",
          "Bu ardıcıllıq troubleshooting xəritəsidir: hansı addımda dayandığını tapın.\n"
          "• Wi-Fi siyahısında yoxdur / qoşulmur → 1–3 (SSID, təhlükəsizlik rejimi, şifrələmə, parol).\n"
          "• IP 169.254.x.x (APIPA) → 4 (DHCP cavab yoxdur və ya Wi-Fi əslində qoşulmayıb).\n"
          "• ping gateway ✅, ping internet IP ❌ → 7–8 (routerin WAN tərəfi, provayder).\n"
          "• ping IP ✅, ad ilə ❌ → 5 (DNS).",
          code="C:\\> ipconfig\nC:\\> ping 192.168.0.1\nC:\\> ping 198.51.100.10\nC:\\> nslookup www.internet.lab\nC:\\> tracert 198.51.100.10"),
    ],
    [
        Q("q1", "Wi-Fi qoşulub, IP 169.254.12.7-dir. Hansı addımda problem var?", ["DNS", "DHCP (və ya Wi-Fi əslində tam qoşulmayıb)", "NAT", "Brauzer"], 1, "APIPA DHCP cavabının gəlmədiyini göstərir."),
        Q("q2", "Qoşulma prosesinin hansı frame-lərində IP başlığı yoxdur?", ["DHCP", "DNS", "Beacon, Association, EAPOL", "HTTP"], 2, "Onlar Layer 2 (802.11 və EAPOL) frame-ləridir."),
        Q("q3", "ping 192.168.0.1 işləyir, ping 198.51.100.10 işləmir. Növbəti addım?", ["Wi-Fi parolunu dəyişmək", "Routerin WAN tərəfini (IP, gateway) və tracert-i yoxlamaq", "DNS cache-i təmizləmək", "Laptopu yenidən başlatmaq"], 1,
          "LAN sağlamdır; problem gateway-dən o tərəfdədir."),
    ],
    [PT("t6-h", "Smartfonla bütün zənciri yoxla", "ok", [
        ("do", "End Devices → Smartphone qoyun → Config → Wireless0: SSID HOME-NET, Authentication WPA2-PSK, parol, Encryption AES."),
        ("do", "Smartphone → Config → Settings / IP Configuration → DHCP."),
        ("cmd", "Smartphone > Command Prompt: ipconfig"),
        ("cmd", "Smartphone > Command Prompt: tracert 198.51.100.10"),
        ("look", "tracert yolu: 192.168.0.1 → 203.0.113.1 → 198.51.100.10."),
        ("do", "Smartphone → Web Browser → http://198.51.100.10."),
    ], "Telefon simsiz qoşuldu, IP aldı və internetdəki serverə çatdı.")],
)

LAB6 = L(
    "lab6", "Laboratoriya 6: Wireless Router, SSID, WPA2 və NAT",
    "Tam laboratoriya: WRT300N (WAN static, LAN DHCP, SSID HOME-NET, WPA2-AES), Laptop və Smartphone simsiz, ISP-R (2911) və Internet-Server (DNS+HTTP). Yekunda NAT Simulation-da görünür.",
    [
        S("1–4. Cihazlar və kabellər",
          "Qayda üzrə router ↔ router və router ↔ server eyni qrupdadır → Cross-Over. Packet Tracer-də \"Automatically Choose Connection Type\" uyğun kabeli özü seçir — amma imtahanda qaydanı bilmək lazımdır.",
          table=[["Cihaz", "PT-də yeri", "Model"], ["Home Router", "Network Devices → Wireless Devices", "WRT300N (PT 8-də həmçinin HomeRouter-PT-AC)"],
                 ["Laptop", "End Devices", "Laptop-PT (+ WPC300N simsiz modul)"], ["Smartphone", "End Devices", "SMARTPHONE-PT"],
                 ["ISP router", "Network Devices → Routers", "2911"], ["İnternet server", "End Devices", "Server-PT (DNS + HTTP)"],
                 ["Wired AP (istəyə görə)", "Wireless Devices", "AccessPoint-PT"],
                 ["Bağlantı: WRT300N Internet ↔ ISP-R G0/0", "", "Copper Cross-Over (və ya avtomatik)"], ["Bağlantı: ISP-R G0/1 ↔ Server Fa0", "", "Copper Cross-Over"],
                 ["Bağlantı: Laptop, Smartphone ↔ WRT300N", "", "Simsiz — SSID və parol uyğun gələndə xətt avtomatik çəkilir"]]),
        S("5–7. IP planı",
          "ISP-R-ə 192.168.0.0 üçün marşrut yazmırıq — real internetdə də provayder sizin private şəbəkənizi tanımır. Bu, NAT-ın niyə lazım olduğunu göstərir.",
          table=[["Cihaz / Interfeys", "IP", "Mask", "Gateway", "DNS"], ["WRT300N LAN", "192.168.0.1", "255.255.255.0", "—", "—"],
                 ["WRT300N Internet (WAN)", "203.0.113.2", "255.255.255.0", "203.0.113.1", "198.51.100.10"], ["ISP-R G0/0", "203.0.113.1", "255.255.255.0", "—", "—"],
                 ["ISP-R G0/1", "198.51.100.1", "255.255.255.0", "—", "—"], ["Internet-Server", "198.51.100.10", "255.255.255.0", "198.51.100.1", "198.51.100.10"],
                 ["Laptop, Smartphone", "DHCP: 192.168.0.100+", "255.255.255.0", "192.168.0.1", "198.51.100.10"]]),
        S("8a. ISP router (CLI)",
          "enable → privileged EXEC; configure terminal → global rejim; G0/0 müştəriyə (WRT300N) baxır və onun WAN gateway-idir; G0/1 \"internet server\" şəbəkəsidir; show ip interface brief ilə hər iki interfeys up/up olmalıdır.",
          code="enable\nconfigure terminal\nhostname ISP-R\ninterface gigabitEthernet 0/0\n ip address 203.0.113.1 255.255.255.0\n no shutdown\ninterface gigabitEthernet 0/1\n ip address 198.51.100.1 255.255.255.0\n no shutdown\nend\nshow ip interface brief"),
        S("8b–8c. Server və WRT300N (GUI)",
          "Internet-Server: IP Configuration (cədvəl üzrə); Services → DNS: On, www.internet.lab A 198.51.100.10 → Add; Services → HTTP: On, index.html-i dəyişin (\"İnternetə xoş gəldiniz!\").\n"
          "WRT300N → GUI tabı:\n"
          "• Setup → Basic Setup → Internet Setup: Static IP; 203.0.113.2 / 255.255.255.0, Default Gateway 203.0.113.1, DNS 1 198.51.100.10.\n"
          "• Network Setup → Router IP 192.168.0.1/24. DHCP Server: Enabled, Start IP 192.168.0.100, Maximum Users 50, Static DNS 1 198.51.100.10 → Save Settings.\n"
          "• Wireless → Basic Wireless Settings: Network Mode Mixed, SSID HOME-NET, Radio Band Auto, Standard Channel 6, SSID Broadcast Enabled → Save Settings.\n"
          "• Wireless → Wireless Security: WPA2 Personal, AES, Passphrase H0me-Net#2026 (ən azı 8 simvol; real həyatda 12+) → Save Settings.\n"
          "• Administration → Management: Router Password-u default admin-dən dəyişin → Save.",
          note="WRT300N-də default LAN IP 192.168.0.1, default GUI girişi admin/admin-dir. Laptop-a simsiz kart: Physical → power off → PT-LAPTOP-NM-1CFE-ni çıxarın → WPC300N-i taxın → power on. PC-PT üçün analoji modul WMP300N-dir. Cihaz yanılı halda modul dəyişmək olmur.", kind="pt"),
        S("8d–8e. Client-lər və wired AP",
          "• Laptop: Desktop → PC Wireless → Connect → Refresh → HOME-NET → Connect → WPA2-Personal, parol → Connect. (Alternativ: Config → Wireless0 → SSID, WPA2-PSK, PSK Pass Phrase, AES.) Sonra IP Configuration → DHCP.\n"
          "• Smartphone: Config → Wireless0 → SSID HOME-NET, WPA2-PSK, parol; IP Configuration → DHCP.\n"
          "• Qoşulma uğurlu olanda client ilə router arasında dalğalı xətt görünür.\n"
          "• (İstəyə görə) AccessPoint-PT-ni WRT300N Ethernet 1-ə Straight-Through ilə qoşun; Port 1: SSID HOME-NET-2, WPA2-PSK, AES. Bu AP-yə qoşulanlar da WRT300N-in DHCP-sindən 192.168.0.x alır — AP L2 körpüdür."),
        S("9–10. Yoxlama və NAT-ı görmək",
          "Web Browser: http://www.internet.lab → səhifə açılmalıdır.\n"
          "Simulation Mode (filter ICMP): Laptop-dan ping 198.51.100.10. ICMP zərfi WRT300N-ə gələndə Inbound PDU Source IP = 192.168.0.10x; WRT300N-dən çıxanda Outbound PDU Source IP = 203.0.113.2. Server cavabı 203.0.113.2-yə göndərir; WRT geri tərcümə edir.\n"
          "Başlanğıcda client-lər Wi-Fi-a qoşula bilmir (SSID/parol yoxdur), ISP-R private şəbəkəni tanımır; yekunda client-lər WPA2 ilə qoşulur, DHCP-dən IP alır və NAT sayəsində internet serverinə çatır.",
          code="ipconfig /all            → IP 192.168.0.10x, GW 192.168.0.1, DNS 198.51.100.10\nping 192.168.0.1         → Wi-Fi + LAN gateway\nping 203.0.113.1         → NAT-dan sonra provayder routeri\n"
               "ping 198.51.100.10       → \"internet\" serveri (TTL=126)\nnslookup www.internet.lab\ntracert 198.51.100.10    → 192.168.0.1 → 203.0.113.1 → 198.51.100.10"),
        S("PDU-da nəyə baxmalı? (WRT300N, ICMP)",
          "ISP-R heç vaxt 192.168.0.x görmür.",
          table=[["Sahə", "Inbound → Outbound"], ["Source IP", "192.168.0.100 (private) → 203.0.113.2 (public)"], ["Destination IP", "198.51.100.10 — dəyişmir"],
                 ["Source MAC", "Laptop-un simsiz MAC-ı → WRT300N Internet portunun MAC-ı"], ["Destination MAC", "WRT300N (LAN/simsiz) → ISP-R G0/0"],
                 ["TTL", "128 → 127; checksum yenilənir"], ["Port", "ICMP-də yoxdur; TCP/UDP trafikində PAT Source Port-u da dəyişir"],
                 ["DHCP Discover (simsiz)", "0.0.0.0 → 255.255.255.255, UDP 68 → 67"], ["WPA2 / EAPOL", "PT-də göstərilmir — bu modulun capture-ına baxın"]]),
    ],
    [
        Q("q1", "ISP-R-də 192.168.0.0/24 üçün marşrut niyə yazılmır?", ["Unudulub", "Real provayder private şəbəkəni tanımır — NAT bu problemi həll edir", "PT buna icazə vermir", "DHCP özü yazır"], 1,
          "Private ünvanlar internetdə marşrutlaşdırılmır; ISP yalnız 203.0.113.2-ni görür."),
        Q("q2", "Laptop-dan ping 198.51.100.10 cavabında TTL=126 görünür. Niyə 128 deyil?", ["Server Linux-dur", "Paket iki routerdən (WRT300N və ISP-R) keçib", "NAT TTL-i 2 azaldır", "Wi-Fi TTL azaldır"], 1,
          "Windows server TTL 128 ilə göndərir, hər router 1 azaldır: 128 − 2 = 126."),
        Q("q3", "Laptop-a Wi-Fi modulu taxmaq üçün ilk addım nədir?", ["Modulu birbaşa sürükləmək", "Cihazın gücünü söndürmək", "SSID yazmaq", "IP-ni statik etmək"], 1, "PT cihaz yanılı halda modul dəyişməyə icazə vermir."),
    ],
    [PT("t6-lab", "Laboratoriya 6-nı tam qur və NAT-ı sübut et", "ok", [
        ("do", "Cihazları qoyun və kabelləri cədvəl üzrə çəkin; Laptop-a WPC300N taxın."),
        ("cmd", "ISP-R: interfeyslər 203.0.113.1/24 və 198.51.100.1/24, no shutdown, show ip interface brief"),
        ("do", "Server: IP, DNS (www.internet.lab → 198.51.100.10), HTTP On."),
        ("do", "WRT300N GUI: Internet Setup Static 203.0.113.2/GW 203.0.113.1; LAN 192.168.0.1, DHCP; SSID HOME-NET, kanal 6; WPA2 Personal + AES; admin parolu → hər səhifədə Save Settings."),
        ("do", "Laptop və Smartphone-u WPA2 ilə qoşun, IP Configuration → DHCP."),
        ("cmd", "Laptop > Command Prompt: ipconfig /all, ping 198.51.100.10, nslookup www.internet.lab, tracert 198.51.100.10"),
        ("sim", "Simulation → ICMP → ping 198.51.100.10 → WRT300N-də zərfə klik → In/Out Layers Layer 3."),
        ("check", "Outbound Source IP 203.0.113.2-dir; brauzerdə http://www.internet.lab açılır."),
    ], "Laptop və Smartphone HOME-NET-ə WPA2-AES ilə qoşulur, 192.168.0.100+ alır, ping 198.51.100.10 və http://www.internet.lab işləyir; Simulation-da Source IP-nin WRT300N-də 203.0.113.2-yə dəyişdiyi görünür.")],
)

TROUBLE = L(
    "troubleshooting", "Troubleshooting, Break/Fix və Incident",
    "Wi-Fi \"qoşulmur\" şikayətlərinin çoxu parametr uyğunsuzluğudur (SSID, rejim, şifrələmə, parol). \"Wi-Fi var, internet yoxdur\" isə LAN ✅ / WAN ❌ deməkdir.",
    [
        S("Problem 1: Laptop Wi-Fi-ı görmür / qoşula bilmir",
          "Səbəblər: laptopda simsiz modul (WPC300N) yoxdur; SSID səhv yazılıb (böyük-kiçik hərf); təhlükəsizlik rejimi/şifrələmə uyğun deyil (WPA2-PSK vs WEP, AES vs TKIP); parol səhvdir; WRT300N-də Save Settings basılmayıb.\n"
          "Yoxlama: Laptop → Physical (modul); Config → Wireless0 (SSID, Authentication, Encryption); WRT300N GUI → Wireless Security.\n"
          "Həll və test: parametrləri eyniləşdirin, Save Settings; simsiz xətt görünür, ipconfig 192.168.0.x göstərir."),
        S("Problem 2: Wi-Fi qoşulub, internet serverinə ping keçmir",
          "Simptom: ping 192.168.0.1 işləyir, ping 198.51.100.10 — \"Request timed out\".\n"
          "Səbəblər: WRT300N WAN parametrləri (Static IP/gateway) səhvdir və ya Save edilməyib; WAN kabeli qırmızıdır; ISP-R interfeysi shutdown; serverin gateway-i yazılmayıb.\n"
          "Yoxlama: tracert 198.51.100.10 — harada dayanır? WRT GUI → Status; ISP-R show ip interface brief; Server IP Configuration.\n"
          "Həll və test: WAN IP/GW-ni düzəldin və Save; no shutdown; serverə gateway 198.51.100.1 → tracert 3 hop göstərir."),
        S("Problem 3: Wi-Fi zəif və yavaşdır (real ev)",
          "Səbəblər: divarlar/məsafə (5 GHz qısa məsafəlidir), qonşularla eyni 2.4 GHz kanal, repeater-in sürəti yarıya salması, köhnə 802.11g client.\n"
          "Yoxlama: Wi-Fi analizator ilə RSSI (dBm) və kanal yükü; netsh wlan show interfaces.\n"
          "Həll: 1/6/11-dən ən boş kanal; AP-ni mərkəzi və hündür yerə; repeater əvəzinə kabelli AP və ya Ethernet backhaul-lu mesh; köhnə standartları söndürmək. Hədəf: −67 dBm-dən güclü."),
        S("Mini Break/Fix #6: \"Wi-Fi görünür, amma qoşulmur\"",
          "Smartphone internetdədir. Laptop Config → Wireless0: SSID HOME-NET, WPA2-PSK, parol H0me-Net#2026, Encryption TKIP, DHCP. Laptopda dalğalı xətt yaranmır; ipconfig → 169.254.x.x.\n"
          "Araşdırma: 1) Smartphone işləyirsə — router, DHCP və internet tərəfi qaydasındadır, problem laptopdadır. 2) İki tərəfdə eyni olmalı olan bütün parametrləri sadalayın. 3) WRT300N Wireless Security ilə Laptop Wireless0-ı sahə-sahə müqayisə edin.\n"
          "İpucları: APIPA → DHCP uğursuz → Layer 2 (Wi-Fi) qoşulması yoxdur. SSID, rejim, parol eynidir — daha bir təhlükəsizlik parametri var.",
          code="ipconfig /all       → 169.254.x.x — DHCP cavab almayıb\nipconfig /renew     → Wi-Fi qoşulandan sonra yeni IP\nping 192.168.0.1    → gateway testi",
          note="Bu tapşırığın cavabını modulun laboratoriyasında özünüz təyin edəcəksiniz.", kind="pt"),
        S("Emergency Incident #6: \"Bütün cihazlar Wi-Fi-a qoşulur, amma internet yoxdur\"",
          "Provayder modemi dəyişdikdən sonra WRT300N-ə qoşulan laptop və telefonlar \"Connected, no internet\" göstərir. Lokal printerə çap işləyir.\n"
          "Ardıcıllıq: client IP → router LAN → router WAN IP/GW/DNS → NAT → provayder. Lokal printer eyni LAN-da olduğu üçün WAN gateway-ə ehtiyacı yoxdur — ona görə çap işləyir.",
          code="   IPv4 Address. . . : 192.168.0.101\n   Default Gateway . : 192.168.0.1\nC:\\>ping 192.168.0.1\nReply from 192.168.0.1: bytes=32 time=6ms TTL=255\nC:\\>ping 203.0.113.1\nRequest timed out.",
          note="WRT300N Internet Setup cədvəli və diaqnoz sualı modulun laboratoriyasındadır.", kind="tip"),
    ],
    [
        Q("q1", "Smartphone işləyir, laptop qoşulmur. Bu nə deməkdir?", ["Router sınıb", "Router/DHCP/internet tərəfi qaydasındadır — problem laptopun parametrlərindədir", "Provayder problemi", "DNS problemi"], 1,
          "İşləyən client müqayisə üçün etalondur."),
        Q("q2", "\"Wi-Fi var, internet yoxdur\" şikayətində lokal printerə çapın işləməsi nəyi göstərir?", ["Printer Wi-Fi istifadə etmir", "LAN sağlamdır — problem WAN tərəfindədir", "Printer statik IP-dədir", "DNS işləyir"], 1, "Printer eyni LAN-dadır, WAN gateway-ə ehtiyacı yoxdur."),
        Q("q3", "SSID-də \"Home-Net\" və \"HOME-NET\" eyni şəbəkədirmi?", ["Bəli", "Xeyr — SSID böyük-kiçik hərfə həssasdır", "Yalnız 5 GHz-də fərqlidir", "Yalnız WPA3-də fərqlidir"], 1, "SSID registrə həssasdır."),
    ],
    [PT("t6-fix", "Break/Fix: TKIP ilə konfiqurasiya olunmuş laptop", "ok", [
        ("do", "WRT300N-i Laboratoriya 6 kimi qurun (WPA2 Personal + AES). Smartphone-u düzgün qoşun."),
        ("do", "Laptop → Config → Wireless0: SSID HOME-NET, WPA2-PSK, H0me-Net#2026, Encryption TKIP, IP DHCP."),
        ("look", "Dalğalı xətt yaranmır; ipconfig → 169.254.x.x."),
        ("do", "Router və laptopun təhlükəsizlik parametrlərini sahə-sahə müqayisə edib uyğunsuzluğu düzəldin."),
        ("cmd", "Laptop > Command Prompt: ipconfig /renew, ping 198.51.100.10"),
    ], "Laptop ilə WRT300N arasında dalğalı xətt yaranır, ipconfig → 192.168.0.10x, ping 198.51.100.10 uğurlu.")],
)

ENTERPRISE = L(
    "real-life", "Real həyat: ev, kafe, universitet və korporativ Wi-Fi",
    "Korporativ Wi-Fi-da yüzlərlə lightweight AP mərkəzi WLC ilə idarə olunur, WPA2/WPA3-Enterprise (802.1X/RADIUS) istifadə edilir, SSID-lər VLAN-lara bağlanır, qonaqlar izolyasiya olunur.",
    [
        S("Harada necə işləyir?",
          "• Evdə: provayderin GPON ONT-router-i; WAN-da public IP (bəzən CGNAT, 100.64.0.0/10), LAN-da 192.168.x.x; çoxmərtəbəli evlərdə mesh.\n"
          "• Universitet/ofis: lightweight AP-lər + WLC (Wireless LAN Controller) və ya bulud idarəetməsi; WPA2/WPA3-Enterprise — hər istifadəçi öz login-i ilə (məs. eduroam). Müxtəlif SSID-lər müxtəlif VLAN-lara bağlanır (tələbə, işçi, qonaq). Qonaq şəbəkəsində client isolation və captive portal.\n"
          "• Kafe/hava limanı: açıq və ya ümumi parollu Wi-Fi — eyni şəbəkədəki hər kəs potensial dinləyəndir; VPN tövsiyə olunur.\n"
          "• Bulud: NAT Gateway — private subnet-lərin internetə çıxışı PAT prinsipi ilə.\n"
          "• SOC: WIDS/WIPS rogue AP, evil twin, deauth flood aşkarlayır; WLC/RADIUS logları kimin hansı AP-yə qoşulduğunu göstərir; NAT logları \"bu public IP:port o vaxt hansı daxili cihaz idi?\" sualına cavab verir."),
        S("802.1X / WPA2-Enterprise necə işləyir?",
          "Üç tərəf var: Supplicant (laptop), Authenticator (AP/WLC), Authentication Server (RADIUS — məs. Microsoft NPS, FreeRADIUS).\n"
          "1) Laptop SSID-yə qoşulur; AP hələ yalnız EAP trafikini buraxır.\n"
          "2) Laptop istifadəçi adı/parol (PEAP-MSCHAPv2) və ya sertifikat (EAP-TLS) ilə RADIUS-a autentifikasiya olur.\n"
          "3) RADIUS Access-Accept qaytarır (bəzən VLAN təyinatı ilə); AP-yə bu istifadəçiyə unikal açar verilir.\n"
          "4) 4-way handshake → trafik şifrələnir.\n"
          "Üstünlük: ümumi parol yoxdur — işçi çıxanda yalnız onun hesabı bağlanır; loglarda kimin qoşulduğu adla görünür. Vacib: client RADIUS serverin sertifikatını yoxlamalıdır — yoxsa evil twin saxta RADIUS ilə parolları toplaya bilər.",
          "WPA2-Personal — hamıya eyni açar verilən bina; WPA2-Enterprise — hər kəsin öz şəxsi kartı olan, giriş jurnalı aparılan bina.",
          code="RADIUS 09:01:12 Access-Accept user=a.mammadov calling-station=3c:22:fb:aa:10:01 nas=WLC-01 ssid=CORP vlan=20\nRADIUS 09:03:40 Access-Reject user=test calling-station=00:1a:2b:3c:4d:5e reason=\"bad password\"",
          note="SOC: RADIUS loglarında eyni istifadəçinin qısa müddətdə bir-birindən uzaq binalardakı AP-lərdən qoşulması, və ya bir MAC-dan çox fərqli istifadəçi adları ilə Access-Reject seriyası (password spraying) — araşdırma səbəbidir.", kind="soc"),
        S("Qonaq şəbəkəsi düzgün necə qurulur?",
          "• Ayrıca SSID → ayrıca VLAN və subnet (məs. 10.99.0.0/24).\n• Client isolation — qonaqlar bir-birini görmür.\n"
          "• ACL/firewall: qonaq VLAN-ından daxili şəbəkələrə (10.0.0.0/8, 192.168.0.0/16) giriş qadağan, yalnız internet.\n• Bant limiti, captive portal və şərtlər.\n"
          "Ev routerində \"Guest network\" funksiyası çox vaxt bunu sadə formada edir. İki AP-ni sadəcə fərqli SSID ilə eyni LAN-a qoşmaq qonaq şəbəkəsi deyil — qonaqlar daxili cihazlara çata bilər (həll — VLAN, 15-ci modul).",
          note="Packet Tracer vs real: PT-də radio maneələri, divarlar, kanal yükü, RSSI, roaming, WPA3 realist simulyasiya olunmur; WRT300N köhnə model olsa da konsepsiyanı yaxşı göstərir.", kind="pt"),
    ],
    [
        Q("q1", "WPA2-Enterprise-in Personal-dan əsas üstünlüyü nədir?", ["Daha sürətlidir", "Hər istifadəçinin öz login-i var, ümumi parol yoxdur, loglarda istifadəçi görünür", "Parol lazım deyil", "Yalnız 5 GHz-də işləyir"], 1,
          "802.1X/RADIUS fərdi autentifikasiya və audit verir."),
        Q("q2", "İki AP fərqli SSID ilə (\"HOME\" və \"GUEST\") eyni LAN-a qoşulub. Qonaqlar daxili cihazlara çata bilərmi?", ["Xeyr, SSID fərqlidir", "Bəli — hər iki AP L2 körpüdür və eyni LAN/DHCP-yə bağlıdır", "Yalnız WPA3-də", "Yalnız gecə"], 1,
          "Ayrılma üçün VLAN + ACL + client isolation lazımdır."),
        Q("q3", "802.1X-də client niyə RADIUS serverin sertifikatını yoxlamalıdır?", ["Sürət üçün", "Evil twin saxta RADIUS ilə parolları toplaya bilməsin deyə", "DHCP üçün", "NAT üçün"], 1,
          "Sertifikat yoxlanmasa, istifadəçi saxta şəbəkəyə öz domen parolunu verə bilər."),
    ],
)

SECVIEW = L(
    "soc-view", "SOC baxışı: Evil Twin, Rogue AP, zəif parollar və Wi-Fi logları",
    "Eyni SSID-nin tanınmayan BSSID-dən (xüsusən Open) yayımlanması, deauth flood, MIC failure seriyası — insident əlamətləridir. \"cipher mismatch\" isə adətən konfiqurasiya səhvidir.",
    [
        S("Evil Twin (saxta əkiz Wi-Fi)",
          "Necə işləyir? Hücumçu legit şəbəkə ilə eyni SSID-li (\"Universitet-WiFi\", \"Airport_Free\") saxta AP yaradır, çox vaxt daha güclü siqnalla. Bəzən client-ləri legit AP-dən qoparmaq üçün deauthentication frame-ləri göndərir. Client-lər \"tanış\" SSID-yə — saxta AP-yə qoşulur. Hücumçu indi gateway-dir: trafiki dinləyir, DNS-i saxtalaşdırır, saxta captive portalda parolları toplayır.\n"
          "Zəiflik: client-lərin yalnız SSID adına güvənməsi; açıq və ya ümumi parollu şəbəkələr; WPA2-də qorunmayan idarəetmə frame-ləri; istifadəçilərin xəbərdarlıqlara diqqətsizliyi.\n"
          "Əlamətlər: eyni SSID-ni yayımlayan tanınmayan BSSID, fərqli kanal və ya təhlükəsizlik rejimi (legit WPA2-Enterprise, saxta Open); qəfil deauth axını; istifadəçilərdə qeyri-adi captive portal, sertifikat xəbərdarlığı, fərqli IP aralığı/gateway.\n"
          "Müdafiə: WPA2/WPA3-Enterprise + server sertifikatı yoxlaması, WPA3 + 802.11w (PMF), WIPS, açıq şəbəkələrdə avtomatik qoşulmanı söndürmək, VPN, HTTPS/HSTS.\n"
          "IR: WIDS-də saxta BSSID, kanal və siqnal gücü → fiziki yer təxmini; hansı client-lər ona qoşulub (WLC/endpoint logları); həmin istifadəçilərin parollarını sıfırlamaq, sessiyaları ləğv etmək; cihazı tapmaq. WIPS containment yalnız hüquqi icazə çərçivəsində.",
          "Evil twin bankın qarşısında eyni lövhə ilə açılmış saxta \"filial\"dır: içəri girənlərin hamısı pullarını ona verir."),
        S("Rogue Access Point (icazəsiz AP)",
          "Necə işləyir? İşçi rahatlıq üçün ofis rozetkasına öz ucuz Wi-Fi routerini qoşur (çox vaxt zəif parol və ya açıq). Bu, korporativ LAN-a firewall-dan və 802.1X-dən yan keçən arxa qapıdır: binanın kənarındakı şəxs ona qoşulub daxili şəbəkəyə girə bilər. Qəsdli variantda hücumçu gizli cihaz yerləşdirir.\n"
          "Əlamətlər: WIDS-də tanınmayan SSID/BSSID ofis daxilində; switch portunda bir neçə MAC (AP arxasındakı client-lər); DHCP-də istehsalçısı TP-Link/Netgear kimi görünən gözlənilməz cihaz; rogue DHCP (cihaz router rejimindədirsə).\n"
          "SOC: WIPS (\"rogue AP on wire\" — simsiz MAC-ların kabelli şəbəkədə də görünməsi), switch MAC table + port-security, DHCP logları (OUI analizi), NAC/802.1X logları.\n"
          "IR: show mac address-table ilə portu tapın → portu bağlayın, cihazı götürün → AP vasitəsilə kimlərin qoşulduğunu DHCP/firewall loglarından araşdırın → Port Security/802.1X tətbiq edin."),
        S("Zəif Wi-Fi parolları, WPS və WEP",
          "WPA2-Personal-da hücumçu 4-way handshake-i (və ya PMKID-i) havadan qeydə alır, sonra oflayn lüğət/brute-force ilə parolu yoxlayır — AP-yə heç bir cəhd göndərmədən. \"12345678\", telefon nömrəsi kimi parollar tez tapılır. WPS PIN (8 rəqəm, iki hissədə yoxlanır) brute-force-a həssasdır. WEP parolun gücündən asılı olmayaraq sındırılır.\n"
          "Şəbəkədə görünənlər: oflayn hücum görünmür; görünə bilənlər — qəfil deauth frame-ləri (handshake almaq üçün), WPS cəhdləri, sonradan tanınmayan cihazların qoşulması.\n"
          "Müdafiə: WPA3-SAE və ya WPA2 + 12–16+ simvollu passphrase, WPS Off, WEP/TKIP qadağan, parolu dövri dəyişmək (çıxan işçilər də bilir), şirkətlərdə Enterprise, qonaqlara ayrıca izolyasiyalı SSID.\n"
          "IR: qoşulmuş client-ləri legit siyahı ilə müqayisə, naməlumları bloklamaq, Wi-Fi parolunu dərhal dəyişmək, naməlum cihazların fəaliyyətini DHCP/DNS/firewall loglarından araşdırmaq."),
        S("SOC-da Wi-Fi logları: normal və şübhəli",
          "Wi-Fi hadisələri SOC-a WLC/AP logları, RADIUS logları, WIDS/WIPS alertləri və DHCP logları vasitəsilə çatır. Ev routerlərində log imkanları çox məhduddur.",
          table=[["", "Normal", "Şübhəli və ya xətalı"], ["Qoşulma cəhdləri", "Ara-sıra uğursuz cəhd (səhv parol)", "Bir MAC-dan dəqiqədə onlarla uğursuz handshake (parol təxmini)"],
                 ["Deauthentication", "Nadir (client çıxır)", "Bütün client-lərə kütləvi deauth (evil twin hazırlığı)"],
                 ["SSID/BSSID", "Yalnız tanış BSSID-lər", "Eyni SSID-ni yayımlayan tanınmayan BSSID"],
                 ["DHCP", "Tanış cihazlar", "Tanınmayan hostname-lər, gecə qoşulmaları"],
                 ["Parametr uyğunsuzluğu", "—", "Bir cihazın davamlı \"cipher mismatch\" — köhnə cihaz və ya səhv profil (konfiqurasiya)"]],
          code="2026-12-10 18:02:11 AP-LOBBY-01 client 00:01:64:00:06:01 SSID=HOME-NET auth=WPA2-PSK cipher=TKIP result=FAIL reason=\"cipher mismatch (AP: CCMP only)\"\n"
               "2026-12-10 22:47:03 AP-LOBBY-01 client 3c:22:fb:aa:10:01 SSID=HOME-NET 4-way-handshake FAIL (MIC failure) count=37 window=60s\n"
               "2026-12-10 22:49:30 WIDS ALERT: Deauthentication flood detected on channel 6 target=ff:ff:ff:ff:ff:ff frames=1200\n"
               "2026-12-10 22:49:41 WIDS ALERT: Rogue AP impersonation SSID=HOME-NET BSSID=00:d0:ba:66:66:66 security=OPEN channel=6",
          note="Nümunə log tədris üçün hazırlanıb. AP-lərin BSSID siyahısını əvvəlcədən bilmək (inventar) evil twin-i tez tanımağın açarıdır: eyni SSID-nin iki fərqli BSSID-dən, fərqli təhlükəsizlik rejimi ilə yayımlanması — insidentdir.", kind="soc"),
        S("Yanlış konfiqurasiya, yoxsa insident?",
          "SOC analitikinin ilk yoxlaması:\n1) Uğursuz cəhdlər bir cihazdan, sabit səbəblədir (cipher mismatch) → konfiqurasiya/köhnə cihaz.\n"
          "2) Fərqli səbəb (MIC failure), çoxlu cəhd, qeyri-adi vaxt → parol hücumu şübhəsi.\n3) Deauth + yeni BSSID → evil twin: hansı client-lər yeni BSSID-ə qoşulub? Onların hesablarını yoxlayın.\n"
          "4) Fiziki yer: hansı AP hadisəni görüb, siqnal gücü nədir?",
          table=[["Yanlış konfiqurasiya", "Təhlükəsizlik insidenti"], ["\"cipher mismatch\", \"unsupported auth\" — bir neçə köhnə cihaz", "\"MIC failure\" seriyası, tanınmayan MAC-lar"],
                 ["İstifadəçi \"qoşula bilmirəm\" deyir", "İstifadəçilər qəfil qopub-qoşulur, sonra saxta portal görür"], ["Profil düzəldiləndə problem yox olur", "Müxtəlif yer və vaxtlarda təkrarlanır"]]),
    ],
    [
        Q("q1", "WIDS: deauth flood, ardınca eyni SSID ilə Open rejimdə yeni BSSID. Bu nədir?", ["Router yenilənməsi", "Evil twin hücumu", "Kanal dəyişikliyi", "DHCP problemi"], 1, "Klassik evil twin ssenarisi: client-ləri qoparıb saxta açıq AP-yə çəkmək."),
        Q("q2", "Bir köhnə printer saatlarla \"cipher mismatch\" ilə qoşula bilmir. Ən ehtimal olunan izah?", ["Parol hücumu", "Konfiqurasiya/köhnə cihaz — TKIP dəstəkləyir, AP yalnız CCMP", "Evil twin", "Rogue DHCP"], 1, "Bir cihaz, sabit səbəb — konfiqurasiya."),
        Q("q3", "Rogue AP-nin qoşulduğu switch portunu necə tapırsınız?", ["ping", "show mac address-table (AP və client MAC-larına görə)", "nslookup", "tracert"], 1, "MAC cədvəli MAC → port uyğunluğunu göstərir."),
        Q("q4", "WPA2-PSK parolunun oflayn sındırılması şəbəkədə necə görünür?", ["Çoxlu uğursuz login", "Praktik olaraq görünmür; yalnız handshake almaq üçün deauth görünə bilər", "DNS sorğuları", "ARP flood"], 1,
          "Oflayn hücum AP-yə cəhd göndərmir."),
    ],
)

LESSONS = (DEVICES, WIFI, BANDS, SECURITY, HOME_DHCP, NAT, PORTFWD, EXTEND, JOIN, LAB6, TROUBLE, ENTERPRISE, SECVIEW)

FAQ = (
    ("Access Point kabelsiz necə işləyir? Onun özü də internetə Wi-Fi ilə qoşulur?", "AP client-lərlə radio ilə danışır, amma özü əsas şəbəkəyə adətən Ethernet kabel ilə (wired uplink) qoşulur. AP 802.11 frame-lərini 802.3 (Ethernet) formatına çevirib switch-ə ötürür — Layer 2 körpü. Repeater/extender/mesh-də uplink simsiz ola bilər, bu da sürəti azaldır."),
    ("Modem ilə router arasındakı fərq nədir?", "Modem provayderin xətt siqnalını Ethernet-ə çevirir — sizə \"internet xətti\" verir, amma şəbəkə qurmur. Router ev şəbəkəsini yaradır (DHCP, NAT, gateway) və onu modem vasitəsilə internetə bağlayır. Çox vaxt hər ikisi bir qutudadır."),
    ("Wi-Fi-a qoşuluram, amma internet yoxdur (\"Connected, no internet\"). Səbəb nə ola bilər?", "Wi-Fi (L2) qoşulması uğurludur, problem yuxarı layer-lərdədir: IP 169.254.x.x (DHCP), gateway-ə ping keçmir, routerin WAN tərəfi provayderdən IP almayıb, DNS işləmir. Ardıcıllıq: ipconfig → ping gateway → ping internet IP → nslookup."),
    ("SSID-ni gizlətmək təhlükəsizliyi artırırmı?", "Praktiki olaraq yox. Client-lər SSID-ni Probe Request-lərdə açıq göndərir və istənilən Wi-Fi analizatoru onu görür. Gizli şəbəkəyə qoşulmağa çalışan telefon hər yerdə həmin adı \"qışqırır\" — bu, evil twin üçün əlverişlidir. Əsl qoruma — güclü WPA2/WPA3."),
    ("Niyə 2.4 GHz-də yalnız 1, 6, 11 kanallarını tövsiyə edirlər?", "Kanallar 5 MHz aralıqdadır, hər kanal ~20 MHz genişlikdədir — qonşu kanallar üst-üstə düşür. 1, 6 və 11 bir-birinə toxunmayan yeganə üçlükdür."),
    ("NAT varsa, firewall lazımdırmı?", "Bəli. NAT xaricdən başlanan bağlantıları \"təsadüfən\" bloklayır, amma daxildən çıxan zərərli trafiki, port forwarding ilə açılmış xidmətləri, UPnP ilə avtomatik açılan portları və IPv6 trafikini (NAT-sız) qorumur."),
    ("Repeater ilə mesh arasında nə fərq var?", "Repeater sadəcə siqnalı təkrarlayır (çox vaxt sürət yarıya düşür, ayrıca idarə olunur). Mesh node-ları bir sistem kimi işləyir: bir SSID, mərkəzi idarə, ağıllı yol seçimi, çox vaxt ayrıca backhaul radiosu."),
    ("Evdən kameraya xaricdən baxmaq üçün port forwarding etmək olarmı?", "Texniki olaraq bəli, amma həmin port bütün internetə açılır və avtomatik skanerlər onu tez tapır. Daha təhlükəsiz: evə VPN ilə qoşulmaq və ya istehsalçının bulud xidməti (güclü parol + MFA ilə). Port açırsınızsa, default parolu dəyişin və firmware-i yeniləyin."),
    ("Ən çox edilən səhvlər hansılardır?", "PT-də laptopa simsiz modul taxmadan qoşulmağa çalışmaq və ya modulu cihaz yanılı ikən dəyişmək; WRT300N-də Save Settings basmamaq; SSID-də hərf registri; \"SSID gizlidir — təhlükəsizdir\" düşüncəsi; WEP və ya qısa WPA2 parolu; AP-ni router ilə qarışdırmaq; admin parolunu default saxlamaq."),
)

AP, LAPTOP, ROGUE, BC = "00:d0:ba:11:22:01", "3c:22:fb:aa:10:01", "00:d0:ba:66:66:66", "ff:ff:ff:ff:ff:ff"
CAPTURE = (
    P(1, "0.000", AP, BC, "802.11", 228, "Beacon frame, SSID=HOME-NET, Chan 6",
      ("802.11", ("Type: Management / Beacon", f"Source: {AP}", f"BSSID: {AP}", f"Destination: {BC}")),
      ("Wireless Management", ("SSID: HOME-NET", "DS Parameter: Current Channel 6", "RSN: Pairwise Cipher Suite CCMP (AES)", "RSN: Auth Key Management PSK", "Beacon Interval: 0.1024 s"))),
    P(2, "0.212", LAPTOP, BC, "802.11", 96, "Probe Request, SSID=HOME-NET",
      ("802.11", ("Type: Management / Probe Request", f"Source: {LAPTOP}", f"Destination: {BC}")), ("Wireless Management", ("SSID: HOME-NET",))),
    P(3, "0.213", AP, LAPTOP, "802.11", 220, "Probe Response, SSID=HOME-NET",
      ("802.11", ("Type: Management / Probe Response", f"Source: {AP}", f"Destination: {LAPTOP}")), ("Wireless Management", ("SSID: HOME-NET", "RSN: Pairwise Cipher Suite CCMP (AES)"))),
    P(4, "0.230", LAPTOP, AP, "802.11", 30, "Authentication, SEQ=1 (Open System)",
      ("802.11", ("Type: Management / Authentication", f"Source: {LAPTOP}", f"Destination: {AP}", "Authentication Algorithm: Open System (0)"))),
    P(5, "0.231", AP, LAPTOP, "802.11", 30, "Authentication, SEQ=2, Status=Successful",
      ("802.11", ("Type: Management / Authentication", f"Source: {AP}", f"Destination: {LAPTOP}", "Status code: Successful (0)"))),
    P(6, "0.236", LAPTOP, AP, "802.11", 160, "Association Request, SSID=HOME-NET",
      ("802.11", ("Type: Management / Association Request", f"Source: {LAPTOP}", f"Destination: {AP}")), ("Wireless Management", ("SSID: HOME-NET", "RSN: Pairwise Cipher Suite CCMP (AES)"))),
    P(7, "0.238", AP, LAPTOP, "802.11", 140, "Association Response, Status=Successful, AID=1",
      ("802.11", ("Type: Management / Association Response", f"Source: {AP}", f"Destination: {LAPTOP}", "Status code: Successful (0)", "Association ID: 1"))),
    P(8, "0.240", AP, LAPTOP, "EAPOL", 133, "Key (Message 1 of 4)",
      ("802.11", (f"Source: {AP}", f"Destination: {LAPTOP}")), ("EAPOL", ("Key Information: Message 1 of 4", "Key Descriptor Version: AES-CCMP (2)", "WPA Key Nonce (ANonce): 6c1f0e2a9b…", "WPA Key MIC: 000000… (yoxdur)"))),
    P(9, "0.243", LAPTOP, AP, "EAPOL", 155, "Key (Message 2 of 4)",
      ("802.11", (f"Source: {LAPTOP}", f"Destination: {AP}")), ("EAPOL", ("Key Information: Message 2 of 4", "WPA Key Nonce (SNonce): 91d47be05c…", "WPA Key MIC: 4a7e19c2f0…", "Passphrase: (göndərilmir)"))),
    P(10, "0.246", AP, LAPTOP, "EAPOL", 189, "Key (Message 3 of 4)",
      ("802.11", (f"Source: {AP}", f"Destination: {LAPTOP}")), ("EAPOL", ("Key Information: Message 3 of 4, Install, Secure", "WPA Key MIC: b03c5d71e8…", "WPA Key Data: (şifrəli GTK)"))),
    P(11, "0.248", LAPTOP, AP, "EAPOL", 133, "Key (Message 4 of 4)",
      ("802.11", (f"Source: {LAPTOP}", f"Destination: {AP}")), ("EAPOL", ("Key Information: Message 4 of 4, Secure", "WPA Key MIC: 7f22a0be91…"))),
    P(12, "0.301", "0.0.0.0", "255.255.255.255", "DHCP", 342, "DHCP Discover - Transaction ID 0x5e11",
      ("802.11", ("Protected: Yes (CCMP)", f"Source: {LAPTOP}")), ("UDP", ("Source port: 68", "Destination port: 67")), ("DHCP", ("Message type: Discover", "Transaction ID: 0x5e11", "Host Name: LAPTOP-HOME"))),
    P(13, "0.305", "192.168.0.1", "192.168.0.100", "DHCP", 342, "DHCP ACK - Transaction ID 0x5e11",
      ("UDP", ("Source port: 67", "Destination port: 68")), ("DHCP", ("Message type: ACK", "Your IP: 192.168.0.100", "Router: 192.168.0.1", "DNS: 198.51.100.10", "Lease time: 86400 s"))),
    P(14, "812.004", AP, BC, "802.11", 26, "Deauthentication, Reason=7 (x1200 / 10 s)",
      ("802.11", ("Type: Management / Deauthentication", f"Source: {AP} (saxtalaşdırılmış ola bilər)", f"Destination: {BC}", "Reason code: Class 3 frame received from nonassociated STA (7)", "Bu frame 10 saniyədə 1200 dəfə təkrarlanır"))),
    P(15, "812.410", ROGUE, BC, "802.11", 180, "Beacon frame, SSID=HOME-NET, Chan 6",
      ("802.11", ("Type: Management / Beacon", f"Source: {ROGUE}", f"BSSID: {ROGUE}", f"Destination: {BC}")),
      ("Wireless Management", ("SSID: HOME-NET", "DS Parameter: Current Channel 6", "RSN: (yoxdur) — Open, şifrələmə yoxdur"))),
)

LAB = (
    T("h1", "capture", "Beacon (paket 1) hansı SSID-ni yayımlayır?", "Paket 1 → Wireless Management → SSID: HOME-NET.", accept=("home-net",), hint="Filtr: wlan — paket 1"),
    T("h2", "capture", "Legit AP-nin BSSID-si nədir?", "Beacon-da BSSID = AP radiosunun MAC-ı: 00:d0:ba:11:22:01.", accept=("00:d0:ba:11:22:01",), hint="Paket 1 → 802.11 → BSSID"),
    T("h3", "capture", "HOME-NET hansı şifrələmədən istifadə edir?", "RSN: Pairwise Cipher CCMP (AES), AKM PSK — WPA2-Personal.",
      options=("WEP (RC4)", "TKIP", "CCMP (AES) — WPA2-Personal", "Open"), correct=2, hint="Paket 1 → Wireless Management → RSN"),
    T("h4", "capture", "WPA2 handshake neçə EAPOL mesajından ibarətdir?", "Paket 8–11: Message 1 of 4 … 4 of 4.", accept=("4",), hint="Filtr: eapol"),
    T("h5", "capture", "EAPOL Message 2-də (paket 9) Wi-Fi parolu görünürmü?", "Xeyr — yalnız SNonce və MIC gedir; parol heç vaxt göndərilmir, açarlar hər iki tərəfdə hesablanır.",
      options=("Bəli, açıq mətnlə", "Bəli, base64 ilə", "Xeyr — yalnız nonce və MIC gedir", "Yalnız WPA3-də görünür"), correct=2, hint="Paket 9 → EAPOL"),
    T("h6", "capture", "Paket 15-də eyni SSID-ni yayımlayan ikinci AP-nin BSSID-si nədir?", "00:d0:ba:66:66:66 — legit inventarda yoxdur, Open rejimdədir və deauth flood-dan dərhal sonra peyda olub: evil twin.",
      accept=("00:d0:ba:66:66:66",), hint="Paket 14–15"),
    T("h7", "evidence", "Bu NAT cədvəlinə görə 203.0.113.10 serveri 192.168.10.31-in bağlantısını hansı ünvan:port kimi görür?",
      "Inside local 192.168.10.31:51877 → Inside global 198.51.100.7:61002. Server yalnız public IP və tərcümə olunmuş portu görür.", accept=("198.51.100.7:61002",),
      evidence="Router# show ip nat translations\nPro  Inside local          Inside global          Outside global\ntcp  192.168.10.25:50123   198.51.100.7:61001     203.0.113.10:443\n"
               "tcp  192.168.10.31:51877   198.51.100.7:61002     203.0.113.10:443"),
    T("h8", "terminal", "tracert 203.0.113.10 — ofisdən çıxandan sonra ilk hop (provayderin gateway-i) hansı IP-dir?", "Hop 1 — R1 (192.168.10.1), hop 2 — provayder (198.51.100.1).",
      accept=("198.51.100.1",), hint="Terminalda: tracert 203.0.113.10"),
    T("h9", "evidence", "\"Wi-Fi qoşuludur, internet yoxdur.\" Problem harada axtarılmalıdır?",
      "Gateway cavab verir (Wi-Fi və LAN sağlamdır), internet yoxdur və WAN \"Disconnected\"-dir: problem router-provayder əlaqəsindədir.",
      options=("Kompüterin Wi-Fi kartında", "Router-in WAN tərəfində / provayderdə", "DNS keşində", "Brauzerdə"), correct=1,
      evidence="C:\\> ping 192.168.10.1   → Reply from 192.168.10.1: TTL=255\nC:\\> ping 203.0.113.10  → Request timed out.\nRouter status: WAN — Disconnected (PPPoE authentication failed)"),
    T("h10", "evidence", "Router-in hansı ayarı ilk növbədə düzəldilməlidir?", "Defolt admin parolu ilə router-i istənilən şəxs idarə edə bilər; WPS PIN hücumuna açıqdır. Əvvəl bunlar düzəldilir.",
      options=("SSID adı", "Wi-Fi kanalı", "Defolt admin parolu (admin/admin) və WPS", "DHCP lease vaxtı"), correct=2,
      evidence="Router audit:\n  Admin login: admin / admin (factory default)\n  WPS: Enabled\n  Wi-Fi security: WPA2-PSK (AES)\n  Remote management: Off"),
    T("h11", "evidence", "Break/Fix #6: laptopda Encryption Type nəyə dəyişdirilməlidir?",
      "Router WPA2 + AES (CCMP), laptop isə TKIP istifadə edir — ortaq şifrələmədə razılaşa bilmirlər, L2 əlaqə yoxdur, DHCP işləmir → APIPA. Laptopda AES seçilməlidir.",
      accept=("aes", "aes-ccmp", "ccmp"),
      evidence="WRT300N → Wireless Security:  Security Mode WPA2 Personal | Encryption AES | Passphrase H0me-Net#2026\n"
               "Laptop → Config → Wireless0:   SSID HOME-NET | WPA2-PSK | H0me-Net#2026 | Encryption TKIP\n"
               "Smartphone: qoşuludur, 192.168.0.102\nLaptop: ipconfig → 169.254.81.23"),
    T("h12", "evidence", "Incident #6: WRT300N-in WAN tərəfində hansı Default Gateway yazılmalıdır?",
      "LAN tərəfi işləyir; routerin WAN Default Gateway sahəsi boşdur — internet istiqamətli paketləri hara göndərəcəyini bilmir. Provayderin ünvanı 203.0.113.1 yazılıb Save edilməlidir.",
      accept=("203.0.113.1",),
      evidence="Laptop0: IPv4 192.168.0.101, Default Gateway 192.168.0.1\nping 192.168.0.1 → Reply TTL=255\nping 203.0.113.1 → Request timed out.\nLokal printerə çap işləyir.\n\n"
               "WRT300N → Setup → Internet Setup:\n  Connection Type   Static IP\n  Internet IP       203.0.113.2\n  Subnet Mask       255.255.255.252\n  Default Gateway   (boş)\n  DNS 1             8.8.8.8\nProvayder: \"sizin gateway 203.0.113.1-dir\""),
    T("h13", "evidence", "Bu WLC logu nəyi göstərir?", "Bir MAC-dan 60 saniyədə 37 MIC failure, gecə vaxtı — parol təxmini (online brute force) şübhəsi. Cipher mismatch-dən fərqli olaraq bu, konfiqurasiya səhvi deyil.",
      options=("Köhnə cihazın konfiqurasiya problemi", "Parol təxmini / brute force cəhdi", "Normal roaming", "DHCP pool dolub"), correct=1,
      evidence="22:47:03 AP-LOBBY-01 client 3c:22:fb:aa:10:01 SSID=HOME-NET 4-way-handshake FAIL (MIC failure) count=37 window=60s\n"
               "22:48:10 AP-LOBBY-01 client 3c:22:fb:aa:10:01 SSID=HOME-NET 4-way-handshake FAIL (MIC failure) count=41 window=60s\n"
               "Asset DB: 3c:22:fb:aa:10:01 — qeydiyyatda yoxdur"),
    T("h14", "evidence", "Ev routerində bu qaydanı gördünüz. Ən düzgün qərar?", "RDP-nin internetə açılması ən riskli konfiqurasiyalardandır; UPnP ilə də kimsə xəbərsiz port açıb. Qaydaları silmək, UPnP-ni söndürmək, uzaq iş üçün VPN.",
      options=("Saxlamaq — rahatdır", "3389 qaydasını silmək, UPnP-ni söndürmək, uzaq giriş üçün VPN istifadə etmək", "Portu 3390-a dəyişmək kifayətdir", "Wi-Fi parolunu dəyişmək"), correct=1,
      evidence="Port Forwarding:\n  WAN TCP 3389 → 192.168.0.20:3389 (RDP)   created: manual\n  WAN TCP 8443 → 192.168.0.50:443 (Camera)  created: manual\n"
               "UPnP: Enabled\n  UPnP map: WAN TCP 47115 → 192.168.0.33:47115  app=\"svc-update\"\nRouter log: 03:12–03:40 WAN 3389 — 2 214 bağlantı cəhdi 41 fərqli IP-dən"),
)

SOC = Soc(
    "Ofisdə saxta \"Corp-Guest\" Wi-Fi",
    "Səhər WIDS-dən iki alert gəlir və helpdesk-ə üç işçi \"qonaq Wi-Fi-da qəribə login səhifəsi açıldı, korporativ parolumu yazdım\" deyə zəng edir. "
    "WIDS, WLC, DHCP və proxy loglarına baxın: nə baş verib, saxta AP hansıdır, kimlər təsirlənib və ilk addımlar nədir?",
    (
        ("AP inventarı (sintetik)",
         "Corp-Guest  BSSID 00:d0:ba:11:30:01  AP-LOBBY-01  WPA2-PSK  kanal 1\nCorp-Guest  BSSID 00:d0:ba:11:30:02  AP-CAFE-02   WPA2-PSK  kanal 11\nCORP        BSSID 00:d0:ba:11:40:01  AP-LOBBY-01  WPA2-Enterprise  kanal 36"),
        ("WIDS (sintetik)",
         "08:41:02 ALERT Deauthentication flood channel 1 src=00:d0:ba:11:30:01 (spoofed?) target=ff:ff:ff:ff:ff:ff frames=2400\n"
         "08:41:09 ALERT Rogue AP impersonation SSID=Corp-Guest BSSID=02:5e:77:aa:00:13 security=OPEN channel=1 rssi=-41 seen_by=AP-LOBBY-01"),
        ("WLC client log (sintetik)",
         "08:41:03 client 3c:22:fb:aa:10:07 user-device=PC-HR-07 deauth from AP-LOBBY-01 reason=7\n08:41:03 client 3c:22:fb:aa:10:12 user-device=PC-FIN-12 deauth from AP-LOBBY-01 reason=7\n"
         "08:41:04 client a4:83:e7:02:55:19 user-device=PHONE-SALES-19 deauth from AP-LOBBY-01 reason=7\n(08:41:05-dən sonra bu 3 client legit AP-lərə yenidən qoşulmur)"),
        ("Endpoint telemetriya PC-HR-07 (sintetik)",
         "08:41:11 WLAN connected SSID=Corp-Guest BSSID=02:5e:77:aa:00:13 security=Open\n08:41:12 IP 10.66.0.23 GW 10.66.0.1 DNS 10.66.0.1 (korporativ qonaq aralığı: 10.99.0.0/24)\n"
         "08:41:30 browser http://login.corp-guest-portal.test/ title=\"Corp Wi-Fi — sign in with your company account\""),
        ("Proxy / IdP (sintetik)",
         "08:43–08:52 IdP: a.huseynova (HR), r.aliyev (FIN), s.mammadli (SALES) — uğurlu login, src=203.0.113.77, Ölkə: naməlum hosting, MFA push \"approved\" (a.huseynova), MFA denied (r.aliyev, s.mammadli)"),
    ),
    (
        T("q1", "evidence", "Saxta AP-nin BSSID-si nədir?", "02:5e:77:aa:00:13 — inventarda yoxdur, Open rejimdədir, legit Corp-Guest isə WPA2-PSK-dır.", accept=("02:5e:77:aa:00:13",)),
        T("q2", "evidence", "Hücumun növü nədir?", "Deauth flood ilə client-ləri legit AP-dən qoparmaq, eyni SSID ilə açıq saxta AP, saxta captive portalda parol toplamaq — evil twin + credential phishing.",
          options=("Rogue DHCP konfiqurasiya səhvi", "Evil twin + saxta captive portal ilə parol oğurluğu", "WPA2 parolunun oflayn sındırılması", "Kanal müdaxiləsi"), correct=1),
        T("q3", "evidence", "Hansı hesab tam ələ keçirilib (parol + MFA)?", "a.huseynova — 203.0.113.77-dən uğurlu login və MFA push \"approved\". Digər ikisində parol sızıb, amma MFA rədd edilib.", accept=("a.huseynova",)),
        T("q4", "evidence", "Saxta AP-nin fiziki olaraq harada axtarılması məntiqlidir?", "WIDS-də seen_by=AP-LOBBY-01 və rssi=-41 (çox güclü) — cihaz foyedə, AP-LOBBY-01-in yaxınlığındadır.",
          options=("Server otağında", "Foyedə — AP-LOBBY-01-in yaxınlığında (RSSI −41 dBm)", "Kafeteriyada", "Bulud data mərkəzində"), correct=1),
        T("q5", "evidence", "İlk düzgün addımlar?", "Təsirlənən 3 hesabın parollarını sıfırlamaq, sessiyaları/tokenləri ləğv etmək; 203.0.113.77-ni və portal domenini bloklamaq; cihazı tapıb təcrid etmək; MFA push yorğunluğu üçün number matching; Corp-Guest üçün PMF/WPA3, eskalasiya.",
          options=("Yalnız Corp-Guest SSID-ni söndürmək", "3 hesabın parolunu sıfırlamaq və sessiyalarını ləğv etmək (a.huseynova — prioritet), 203.0.113.77 və portal domenini bloklamaq, foyedə cihazı tapıb sübut kimi götürmək, IdP-də a.huseynova-nın 08:43-dən sonrakı fəaliyyətini araşdırmaq, PMF/WPA3 və istifadəçi xəbərdarlığı, Tier 2-yə eskalasiya",
                   "İstifadəçilərə Wi-Fi-ı unutmağı demək", "Bütün AP-ləri yenidən başlatmaq"), correct=1),
    ),
    "Zaman xəttini (deauth → saxta AP → qoşulma → portal → IdP login), saxta AP-ni necə tanıdığınızı, təsirlənən istifadəçiləri və təsir səviyyəsini, 4–5 ilk addımı yazın. Bunun niyə adi Wi-Fi nasazlığı olmadığını əsaslandırın.",
    "08:41:02-də AP-LOBBY-01-in kanal 1-ində deauth flood (2400 frame, broadcast) başladı — legit AP-nin adından saxtalaşdırılmış idarəetmə frame-ləri. Bir neçə saniyə sonra eyni SSID \"Corp-Guest\" ilə inventarda olmayan BSSID 02:5e:77:aa:00:13 Open rejimdə, çox güclü siqnalla (−41 dBm, foye) peyda oldu. "
    "Qopan 3 client (PC-HR-07, PC-FIN-12, PHONE-SALES-19) legit AP-lərə qayıtmadı və saxta AP-yə qoşuldu: 10.66.0.x ünvanı aldılar (rəsmi qonaq aralığı 10.99.0.0/24), sonra saxta \"company account\" login səhifəsi açıldı.\n"
    "08:43–08:52 arası üç hesabla 203.0.113.77-dən IdP-yə uğurlu parol girişi oldu; a.huseynova MFA push-u təsdiqləyib — hesab tam ələ keçirilib, digər ikisinin parolu sızıb.\n"
    "Bu nasazlıq deyil: inventarda olmayan BSSID, Open rejim (legit WPA2-PSK), deauth flood ilə eyni vaxtda peyda olması, fərqli IP aralığı və xarici IP-dən login — evil twin + credential phishing.\n"
    "Addımlar: 1) a.huseynova, r.aliyev, s.mammadli parollarını sıfırlamaq, bütün sessiya/token-ləri ləğv etmək; 2) 203.0.113.77 və portal domenini proxy/firewall/IdP-də bloklamaq; 3) a.huseynova-nın 08:43-dən sonrakı fəaliyyətini (mail qaydaları, fayl girişi) araşdırmaq; "
    "4) foyedə AP-LOBBY-01 yaxınlığında cihazı tapıb sübut kimi götürmək (fiziki təhlükəsizliklə); 5) PMF/WPA3, MFA number matching, işçilərə xəbərdarlıq; Tier 2-yə eskalasiya.",
    ("Saxta BSSID 02:5e:77:aa:00:13, Open, inventarda yoxdur", "Deauth flood → evil twin → saxta portal → parol oğurluğu", "a.huseynova tam ələ keçib (MFA approved)", "Parol sıfırla, sessiya ləğv, IP blok, cihazı tap, PMF/WPA3, eskalasiya"),
)

MODULE = TrackModule(
    key="home-router", num=12, category="services", title="Wi-Fi & NAT", title_az="Ev və korporativ Wi-Fi, NAT", icon="📶",
    summary="Modem, router, switch və AP fərqləri, SSID/BSSID, 2.4/5/6 GHz və kanallar, WEP–WPA3 və 4-way handshake, ev routerində DHCP, NAT/PAT, port forwarding, UPnP, double NAT və CGNAT, "
            "extender/mesh, Laboratoriya 6, troubleshooting və break/fix, 802.1X/Enterprise və qonaq şəbəkəsi, evil twin, rogue AP və SOC-da Wi-Fi logları.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=CAPTURE,
    real_tools=(("Windows CMD", "netsh wlan show interfaces", "Qoşulduğunuz SSID, BSSID, kanal, siqnal, şifrələmə"), ("Windows CMD", "netsh wlan show networks mode=bssid", "Ətrafdakı şəbəkələr və BSSID-lər"),
                ("Windows CMD", "ipconfig", "Ev şəbəkəsindəki private IP və gateway"), ("Brauzer", "http://192.168.1.1", "Öz router-inizin admin səhifəsi (yalnız öz cihazınız)"),
                ("Wireshark", "eapol  |  wlan.fc.type_subtype == 0x0c", "WPA2 handshake və deauth frame-ləri (monitor mode, yalnız öz şəbəkənizdə)"),
                ("Cisco IOS", "show ip nat translations", "NAT/PAT cədvəli")),
    soc=SOC, platform=(("Ssenari SCN-05 — Possible C2 Traffic", "/learning/scenarios/SCN-05"),),
)

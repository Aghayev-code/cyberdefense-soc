"""Module 3: physical layer and Ethernet (from the artifact topic 1, sub-topics 17-19, plus media and collisions)."""
from __future__ import annotations

from app.training.networking.content_a import FOUNDATIONS as _V1
from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.track import Soc, TrackModule

ETHERNET = L(
    "ethernet", "Ethernet və frame quruluşu",
    "Ethernet LAN-da ən geniş yayılmış Layer 2 texnologiyasıdır: MAC ünvanları, frame formatı (Dst MAC, Src MAC, Type, Data, FCS) və sürət standartları.",
    [
        S("Ethernet (IEEE 802.3)",
          "Ethernet kabelli LAN-ların əsas Layer 1–2 standartıdır. Sürətlər: 10 Mbps (Ethernet), 100 Mbps (FastEthernet — Packet Tracer-də Fa), 1 Gbps (GigabitEthernet — Gi), 10/25/40/100 Gbps (data mərkəzlərində). "
          "Standart MTU (Maximum Transmission Unit — bir frame-in daşıya biləcəyi maksimum IP paketi ölçüsü) 1500 baytdır.",
          "Ethernet ofisdəki \"kabel dili\"dir: bütün cihazlar eyni qaydalarla danışır ki, bir-birini başa düşsünlər.",
          "FastEthernet0/1 = 100 Mbps · GigabitEthernet0/0 = 1 Gbps. PT-də 2960 switch-də 24 Fa və 2 Gig portu var."),
        S("Ethernet II frame",
          "Frame belə qurulur (baytlarla): Preamble + SFD (sinxronizasiya, 8 B) → Destination MAC (6 B) → Source MAC (6 B) → EtherType (2 B: 0x0800 IPv4, 0x0806 ARP) → Payload (IP packet, 46–1500 B) → FCS (4 B CRC).",
          "Zərfin üstündə əvvəl \"kimə\", sonra \"kimdən\", sonra \"içində nə var\", ən sonda isə möhür (FCS) olur.",
          "Wireshark-da \"Type: IPv4 (0x0800)\" sətri switch-ə və kompüterə frame-in içində IP paketi olduğunu deyir.",
          code="| Preamble+SFD | Dst MAC | Src MAC | EtherType | Payload (IP packet) | FCS |\n|      8 B     |   6 B   |   6 B   |    2 B    |     46–1500 B       | 4 B |"),
    ],
    [
        Q("q1", "Ethernet-in standart MTU dəyəri nə qədərdir?", ["576 bayt", "1500 bayt", "9000 bayt", "65535 bayt"], 1, "Standart Ethernet MTU 1500 baytdır (jumbo frame-lər istisnadır)."),
        Q("q2", "EtherType 0x0806 frame-in içində nə olduğunu göstərir?", ["IPv4", "ARP", "IPv6", "VLAN tag"], 1, "0x0806 ARP, 0x0800 isə IPv4-dür."),
        Q("q3", "Ethernet frame-də hansı sahə birinci gəlir (Preamble-dan sonra)?", ["Source MAC", "Destination MAC", "EtherType", "FCS"], 1, "Destination MAC birinci gəlir ki, switch ona tez baxıb qərar verə bilsin."),
    ],
    [PT("t1-q", "Ethernet frame başlığını aç", "ok", [
        ("sim", "ICMP paketinə klikləyin → Outbound PDU Details tabı."),
        ("look", "Ethernet II bölməsində: PREAMBLE, DEST ADDR (MAC), SRC ADDR (MAC), TYPE: 0x0800 (içində IPv4 var), sonda FCS."),
        ("cmd", "Switch0 > CLI: show interfaces fastEthernet0/1"),
        ("look", "Çıxışda BW 100000 Kbit (100 Mbps) və Full-duplex sətirlərini tapın."),
    ], "Ethernet frame-in sahələrini və portun sürətini gördünüz.")],
)

CABLES = L(
    "cables", "Mis kabel: UTP, Straight-Through, Cross-Over",
    "Straight-Through fərqli cihazları birləşdirir (PC↔Switch, Switch↔Router). Cross-Over eyni tipli cihazları birləşdirir (PC↔PC, Switch↔Switch, PC↔Router).",
    [
        S("UTP kabel",
          "UTP (Unshielded Twisted Pair — ekransız burulmuş cüt) 4 cüt (8 naqil) burulmuş mis naqildir, ucunda RJ-45 konnektor olur. Burulma elektromaqnit maneələri azaldır. Maksimum uzunluq 100 metrdir. "
          "Kateqoriyalar: Cat5e (1 Gbps), Cat6 (1 Gbps, qısa məsafədə 10 Gbps), Cat6a (10 Gbps / 100 m). STP (Shielded) ekranlı versiyadır və sənaye mühitləri üçündür.",
          "Naqilləri burmaq iki adamın səs-küylü otaqda bir-birinə yaxın durub danışmasına bənzəyir: kənar səs-küy daha az mane olur.",
          "Ofisdə divardan kompüterə gələn göy və ya boz kabel adətən Cat5e və ya Cat6 UTP-dir."),
        S("Straight-Through və Cross-Over",
          "Straight-Through (düz) kabelin hər iki ucunda eyni standart olur (adətən T568B–T568B). Fərqli qrup cihazları birləşdirir: PC ↔ Switch, Router ↔ Switch, Server ↔ Switch, PC ↔ Hub.\n"
          "Cross-Over (çarpaz) kabelin bir ucunda T568A, digərində T568B olur: göndərmə (TX) naqilləri qarşı tərəfin qəbul (RX) naqillərinə çarpazlanır. Eyni qrup cihazları birləşdirir: PC ↔ PC, Switch ↔ Switch, Hub ↔ Hub, Router ↔ Router, PC ↔ Router (bəli, PC və router eyni qrupdadır!).\n"
          "Qayda: Qrup 1 (L3 və yuxarı emal edənlər) PC, server və routerdir, Qrup 2 isə switch və hub. Fərqli qrup → Straight-Through, eyni qrup → Cross-Over.",
          "İki adam telefonla danışanda birinin \"ağzı\" o birinin \"qulağına\" gəlməlidir. Cross-Over kabel bunu çarpazlayaraq edir.",
          "Sürətli qayda: PC ↔ Switch → Straight · Switch ↔ Router → Straight · PC ↔ PC → Cross · Switch ↔ Switch → Cross · PC ↔ Router → Cross.",
          table=[["Pin", "T568A rəngi", "T568B rəngi", "100BASE-TX funksiyası (PC tərəfi)"],
                 ["1", "Ağ-yaşıl", "Ağ-narıncı", "TX+"], ["2", "Yaşıl", "Narıncı", "TX−"], ["3", "Ağ-narıncı", "Ağ-yaşıl", "RX+"],
                 ["4", "Göy", "Göy", "(1000BASE-T-də istifadə olunur)"], ["5", "Ağ-göy", "Ağ-göy", "(1000BASE-T)"], ["6", "Narıncı", "Yaşıl", "RX−"],
                 ["7", "Ağ-qəhvəyi", "Ağ-qəhvəyi", "(1000BASE-T)"], ["8", "Qəhvəyi", "Qəhvəyi", "(1000BASE-T)"]]),
        S("Auto-MDI/MDIX",
          "Müasir switch, router və NIC-lərin əksəriyyətində Auto-MDIX funksiyası var: cihaz kabelin növünü avtomatik aşkar edib TX/RX-i daxildə dəyişir. Ona görə real həyatda çox vaxt Straight-Through kabel hər yerdə işləyir. "
          "Packet Tracer isə qaydaya daha sərt əməl edir (məsələn, iki PC-ni Straight-Through ilə birləşdirsəniz link qırmızı qalır). Ona görə imtahanlarda və PT-də düzgün kabel seçmək vacibdir. Gigabit Ethernet (1000BASE-T) standartında hər 4 cüt istifadə olunur və Auto-MDIX standartın tərkib hissəsidir.",
          "Auto-MDIX telefonun özü \"qulaq\" və \"ağız\"ı yerini dəyişə bilməsi kimidir.",
          "Evdə iki laptopu adi kabellə birləşdirib fayl ötürə bilirsinizsə, bu Auto-MDIX sayəsindədir.",
          note="Packet Tracer-də link qırmızıdırsa, ilk yoxlama: kabel növü düzgündürmü?", kind="pt"),
    ],
    [
        Q("q1", "PC-ni switch-ə qoşmaq üçün hansı kabel lazımdır?", ["Cross-Over", "Straight-Through", "Console", "Serial"], 1, "PC və switch fərqli qruplardadır, ona görə Straight-Through istifadə olunur."),
        Q("q2", "PC-ni birbaşa router-ə qoşmaq üçün (Auto-MDIX olmadan) hansı kabel lazımdır?", ["Straight-Through", "Cross-Over", "Rollover", "Fiber"], 1, "PC və router eyni qrupdadır (L3), ona görə Cross-Over lazımdır."),
        Q("q3", "UTP kabelin maksimum tövsiyə olunan uzunluğu nə qədərdir?", ["10 m", "55 m", "100 m", "2 km"], 2, "UTP Ethernet seqmenti 100 metrə qədərdir."),
        Q("q4", "Auto-MDIX nə edir?", ["Kabeli şifrələyir", "Kabelin növünü aşkar edib TX/RX-i avtomatik dəyişir", "Sürəti iki dəfə artırır", "VLAN yaradır"], 1, "Auto-MDIX səhv kabel növünü daxildə kompensasiya edir."),
    ],
    [PT("t1-r", "Düzgün və səhv kabeli müqayisə et", "ok", [
        ("do", "Yeni faylda 2 PC qoyun, onları Copper Straight-Through ilə birləşdirin."),
        ("look", "Kabel uclarında qırmızı üçbucaq görünür — link qalxmır."),
        ("do", "Kabeli silin (Delete aləti, X), Copper Cross-Over (kəsik xətt) ilə yenidən birləşdirin."),
        ("look", "Üçbucaqlar yaşıl olur. IP verib (192.168.1.10 və .20) ping edin."),
        ("do", "Bonus: Console kabeli ilə PC-nin RS 232 portunu switch-in Console portuna qoşun → PC → Desktop → Terminal → OK."),
    ], "Cross-Over ilə PC↔PC işləyir. Console ilə switch CLI-sinə daxil oldunuz (Switch>).")],
)

OTHER_MEDIA = L(
    "fiber-serial-console", "Fiber, serial və console kabel",
    "Fiber işıqla uzaq məsafəyə daşıyır (multi-mode və single-mode). Serial köhnə WAN əlaqəsidir (DCE/DTE). Console (rollover) isə cihazı ilk dəfə konfiqurasiya etmək üçündür.",
    [
        S("Fiber Optic (optik lif)",
          "Fiber məlumatı işıq impulsları ilə daşıyır. Elektromaqnit maneələrdən təsirlənmir, çox uzun məsafə və yüksək sürət verir.",
          "Mis kabel su borusudursa, fiber işıq tuneli kimidir: içində səs-küy yoxdur və çox uzağa gedir.",
          "Provayderin binaya çəkdiyi \"optika\" (FTTH) single-mode fiber-dir, data mərkəzində serverləri switch-ə qoşan qısa narıncı kabel isə adətən multi-mode.",
          table=[["", "Multi-mode (MMF)", "Single-mode (SMF)"], ["Nüvə diametri", "50/62.5 µm", "~9 µm"], ["İşıq mənbəyi", "LED / VCSEL", "Lazer"],
                 ["Məsafə", "yüzlərlə metr (bina daxili)", "onlarla km (şəhərlər arası, provayder)"], ["Qiymət", "Ucuz", "Bahalı"]]),
        S("Serial kabel (WAN)",
          "Serial kabel köhnə WAN əlaqələri (router ↔ router, provayder xətti) üçündür. Bir tərəf DCE-dir (Data Communications Equipment — saat siqnalını, yəni sürəti verən), digər tərəf DTE (Data Terminal Equipment). DCE tərəfində clock rate əmri yazılmalıdır. "
          "Packet Tracer-də 1941/2911 router-lərə əvvəlcə HWIC-2T modulu (cihaz söndürülmüş halda) taxılmalıdır.",
          "DCE orkestrin dirijoru kimidir: ritmi (saat siqnalını) o verir, DTE isə ona uyğun çalır.",
          "Müasir şəbəkələrdə serial xətlər demək olar ki, qalmayıb, amma CCNA laboratoriyalarında hələ də istifadə olunur.",
          code="R1(config)# interface serial0/0/0\nR1(config-if)# clock rate 64000      ! yalnız DCE tərəfdə\nR1(config-if)# no shutdown"),
        S("Console kabel (rollover)",
          "Console kabel kompüterin USB/COM portunu Cisco cihazının Console portuna qoşur. Məlumat ötürmək üçün yox, cihazı ilk dəfə konfiqurasiya etmək (IP-si olmayanda) üçündür. "
          "PT-də: PC RS-232 → Router/Switch Console, sonra PC-də Desktop → Terminal. Müasir cihazlarda USB-console da olur, ona görə rollover az istifadə olunur.",
          "Console kabel ustanın cihazın içinə birbaşa baxdığı \"servis qapısı\"dır: şəbəkə işləməsə də, oradan daxil olmaq olar.",
          "Yeni alınmış switch-in IP ünvanı yoxdur. Ona ilk dəfə yalnız console kabellə qoşulub ad və IP vermək olar."),
    ],
    [
        Q("q1", "Şəhərlər arası 40 km-lik xətt üçün hansı media uyğundur?", ["UTP Cat6", "Multi-mode fiber", "Single-mode fiber", "Console kabel"], 2, "Single-mode fiber lazerlə onlarla km məsafəyə işləyir."),
        Q("q2", "Serial əlaqədə clock rate hansı tərəfdə yazılır?", ["DTE", "DCE", "Hər iki tərəfdə", "Heç birində"], 1, "Saat siqnalını DCE tərəfi verir."),
        Q("q3", "Console kabel nə üçündür?", ["İnternetə qoşulmaq", "Cihazı ilk dəfə (IP olmadan) konfiqurasiya etmək", "İki switch-i birləşdirmək", "Video ötürmək"], 1, "Console ilə cihaza birbaşa idarəetmə girişi əldə olunur."),
    ],
)

DUPLEX = L(
    "duplex", "Full duplex və half duplex",
    "Full duplex eyni anda iki istiqamətdə işləyir (telefon zəngi). Half duplex növbə ilədir (ratsiya). Half duplex hub-larda olur və collision yaradır.",
    [
        S("Üç rejim",
          "• Simplex — yalnız bir istiqamət (TV yayımı).\n"
          "• Half Duplex — hər iki istiqamət, amma növbə ilə (ratsiya: \"qəbul, keçirəm\"). Hub-larda belədir: toqquşmalar olur və CSMA/CD mexanizmi işləyir.\n"
          "• Full Duplex — eyni anda hər iki istiqamət (telefon danışığı). Switch portlarında standartdır: toqquşma yoxdur, effektiv sürət iki dəfə artır.",
          "Half duplex bir zolaqlı körpüdür: maşınlar növbə ilə keçir. Full duplex iki zolaqlı yoldur.",
          "Ratsiya ilə danışan mühafizəçi \"qəbul\" deyib düyməni buraxmalıdır ki, qarşı tərəf danışa bilsin — bu, half duplex-dir."),
        S("Duplex mismatch",
          "Kabelin bir ucu full, digəri half duplex-də olsa, link \"işləyir\", amma çox yavaş olur və interfeysdə late collision, CRC xətaları artır. Yoxlama: show interfaces fa0/1 (duplex və xəta sayğacları).",
          "Bir nəfər eyni anda danışıb dinləyir, o biri isə növbə gözləyir — söhbət daim kəsilir.",
          "İstifadəçi \"internet var, amma fayllar çox yavaş açılır\" deyir, switch portunda isə CRC xətaları artır. İlk şübhə duplex mismatch-dir.",
          code="Switch# show interfaces fastEthernet0/1\n  FastEthernet0/1 is up, line protocol is up\n  Full-duplex, 100Mb/s\n  ...\n  0 input errors, 0 CRC, 0 frame\n  0 late collision",
          note="Bu, səhv konfiqurasiyadır, hücum deyil. Amma \"şəbəkə yavaşdır\" şikayətini təhlükəsizlik insidenti saymazdan əvvəl fiziki qatı yoxlamaq lazımdır.", kind="warn"),
    ],
    [
        Q("q1", "Switch portlarında standart duplex rejimi hansıdır?", ["Simplex", "Half duplex", "Full duplex", "Heç biri"], 2, "Switch portları full duplex işləyir, toqquşma olmur."),
        Q("q2", "CSMA/CD hansı rejimdə lazımdır?", ["Full duplex", "Half duplex (hub)", "Fiber", "Wi-Fi 6"], 1, "Collision aşkarlama yalnız paylaşılan, half duplex mühitdə lazımdır."),
        Q("q3", "Duplex mismatch-in tipik əlaməti hansıdır?", ["Link heç qalxmır", "Link işləyir, amma yavaşdır, late collision və CRC xətaları artır", "IP ünvanı itir", "DNS işləmir"], 1, "Mismatch-də link qalxır, amma xəta sayğacları artır və sürət düşür."),
    ],
    [PT("t1-s", "Portun duplex rejimini yoxla və dəyiş", "lim", [
        ("do", "Switch0 → CLI (Enter basın) → aşağıdakı əmrləri yazın."),
        ("cmd", "Switch# show interfaces fastEthernet0/1"),
        ("look", "Full-duplex, 100Mb/s sətrini tapın."),
        ("do", "PC0 → Config → FastEthernet0 → Auto işarəsini götürün və Half Duplex seçin."),
        ("cmd", "Switch# show interfaces status"),
        ("look", "Fa0/1 sətrində Duplex sütununun dəyişdiyini görün (bu əmr bəzi PT versiyalarında yoxdursa, show interfaces fa0/1 istifadə edin). Sonda PC0-u yenidən Auto edin."),
    ], "Portun Full/Half rejimini gördünüz və dəyişdiniz.",
       "PT duplex-i göstərir və dəyişməyə imkan verir, amma duplex mismatch-in yaratdığı ləngimə və collision sayğaclarını real avadanlıq qədər dəqiq modelləşdirmir.")],
)

PHYS_OPS = L(
    "physical-ops", "Fiziki qatın diaqnostikası, PoE və fiziki təhlükəsizlik",
    "Fiziki qat problemləri link işıqları, interfeys statusu və xəta sayğaclarında (CRC, input errors, late collisions) görünür. Fiziki təhlükəsizlik isə rozetkaları, kabel otaqlarını və TAP-ları əhatə edir.",
    [
        S("Interfeys sayğaclarını oxumaq",
          "show interfaces çıxışında fiziki qat üçün vacib sahələr:\n"
          "• \"FastEthernet0/1 is up, line protocol is up\" — L1 və L2 işləyir. \"down/down\" — kabel və ya qarşı tərəf; \"administratively down\" — shutdown.\n"
          "• Duplex və speed — iki tərəf eyni olmalıdır (Auto/Auto ən yaxşısıdır).\n"
          "• input errors, CRC — zədələnmiş frame-lər: pis kabel, pis konnektor, elektromaqnit maneə, duplex mismatch.\n"
          "• collisions, late collision — half duplex və ya duplex mismatch əlaməti.\n• runts / giants — çox kiçik / çox böyük frame-lər (MTU və ya NIC problemi).",
          "Sayğaclar avtomobilin tablosundakı lampalardır: biri yanırsa, mühərriki açmadan problemin harada olduğunu bilirsiniz.",
          code="SW1# show interfaces fa0/10\nFastEthernet0/10 is up, line protocol is up (connected)\n  Hardware is Lance, address is 0030.a3c1.0a0a (bia 0030.a3c1.0a0a)\n  Description: OTAQ-7 PRINTER-PC\n  Half-duplex, 10Mb/s\n  ...\n     112 input errors, 112 CRC, 0 frame, 0 overrun, 0 ignored\n     0 output errors, 214 collisions, 0 interface resets\n     37 late collision, 0 deferred",
          note="CRC xətaları artırsa, əvvəlcə kabeli və konnektoru, sonra duplex/speed uyğunluğunu yoxlayın. Sayğacları clear counters ilə sıfırlayıb yenidən müşahidə etmək tendensiyanı göstərir.", kind="tip"),
        S("PoE — Power over Ethernet",
          "PoE switch-in eyni UTP kabellə həm məlumat, həm də elektrik enerjisi verməsidir. IP telefonlar, Wi-Fi access point-lər, IP kameralar ayrıca elektrik adapteri olmadan işləyir. Standartlar: 802.3af (PoE, ~15 W), 802.3at (PoE+, ~30 W), 802.3bt (PoE++, 60–90 W). Switch-in ümumi PoE büdcəsi bitəndə yeni cihazlar enerji almır.",
          "PoE kabelin həm su borusu, həm elektrik xətti olmasıdır.",
          "Kamera \"şəbəkəyə qoşulub, amma işləmir\" — switch-in PoE büdcəsi bitib və ya port PoE dəstəkləmir.",
          code="SW1# show power inline\nInterface Admin  Oper   Power(Watts)  Device\nFa0/11    auto   on     6.3           IP Phone 7960\nFa0/12    auto   on     12.9          AP-2F-01\nFa0/13    auto   off    0.0           n/a"),
        S("Fiziki təhlükəsizlik",
          "• Kabel otaqları (wiring closet) və server otağı kilidli olmalı, giriş qeydə alınmalıdır.\n• İstifadə olunmayan rozetkalar switch-də söndürülməli (shutdown) və ya \"istifadəsiz\" VLAN-a salınmalıdır.\n"
          "• Network TAP passiv cihazdır: kabelə qoşulub trafikin surətini çıxarır. Müdafiəçilər monitorinq üçün istifadə edir; icazəsiz TAP isə dinləmə vasitəsidir.\n"
          "• Console portları və kabelləri giriş nəzarətindədir — console ilə cihazın parolunu bərpa etmək mümkündür (password recovery).\n• Fiber-də işıq sızması ilə dinləmək çətin, amma mümkündür; ona görə kritik xətlərdə şifrələmə (MACsec, IPsec) istifadə olunur.",
          "Ən güclü firewall da açıq qalan server otağının qapısını qoruya bilməz.",
          note="SOC baxışı: \"%LINK-3-UPDOWN\" mesajları fiziki hadisələrin rəqəmsal izidir. Gecə və ya istifadə olunmayan portda link up — fiziki giriş şübhəsidir; bina giriş sistemi (kart oxuyucu) logları ilə müqayisə edilir.", kind="soc"),
    ],
    [
        Q("q1", "Interfeysdə CRC xətaları artır. İlk şübhə nədir?", ["DNS", "Kabel/konnektor və ya duplex mismatch", "IP konflikti", "Routing"], 1, "CRC zədələnmiş frame deməkdir — fiziki qat və ya duplex problemi."),
        Q("q2", "802.3at (PoE+) port başına təxminən nə qədər güc verir?", ["~5 W", "~15 W", "~30 W", "~500 W"], 2, "PoE+ ~30 W-dır; 802.3af ~15 W, 802.3bt 60–90 W."),
        Q("q3", "Network TAP nədir?", ["Kabel testeri", "Kabelə qoşulub trafikin surətini çıxaran passiv cihaz", "Switch modeli", "Wi-Fi standartı"], 1, "TAP monitorinq üçün trafiki kopyalayır."),
        Q("q4", "\"FastEthernet0/3 is administratively down, line protocol is down\" nə deməkdir?", ["Kabel qırılıb", "Port shutdown əmri ilə söndürülüb", "Duplex mismatch", "PoE yoxdur"], 1, "administratively down = admin tərəfindən söndürülüb."),
    ],
)

SIGNALS = L(
    "signals-standards", "Siqnal, bant genişliyi və Ethernet standartları",
    "Fiziki qat bitləri siqnala çevirir: misdə elektrik gərginliyi, fiberdə işıq, Wi-Fi-da radio dalğası. Standart adı (məs. 1000BASE-T) sürəti, ötürmə üsulunu və mühiti göstərir. Bant genişliyi (bandwidth) — nəzəri maksimum; throughput — real ötürülən; goodput — protokol başlıqları çıxılandan sonra faydalı data.",
    [
        S("Standart adlarını oxumaq",
          "1000BASE-T: 1000 — Mbit/s, BASE — baseband (bir siqnal kanalı), T — twisted pair (burulmuş cüt). SX/SR — qısa dalğa, multi-mode fiber; LX/LR — uzun dalğa, single-mode fiber. Mis Ethernet üçün maksimum seqment uzunluğu adətən 100 m-dir (90 m daimi kabel + 10 m patch kordlar).",
          "Standart adı — avtomobil nömrəsi kimidir: kodu bilsəniz, sürəti və \"yol növünü\" (mis, fiber) dərhal anlayırsınız.",
          table=[["Standart", "Sürət", "Mühit", "Maks. məsafə"], ["10BASE-T", "10 Mbit/s", "Cat3+ UTP", "100 m"], ["100BASE-TX", "100 Mbit/s", "Cat5 UTP", "100 m"], ["1000BASE-T", "1 Gbit/s", "Cat5e/6 UTP", "100 m"],
                 ["10GBASE-T", "10 Gbit/s", "Cat6a/7", "100 m (Cat6-da ~55 m)"], ["1000BASE-SX", "1 Gbit/s", "Multi-mode fiber", "~550 m"], ["10GBASE-LR", "10 Gbit/s", "Single-mode fiber", "10 km"]]),
        S("Siqnalın düşmənləri",
          "• Attenuation (zəifləmə) — məsafə artdıqca siqnal zəifləyir; 100 m limiti buna görədir.\n• EMI/RFI — elektrik mühərrikləri, flüoresent lampalar, güc kabelləri yanında UTP-də xətalar.\n• Crosstalk (NEXT/FEXT) — qonşu cütlər arasında siqnal sızması; burulma və kateqoriya bunu azaldır.\n"
          "• Səhv terminasiya — konnektorda cütlərin açılmış uzunluğu çox olanda.\nNəticə şəbəkədə CRC xətaları, yenidən göndərmələr və yavaşlıq kimi görünür — istifadəçi \"internet yavaşdır\" deyir.",
          note="Throughput aşağıdırsa, əvvəl fiziki qatı yoxlayın: link sürəti (100 Mbit/s-ə düşüb?), duplex, CRC sayğacları. \"Yavaş şəbəkə\" şikayətlərinin xeyli hissəsi kabel/port problemidir.", kind="tip"),
    ],
    [
        Q("q1", "1000BASE-T-də \"T\" nə deməkdir?", ["Terabit", "Twisted pair (burulmuş cüt mis)", "Token", "Fiber"], 1, "T — twisted pair."),
        Q("q2", "Mis Ethernet seqmentinin standart maksimum uzunluğu?", ["10 m", "100 m", "550 m", "10 km"], 1, "90 m + 10 m patch."),
        Q("q3", "Bandwidth 1 Gbit/s, fayl ötürülməsi ~940 Mbit/s. Fərqin əsas səbəbi?", ["Kabel xarabdır", "Protokol başlıqları və overhead (throughput < bandwidth)", "DNS", "Virus"], 1, "Ethernet/IP/TCP başlıqları."),
        Q("q4", "Güc kabelləri ilə yan-yana çəkilmiş UTP-də CRC xətaları. Səbəb?", ["DHCP", "EMI — elektromaqnit müdaxiləsi", "VLAN", "Duplex"], 1, "Ayrı trassa və ya ekranlı kabel/fiber."),
    ],
    [PT("p3-speed", "Link sürətini və standartı müşahidə et", "ok", [
        ("do", "Switch-ə PC-ni FastEthernet, digərini GigabitEthernet portuna qoşun."),
        ("cmd", "Switch# show interfaces status"), ("look", "Speed sütunu: a-100 və a-1000 (a — auto-negotiation)."),
        ("cmd", "Switch(config-if)# speed 10"), ("look", "Link yenidən qalxır, Speed: 10 — throughput-a təsirini PDU vaxtlarında görün."),
    ], "Sürət və auto-negotiation-ı başa düşmək.")],
)

CABLING = L(
    "structured-cabling", "Strukturlaşdırılmış kabel sistemi, T568A/B və kateqoriyalar",
    "Ofis şəbəkəsində kabellər təsadüfi çəkilmir: iş yerindəki rozetka → divar içində daimi kabel → server otağında patch panel → patch kord → switch. Bu struktur (TIA-568) dəyişiklikləri asanlaşdırır və hər portun haraya getdiyini bilməyə imkan verir.",
    [
        S("T568A və T568B",
          "RJ-45 konnektorunda 8 naqil (4 cüt). İki standart sıra var; fərq yalnız yaşıl və narıncı cütlərin yerindədir. Hər iki ucda eyni standart — straight-through; bir ucda A, digərində B — cross-over. Şirkətdə bir standart seçilir (adətən T568B) və hər yerdə ona əməl olunur.",
          table=[["Pin", "T568A", "T568B"], ["1", "ağ-yaşıl", "ağ-narıncı"], ["2", "yaşıl", "narıncı"], ["3", "ağ-narıncı", "ağ-yaşıl"], ["4", "mavi", "mavi"], ["5", "ağ-mavi", "ağ-mavi"], ["6", "narıncı", "yaşıl"], ["7", "ağ-qəhvəyi", "ağ-qəhvəyi"], ["8", "qəhvəyi", "qəhvəyi"]]),
        S("Kateqoriyalar və ekranlama",
          "Cat5e — 1 Gbit/s; Cat6 — 1 Gbit/s (10G qısa məsafədə); Cat6a — 10 Gbit/s 100 m; Cat8 — 25/40 Gbit/s data center-də 30 m. UTP — ekransız; F/UTP, S/FTP — folqa/hörgü ekranlı (sənaye, EMI çox olan yerlər; düzgün torpaqlama tələb edir). Plenum kabel — havalandırma boşluqlarında yanğın zamanı az tüstü verən örtük.",
          "Patch panel — mehmanxananın açar lövhəsi: hər otağın (rozetkanın) öz nömrəli yeri var, açarı (patch kordu) istədiyiniz \"resepşnə\" (switch portuna) bağlayırsınız.",
          code="Etiketləmə nümunəsi:  Rozetka 2-14-B  →  Patch panel PP2 port 14  →  SW-2F-01 Gi1/0/14\n(2-ci mərtəbə, 14-cü rozetka, B portu)"),
        S("MDF, IDF və SOC",
          "MDF (main distribution frame) — əsas server/rabitə otağı; IDF — mərtəbə kabinetləri. Fiziki giriş nəzarəti (kilid, kamera, giriş logu) bu otaqlar üçün kritikdir: switch-ə fiziki girişi olan şəxs konsol, SPAN və ya \"inline\" cihaz qoşa bilər.",
          note="Etiketsiz kabel sistemi insident zamanı \"bu port hansı otaqdadır?\" sualını saatlarla cavabsız qoyur. Yaxşı sənədləşdirmə — həm də təhlükəsizlik nəzarətidir.", kind="soc"),
    ],
    [
        Q("q1", "T568A ilə T568B arasında fərq?", ["Tamamilə fərqlidir", "Yaşıl və narıncı cütlərin yerləri dəyişir", "Mavi cüt", "Fərq yoxdur"], 1, "Pin 1,2 ↔ 3,6."),
        Q("q2", "Bir ucu T568A, digəri T568B olan kabel?", ["Straight-through", "Cross-over", "Rollover", "Fiber"], 1, "A–B = cross-over."),
        Q("q3", "10 Gbit/s-i 100 m-ə qədər mis üzərində zəmanətlə dəstəkləyən minimum kateqoriya?", ["Cat5e", "Cat6", "Cat6a", "Cat3"], 2, "Cat6a."),
        Q("q4", "IDF otağına fiziki giriş niyə SOC üçün vacibdir?", ["Vacib deyil", "Fiziki girişlə switch-ə konsol, SPAN və ya gizli cihaz qoşmaq olar", "Sərin olsun deyə", "DNS üçün"], 1, "Fiziki təhlükəsizlik."),
    ],
    [PT("p3-cable", "Kabel tiplərini topologiyada sına", "ok", [
        ("do", "PC–Switch Copper Straight-Through, Switch–Switch və PC–PC Copper Cross-Over ilə qoşun; sonra səhv tipləri sınayın."),
        ("look", "Müasir PT cihazlarında Auto-MDIX səbəbilə səhv tip də işləyə bilər — portda (config-if) no mdix auto ilə fərqi görün."),
        ("check", "Link işıqları: yaşıl — link var; qırmızı — yoxdur."),
    ], "Kabel tiplərinin və Auto-MDIX-in təsirini görmək.")],
)

FIBER = L(
    "fiber-transceivers", "Fiber, transiverlər (SFP) və optik diaqnostika",
    "Fiber işıqla data ötürür: EMI-yə həssas deyil, uzun məsafə və yüksək sürət verir. Switch-də fiber portlar adətən dəyişdirilə bilən transiver modulları (SFP, SFP+, QSFP) ilə işləyir. Modul, fiber tipi və dalğa uzunluğu hər iki ucda uyğun olmalıdır.",
    [
        S("Single-mode və multi-mode",
          "Multi-mode (MMF, 50/62.5 µm nüvə, OM3/OM4, narıncı/aqua örtük) — bina daxili, yüzlərlə metr, 850 nm. Single-mode (SMF, 9 µm nüvə, OS2, sarı örtük) — binalar arası və şəhərlərarası, kilometrlərlə, 1310/1550 nm. Konnektorlar: LC (kiçik, ən geniş yayılmış), SC (kvadrat), MPO (çoxlif, 40/100G).",
          table=[["Modul", "Sürət", "Nümunə"], ["SFP", "1 Gbit/s", "1000BASE-SX / LX"], ["SFP+", "10 Gbit/s", "10GBASE-SR / LR"], ["SFP28", "25 Gbit/s", "25GBASE-SR"], ["QSFP+ / QSFP28", "40 / 100 Gbit/s", "Data center uplink"]]),
        S("Optik diaqnostika (DOM)",
          "Transiverlər güc səviyyəsini ölçür (Digital Optical Monitoring): Tx (göndərilən) və Rx (qəbul edilən) dBm. Rx çox aşağıdırsa (məs. −20 dBm, normal −3…−10) — çirkli konnektor, əyilmiş kabel, uzun məsafə və ya səhv modul. Fiber konnektorlarını təmizləmək ən sadə və ən effektiv həll yoludur.",
          code="SW-CORE# show interfaces te1/0/49 transceiver\n                 Temperature  Voltage  Tx Power  Rx Power\nPort             (Celsius)    (Volts)  (dBm)     (dBm)\nTe1/0/49         34.1         3.29     -2.4      -19.8   <-- çox aşağı",
          note="Lazer şüasına (xüsusən single-mode) birbaşa baxmayın — görünməz infraqırmızı işıq gözə zərər verə bilər. Fiber təhlükəsizlik qaydası: aktiv portun ucuna baxmamaq.", kind="warn"),
    ],
    [
        Q("q1", "İki bina arası 8 km-lik link üçün hansı fiber?", ["Multi-mode OM3", "Single-mode OS2", "Cat6a", "Coax"], 1, "Uzun məsafə — SMF."),
        Q("q2", "Bir ucda 10GBASE-SR, digər ucda 10GBASE-LR modul. Nəticə?", ["İşləyir", "İşləmir — fərqli dalğa uzunluğu və fiber tipi", "Yarı sürətdə", "Yalnız gecə"], 1, "Uyğun olmalıdır."),
        Q("q3", "Rx Power −19.8 dBm. İlk yoxlanılacaq şey?", ["DNS", "Konnektorların təmizliyi və kabel əyilməsi", "VLAN", "Parol"], 1, "Çirk ən çox rast gəlinən səbəbdir."),
    ],
    [PT("p3-fiber", "Fiber link qur", "ok", [
        ("do", "İki switch (2960 və ya 3560) — Physical tab-da fiber modulu (GLC-LH-SMD və ya oxşar) əlavə edin (cihazı söndürüb)."),
        ("do", "Fiber kabel ilə Gi0/1 ↔ Gi0/1 qoşun."), ("cmd", "show interfaces gi0/1 status"),
        ("look", "Type sütununda fiber modul tipi və link connected."),
    ], "Fiber portun və transiverin necə qoşulduğunu görmək.", "PT-də DOM (transceiver güc səviyyələri) yoxdur — real cihazda show interfaces transceiver.")],
)

TROUBLE = L(
    "phys-troubleshooting", "Fiziki qat problemlərinin sistemli həlli",
    "Şəbəkə problemində aşağıdan yuxarı (bottom-up) yanaşma: əvvəl fiziki qat — link var? sürət/duplex düzdür? xətalar artır? Yalnız sonra IP, DNS, tətbiq. \"Kabeli yoxla\" zarafat deyil — ən çox vaxt qənaət edən addımdır.",
    [
        S("Addım-addım",
          "1) Link işığı və interfeys statusu (connected / notconnect / err-disabled / disabled).\n2) show interfaces: \"is up, line protocol is up\"? Sürət/duplex.\n3) Sayğaclar: CRC, input errors, runts, giants, late collisions — sayğacları sıfırlayıb (clear counters) artıb-artmadığını izləyin.\n"
          "4) Kabel testi: kabel tester və ya switch-in TDR funksiyası (test cable-diagnostics tdr interface gi1/0/5) — açıq/qısa qapanmış cüt və məsafə.\n5) Başqa port/kabel/patch kord ilə əvəzləmə (swap test).\n6) Dəyişikliyi və nəticəni sənədləşdirmək.",
          table=[["Simptom", "Ehtimal səbəb"], ["notconnect", "Kabel qoşulmayıb/qırılıb, cihaz sönülüdür"], ["err-disabled", "Port security, BPDU guard, link flap"], ["CRC artır", "Kabel, konnektor, EMI, duplex mismatch"],
                 ["late collisions", "Duplex mismatch, çox uzun kabel"], ["Link 100 Mbit/s-də (1G gözlənirdi)", "Bir cüt zədəlidir (1G 4 cüt istifadə edir)"], ["Link tez-tez up/down (flap)", "Zəif konnektor, PoE problemi, NIC enerji qənaəti"]],
          code="SW1# show interfaces gi1/0/5 | include line protocol|duplex|CRC|collisions\nGigabitEthernet1/0/5 is up, line protocol is up (connected)\n  Full-duplex, 100Mb/s, media type is 10/100/1000BaseTX\n     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored\nSW1# test cable-diagnostics tdr interface gi1/0/5\nSW1# show cable-diagnostics tdr interface gi1/0/5\nGi1/0/5  auto  Pair A  42 m  Normal | Pair B  42 m  Normal | Pair C  17 m  Open | Pair D  42 m  Normal"),
        S("SOC baxışı: fiziki hadisələr loglarda",
          "%LINK-3-UPDOWN və %LINEPROTO-5-UPDOWN — port qalxdı/düşdü. Gecə istifadə olunmayan portda link up — yeni cihaz qoşulub (rogue device, LAN tap, \"drop box\"). Eyni portda MAC dəyişikliyi — cihaz əvəz edilib. İstifadə olunmayan portlar shutdown + qeyd olunmuş VLAN-da saxlanılmalıdır.",
          note="Modul 4-də port security və Modul 15-də DTP hadisələri ilə bu loglar birləşir: fiziki qat hadisəsi çox vaxt təhlükəsizlik insidentinin ilk izidir.", kind="soc"),
    ],
    [
        Q("q1", "1 Gbit/s gözlənən link 100 Mbit/s-də qalxır. Ehtimal səbəb?", ["DNS", "Kabelin bir cütü zədəlidir (1G 4 cüt tələb edir)", "VLAN səhvdir", "DHCP"], 1, "100 Mbit/s 2 cütlə işləyir."),
        Q("q2", "TDR testi \"Pair C 17 m Open\" göstərir. Nə deməkdir?", ["Hər şey normaldır", "C cütü 17 m-də qırılıb/açıqdır", "17 m kabel lazımdır", "Port söndürülüb"], 1, "Qırılma yeri."),
        Q("q3", "Gecə 02:00-da istifadə olunmayan konfrans otağı portunda %LINK-3-UPDOWN up. Nə edirsiniz?", ["Heç nə", "Hansı MAC/cihaz qoşulduğunu yoxlamaq, portu izləmək və şübhəlidirsə bağlamaq", "Switch-i yenidən başlatmaq", "DNS"], 1, "Rogue device ehtimalı."),
    ],
)

LESSONS = (ETHERNET, SIGNALS, CABLES, CABLING, OTHER_MEDIA, FIBER, DUPLEX, PHYS_OPS, TROUBLE)

FAQ = (
    ("Bu gün Cross-Over kabel hələ də lazımdırmı?", "Real avadanlıqda Auto-MDIX sayəsində əksər hallarda yox. Amma (1) köhnə cihazlarda, (2) Packet Tracer-də, (3) imtahanlarda qaydanı bilmək lazımdır. Qayda: eyni qrup → Cross-Over, fərqli qrup → Straight-Through."),
    ("T568A, yoxsa T568B istifadə edim?", "İkisi də işləyir; vacib olan bir bina daxilində eyni standartdan istifadə etməkdir. Praktikada T568B daha geniş yayılıb. Straight-Through kabelin hər iki ucu eyni, Cross-Over-in isə bir ucu A, digəri B olur."),
    ("Kabeli 100 metrdən uzun çəksəm nə olur?", "Siqnal zəifləyir (attenuation), CRC xətaları və link itkiləri başlayır, link ümumiyyətlə qalxmaya bilər. Uzun məsafə üçün araya switch qoyulur və ya fiber istifadə olunur."),
    ("Multi-mode və single-mode fiber-i bir-birinə qoşmaq olarmı?", "Xeyr — nüvə diametrləri və işıq mənbələri fərqlidir, ciddi itki yaranır. Hər iki ucda eyni növ fiber və uyğun SFP modulu olmalıdır."),
    ("Duplex-i əl ilə təyin etmək lazımdırmı?", "Müasir avadanlıqda hər iki tərəfi Auto saxlamaq ən yaxşısıdır. Bir tərəfi əl ilə full, digərini Auto qoymaq klassik duplex mismatch səbəbidir: Auto tərəf qarşı tərəfi aşkar edə bilməyib half seçir."),
    ("MTU 1500-dən böyük ola bilərmi?", "Bəli, data mərkəzlərində jumbo frame-lər (9000 bayt) istifadə olunur. Amma bütün yol boyu bütün cihazlar eyni MTU-nu dəstəkləməlidir, əks halda böyük paketlər atılır və ya fraqmentə bölünür."),
)

LAB = (
    T("p1", "cli", "SW1-də show interfaces fa0/10: port hansı sürətdə işləyir?", accept=("10mb/s", "10 mb/s", "10", "10mbps", "10 mbps"),
      hint="SW1# show interfaces fa0/10", explanation="Half-duplex, 10Mb/s — port əl ilə 10 Mbps/half-a sabitlənib."),
    T("p2", "cli", "Eyni çıxışda neçə late collision var?", accept=("37",), hint="show interfaces fa0/10 → late collision",
      explanation="37 late collision və 112 CRC — duplex mismatch-in klassik əlamətləri."),
    T("p3", "cli", "Fa0/10-un problemini düzəltmək üçün ən düzgün addım hansıdır?",
      options=("Kabeli cross-over ilə əvəz etmək", "Hər iki tərəfdə duplex və speed-i auto etmək (interface fa0/10 → duplex auto → speed auto)", "Portu shutdown etmək", "VLAN-ı dəyişmək"), correct=1,
      explanation="Mismatch-i aradan qaldırmaq üçün hər iki tərəf eyni rejimə (ən yaxşısı auto) gətirilir; sonra clear counters ilə sayğaclar izlənilir."),
    T("p4", "cli", "show interfaces status: Gi0/1 uplink portunun sürəti nədir?", accept=("1000", "a-1000", "1000mb/s", "1 gbps", "1gbps"),
      hint="SW1# show interfaces status", explanation="Gi0/1 — a-full a-1000: GigabitEthernet, avtomatik danışılmış 1 Gbps full duplex."),
    T("p5", "cli", "show interfaces status: Fa0/7-nin statusu nədir?", accept=("notconnect", "not connect", "not connected"),
      hint="SW1# show interfaces status", explanation="notconnect — port açıqdır (shutdown deyil), amma kabel qoşulmayıb. İstifadə olunmursa, shutdown edilməlidir."),
    T("p6", "capture", "Paket 1-in Ethernet başlığında Type dəyəri nədir?", accept=("0x0806", "arp", "arp (0x0806)", "0806"),
      hint="Paket 1 → Ethernet II → Type", explanation="0x0806 — ARP. IPv4 olsaydı 0x0800 olardı."),
    T("p7", "evidence", "PC-ni birbaşa (switch olmadan) router-in Gi0/0 portuna qoşursunuz (Packet Tracer). Hansı kabel?",
      options=("Copper Straight-Through", "Copper Cross-Over", "Console", "Fiber"), correct=1, explanation="PC və router eyni qrupdadır (L3 cihazları) — Cross-Over."),
    T("p8", "evidence", "Switch ↔ router üçün hansı kabel?", options=("Copper Straight-Through", "Copper Cross-Over", "Serial DCE", "Rollover"), correct=0,
      explanation="Switch (qrup 2) və router (qrup 1) fərqli qruplardır — Straight-Through."),
    T("p9", "evidence", "İki bina arasında 8 km məsafə var. Hansı media?", options=("UTP Cat6a", "Multi-mode fiber", "Single-mode fiber", "Wi-Fi"), correct=2,
      explanation="Onlarla km üçün lazerli single-mode fiber."),
    T("p10", "evidence", "Serial linkdə R1 DCE tərəfdir. clock rate əmri harada yazılır?", options=("R1-də", "R2-də (DTE)", "Hər ikisində", "Switch-də"), correct=0,
      explanation="Saat siqnalını DCE verir — clock rate R1-də yazılır."),
    T("p11", "evidence", "TDR nəticəsinə görə kabelin problemi harada və hansı cütdədir? (məsafəni metrlə yazın)", "Pair C 17 m-də Open — kabel ~17 m-də zədələnib (məs. mebel altında əzilib); 1G link buna görə 100 Mbit/s-ə düşür.",
      accept=("17", "17 m", "17m"), evidence="SW1# show cable-diagnostics tdr interface gi1/0/5\nInterface Speed Local pair Pair length  Remote pair Pair status\nGi1/0/5   100M  Pair A     42  +/- 2 m Pair A      Normal\n                Pair B     42  +/- 2 m Pair B      Normal\n                Pair C     17  +/- 2 m Pair C      Open\n                Pair D     42  +/- 2 m Pair D      Normal"),
    T("p12", "evidence", "Transiver çıxışına görə Te1/0/49 linkində problem nədir?", "Rx Power −19.8 dBm — normal aralıqdan (−3…−10 dBm) çox aşağı: çirkli konnektor, əyilmə və ya uyğunsuz modul. Tx normaldır.",
      options=("Temperatur yüksəkdir", "Qəbul edilən optik güc (Rx) çox aşağıdır", "Gərginlik səhvdir", "Problem yoxdur"), correct=1,
      evidence="SW-CORE# show interfaces te1/0/49 transceiver\n           Temperature  Voltage  Tx Power  Rx Power\nTe1/0/49   34.1 C       3.29 V   -2.4 dBm  -19.8 dBm\nTe1/0/50   33.8 C       3.30 V   -2.3 dBm  -4.1 dBm"),
    T("p13", "evidence", "Gecə bu loglar görünür. Ən uyğun reaksiya?", "Istifadə olunmayan portda gecə link up və yeni MAC — rogue device şübhəsi: MAC/vendor-u yoxlamaq, fiziki yoxlama, portu bağlamaq, eskalasiya.",
      options=("Heç nə — link up normaldır", "Rogue cihaz şübhəsi: MAC-ı və otağı yoxlamaq, portu shutdown etmək, eskalasiya", "Switch-i yenidən başlatmaq", "DHCP-ni söndürmək"), correct=1,
      evidence="*Dec 15 02:14:51: %LINK-3-UPDOWN: Interface FastEthernet0/23, changed state to up\n*Dec 15 02:14:52: %LINEPROTO-5-UPDOWN: Line protocol on Interface FastEthernet0/23, changed state to up\nSW1# show mac address-table interface fa0/23\n  10    b827.eb4a.1c90    DYNAMIC     Fa0/23     (OUI: Raspberry Pi Foundation)\nQeyd: Fa0/23 — anbar otağı, port inventarda \"istifadə olunmur\""),
)

SOC = Soc(
    "\"Mühasibatda şəbəkə dözülməz dərəcədə yavaşdır\" — hücum, yoxsa fiziki problem?",
    "Mühasibat şöbəsi (otaq 7) bütün səhər şəbəkənin yavaşlığından şikayət edir; fayllar dəqiqələrlə açılır. Rəhbər \"bəlkə bizi hack ediblər, DoS hücumudur?\" deyə soruşur. Sübutlara baxıb hadisəni qiymətləndirin. Bütün məlumatlar sintetikdir.",
    (
        ("SW1 — show interfaces fa0/10", "FastEthernet0/10 is up, line protocol is up (connected)\n  Description: OTAQ-7 PRINTER-PC\n  Half-duplex, 10Mb/s\n     112 input errors, 112 CRC, 0 frame\n     214 collisions, 37 late collision"),
        ("PC-PRINT (otaq 7) — şəbəkə kartı", "Ethernet adapter: Speed/Duplex = 100 Mbps Full Duplex (manually set)"),
        ("SW1 running-config", "interface FastEthernet0/10\n description OTAQ-7 PRINTER-PC\n speed 10\n duplex half"),
        ("Change ticket", "CHG-0977 (dünən 17:40): \"Köhnə printer üçün Fa0/10 port sürəti 10/half-a sabitləndi\" — texnik R. Həsənov."),
        ("NetFlow (otaq 7 subnet, 09:00–11:00)", "Ümumi trafik: 1.2 GB (adi gün: 1.1 GB). Xarici IP-lərdən qeyri-adi gələn trafik yoxdur. Ən çox trafik: fayl server 192.168.20.30 (SMB)."),
    ),
    (
        T("s1", "evidence", "Əsas texniki səbəb nədir?", options=("DoS hücumu", "Duplex mismatch: switch half/10, PC full/100", "DNS server işləmir", "IP konflikti"), correct=1,
          explanation="Switch portu half/10, PC isə full/100-ə əl ilə sabitlənib — late collision və CRC xətaları bunun əlamətidir."),
        T("s2", "evidence", "Hansı sayğac duplex mismatch-i ən dəqiq göstərir?", options=("214 collisions", "37 late collision", "Description sətri", "line protocol is up"), correct=1,
          explanation="Late collision full-duplex tərəfin half-duplex tərəfə \"gec\" müdaxiləsidir; mismatch-in ən xarakterik əlamətidir."),
        T("s3", "evidence", "Bu hadisə hücumdur, yoxsa səhv konfiqurasiya?", options=("Hücum — trafik artıb", "Səhv konfiqurasiya — CHG-0977 ilə üst-üstə düşür, trafik həcmi normaldır, xarici mənbə yoxdur", "Hücum — CRC xətaları zərərli proqramdan gəlir", "Müəyyən etmək mümkün deyil"), correct=1,
          explanation="NetFlow həcmi normaldır, xarici qeyri-adi trafik yoxdur, dəyişiklik ticket-i səbəbi izah edir."),
        T("s4", "evidence", "Dəyişikliyi kim edib (ticket-ə görə)?", accept=("r. həsənov", "r.həsənov", "həsənov", "r hasanov", "hasanov", "r. hasanov"),
          explanation="CHG-0977 — texnik R. Həsənov. Düzəliş onunla koordinasiya edilməlidir."),
        T("s5", "evidence", "Düzgün həll hansıdır?", options=("PC-ni şəbəkədən ayırmaq", "Fa0/10-da speed auto / duplex auto, PC-də də Auto; sonra clear counters və müşahidə", "Firewall-da otaq 7-ni bloklamaq", "Switch-i dəyişmək"), correct=1,
          explanation="Hər iki tərəf eyni rejimə gətirilir; köhnə printer həqiqətən 10/half tələb edirsə, ayrıca porta qoşulur və PC portu auto qalır."),
    ),
    "Səbəbi, sübutları, bunun niyə hücum olmadığını və həll addımlarını 3–5 cümlə ilə yazın.",
    "Yavaşlığın səbəbi SW1 Fa0/10-da duplex mismatch-dir: port dünən (CHG-0977, R. Həsənov) 10 Mbps/half-a sabitlənib, PC isə 100 Mbps/full-a əl ilə qurulub. Sübut: show interfaces-də 37 late collision, 112 CRC və 214 collision. "
    "NetFlow-da trafik həcmi normaldır və xarici mənbədən qeyri-adi trafik yoxdur, ona görə bu DoS hücumu deyil, konfiqurasiya səhvidir. Həll: Fa0/10-da speed/duplex auto (və PC-də Auto), clear counters, sonra sayğacların artmadığını yoxlamaq; köhnə printer üçün ayrıca port ayırmaq.",
    ("Duplex mismatch", "late collision / CRC", "CHG-0977", "NetFlow normal", "Hücum deyil", "speed/duplex auto", "clear counters"),
)

MODULE = TrackModule(
    key="physical-ethernet", num=3, category="basics", title="Physical Layer & Ethernet", title_az="Fiziki qat və Ethernet", icon="🔌",
    summary="Ethernet (802.3) və frame quruluşu, MTU, UTP/Cat kateqoriyaları, Straight-Through və Cross-Over, T568A/B, Auto-MDIX, fiber (MMF/SMF), serial DCE/DTE, console, duplex və CSMA/CD, interfeys sayğacları, PoE, fiziki təhlükəsizlik.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=_V1.capture, cli="sw1", soc=SOC,
    real_tools=(
        ("Cisco IOS", "show interfaces <port>", "Duplex, speed, CRC, collisions"),
        ("Cisco IOS", "show interfaces status", "Bütün portların status/duplex/speed cədvəli"),
        ("Cisco IOS", "show power inline", "PoE istehlakı"),
        ("Windows", "Get-NetAdapter | fl Name,LinkSpeed,FullDuplex", "Kompüterin kart sürəti və duplex-i (PowerShell)"),
        ("Linux", "ethtool eth0", "Sürət, duplex, auto-negotiation"),
        ("Wireshark", "eth.type == 0x0806", "EtherType-a görə filtr"),
    ),
)

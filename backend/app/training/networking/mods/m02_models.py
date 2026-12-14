"""Module 2: OSI and TCP/IP models (from the artifact topic 1, sub-topics 13-15, plus layer-by-layer lessons)."""
from __future__ import annotations

from app.training.networking.content_a import FOUNDATIONS as _V1
from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.track import Soc, TrackModule

OSI_TABLE = [["#", "Layer", "Əsas funksiya", "PDU", "Protokollar / standartlar", "Cihaz / komponent", "Real nümunə"],
             ["7", "Application (Tətbiq)", "İstifadəçi proqramlarına şəbəkə xidməti vermək", "Data", "HTTP, HTTPS, DNS, DHCP, SMTP, POP3, IMAP, FTP, SSH, Telnet", "Brauzer, mail client, server proqramı", "Brauzer GET / sorğusu yaradır"],
             ["6", "Presentation (Təqdimat)", "Format, kodlaşdırma, sıxılma, şifrələmə", "Data", "TLS/SSL (qismən), ASCII, UTF-8, JPEG, MP4", "—", "Mətn UTF-8-ə çevrilir, HTTPS-də şifrələnir"],
             ["5", "Session (Sessiya)", "Sessiyanı açmaq, saxlamaq, bağlamaq", "Data", "NetBIOS, RPC, sessiya idarəsi", "—", "Video zəng sessiyası qırılanda bərpa"],
             ["4", "Transport (Nəqliyyat)", "Proseslər arası çatdırılma, portlar, etibarlılıq, seqmentləşdirmə", "Segment / Datagram", "TCP, UDP", "Firewall (port filtr)", "Source port 50123 → Destination port 443"],
             ["3", "Network (Şəbəkə)", "Məntiqi ünvanlama və şəbəkələr arası yol seçimi (routing)", "Packet", "IPv4, IPv6, ICMP, OSPF, RIP", "Router, L3 switch", "192.168.1.10 → 10.10.10.3"],
             ["2", "Data Link (Kanal)", "Lokal seqmentdə frame çatdırılması, MAC ünvanlama, səhv aşkarlama (FCS)", "Frame", "Ethernet (802.3), Wi-Fi (802.11), ARP, 802.1Q, PPP", "Switch, NIC, access point", "Source MAC → Destination MAC"],
             ["1", "Physical (Fiziki)", "Bitləri siqnala çevirmək və ötürmək", "Bits", "UTP, fiber, radio, RJ-45, 1000BASE-T", "Hub, kabel, repeater, konnektor", "Kabeldə elektrik impulsları"]]

OSI_INTRO = L(
    "osi", "OSI modeli — 7 qat",
    "OSI 7 qatdır: Application, Presentation, Session, Transport, Network, Data Link, Physical. Hər qatın öz işi və öz başlığı var.",
    [
        S("OSI nə üçündür?",
          "OSI (Open Systems Interconnection) modeli şəbəkə kommunikasiyasını 7 məntiqi təbəqəyə (layer) bölən konseptual modeldir. Məqsədi mürəkkəb prosesi hissələrə ayırmaq, hər hissənin vəzifəsini dəqiqləşdirmək, müxtəlif istehsalçıların cihazlarının uyğunluğunu təmin etmək və problemləri sistemli axtarmaqdır (troubleshooting).\n"
          "Yadda saxlamaq üçün (yuxarıdan aşağı, ingiliscə): All People Seem To Need Data Processing.",
          "OSI çoxmərtəbəli binadır: hər mərtəbədə bir şöbə öz işini görür və yalnız qonşu mərtəbələrlə danışır.",
          "Kargo şirkətində bir nəfər məktubu yazır, digəri qablaşdırır, üçüncüsü ünvan yazır, dördüncüsü maşına yükləyir. Hər kəs yalnız öz addımına cavabdehdir.",
          table=OSI_TABLE),
    ],
    [
        Q("q1", "OSI modelində neçə qat var?", ["4", "5", "7", "9"], 2, "OSI 7 qatlı modeldir."),
        Q("q2", "Router hansı qatda işləyir?", ["Layer 1", "Layer 2", "Layer 3", "Layer 7"], 2, "Router IP ünvanları ilə yol seçir — Network (Layer 3)."),
        Q("q3", "Layer 2-nin PDU adı nədir?", ["Packet", "Segment", "Frame", "Bits"], 2, "Data Link qatında məlumat frame adlanır."),
    ],
)

LAYERS_TOP = L(
    "layers-765", "Yuxarı qatlar: Application, Presentation, Session",
    "L7 tətbiqin şəbəkə ilə danışdığı protokollardır, L6 format və şifrələmədir, L5 isə sessiyanı idarə edir.",
    [
        S("L7 Application",
          "Bu qat istifadəçinin \"gördüyü\" qat deyil. Tətbiqin şəbəkə ilə danışdığı protokollardır. Brauzer özü proqramdır, şəbəkə ilə isə HTTP protokolu ilə danışır.",
          "Brauzer adamdır, HTTP isə onun danışdığı dildir.",
          "Outlook (proqram) məktubu SMTP (Application protokolu) ilə göndərir."),
        S("L6 Presentation",
          "Bu qat \"tərcüməçi\"dir: məlumatın hər iki tərəfdə eyni formatda başa düşülməsini təmin edir, onu sıxır (gzip) və şifrələyir.",
          "İki fərqli dildə danışan adam arasında tərcüməçi.",
          "Saytdan gələn mətn UTF-8-də kodlaşdırılır ki, Azərbaycan hərfləri (ə, ş, ğ) düzgün görünsün."),
        S("L5 Session",
          "Bu qat \"dialoq meneceri\"dir: kim nə vaxt danışır, sessiya harada qaldı, uzun yükləmələrdə yoxlama nöqtələri (checkpoint).",
          "Telefon danışığında \"xətt kəsildi, qaldığımız yerdən davam edək\" deyən operator.",
          "Video zəng internet bir saniyəlik kəsiləndə yenidən bərpa olunur."),
    ],
    [
        Q("q1", "Şifrələmə və kodlaşdırma (UTF-8) hansı qatın işidir?", ["Application", "Presentation", "Session", "Transport"], 1, "Format, kodlaşdırma, sıxılma və şifrələmə Presentation (L6) qatının işidir."),
        Q("q2", "HTTP, DNS və SMTP hansı qatın protokollarıdır?", ["Application", "Transport", "Network", "Data Link"], 0, "Bunlar Application (L7) protokollarıdır."),
        Q("q3", "Sessiyanı açıb-bağlayan və bərpa edən qat hansıdır?", ["Physical", "Session", "Network", "Presentation"], 1, "Session (L5) dialoqu idarə edir."),
    ],
)

LAYERS_MID = L(
    "layers-43", "Transport və Network qatları",
    "L4 məlumatı seqmentlərə bölür və portlarla proqramları ayırır. L3 IP ünvanları və routing ilə paketin yolunu seçir.",
    [
        S("L4 Transport",
          "Böyük məlumatı seqmentlərə bölür, portlarla proqramları fərqləndirir. TCP-də ACK, retransmission və axın nəzarəti də bu qatdadır. Ətraflı: 8-ci modul.",
          "Böyük yükü qutulara bölüb hər qutunu nömrələyən anbar.",
          "100 MB-lıq faylı yükləyəndə o, minlərlə kiçik seqmentə bölünür və sizdə yenidən yığılır."),
        S("L3 Network",
          "IP ünvanları və routing: paketin şəbəkələr arasında hansı yolla gedəcəyi. TTL sahəsi paketin sonsuz dövr etməsinin qarşısını alır. Ətraflı: 5, 6, 7-ci modullar.",
          "Şəhərlərarası yol xəritəsi: paket hansı şəhərdən keçib hara gedəcək.",
          "tracert www.example.com yolun hər router-ini (hop) göstərir — bu, L3-ün işidir."),
    ],
    [
        Q("q1", "Port nömrələri hansı qatda istifadə olunur?", ["Layer 2", "Layer 3", "Layer 4", "Layer 7"], 2, "Portlar Transport (L4) qatına aiddir."),
        Q("q2", "TTL sahəsi hansı qatın başlığındadır və nə üçündür?", ["L2, səhv yoxlaması üçün", "L3, paketin sonsuz dövrünün qarşısını almaq üçün", "L4, portları saymaq üçün", "L7, sessiya üçün"], 1, "TTL IP (L3) başlığındadır, hər router onu 1 azaldır, 0 olanda paket atılır."),
        Q("q3", "Transport qatının PDU adı nədir?", ["Frame", "Packet", "Segment / Datagram", "Bits"], 2, "TCP-də segment, UDP-də datagram adlanır."),
    ],
)

LAYERS_LOW = L(
    "layers-21", "Data Link və Physical qatları",
    "L2 paketi frame-ə qoyur (MAC ünvanları və FCS) və yalnız bir lokal seqmentdə işləyir. L1 bitləri elektrik, işıq və ya radio siqnalına çevirir.",
    [
        S("L2 Data Link",
          "Paketi frame-ə qoyur: başına MAC ünvanları, sonuna FCS (Frame Check Sequence — CRC səhv yoxlaması) əlavə olunur. Yalnız bir lokal seqment daxilində işləyir. Ətraflı: 3 və 4-cü modullar.",
          "Bağlamanın üstünə \"bu binadan qonşu binaya\" etiketi və möhür vurulur.",
          "Switch MAC ünvanına baxıb frame-i yalnız lazım olan porta göndərir."),
        S("L1 Physical",
          "Kabellər, konnektorlar, gərginlik səviyyələri, işıq impulsları, radio tezlikləri, sürət (100 Mbps, 1 Gbps). Bu qat məzmunu \"başa düşmür\", yalnız bitləri daşıyır.",
          "Yol özüdür: üstündən nə daşındığını bilmir.",
          "Kabel çıxıbsa, heç bir yuxarı qat işləməyəcək. Troubleshooting həmişə \"kabel taxılıbmı, işıq yanırmı?\" sualından başlayır."),
    ],
    [
        Q("q1", "FCS (CRC) nə üçündür?", ["Şifrələmə", "Frame-də səhv aşkarlama", "Routing", "Port seçimi"], 1, "FCS frame-in yolda zədələnib-zədələnmədiyini yoxlamaq üçündür."),
        Q("q2", "Hub hansı qatın cihazıdır?", ["Physical", "Data Link", "Network", "Transport"], 0, "Hub bitləri sadəcə təkrarlayır — Physical (L1)."),
        Q("q3", "Kompüterdə şəbəkə kabelinin işığı yanmır. Bu, hansı qatın problemidir?", ["Layer 1", "Layer 3", "Layer 4", "Layer 7"], 0, "Link işığının olmaması fiziki qat problemidir."),
    ],
)

TCPIP = L(
    "tcpip", "TCP/IP modeli və OSI ilə müqayisə",
    "TCP/IP 4 qatdır: Application (OSI 5–7), Transport (4), Internet (3), Network Access (1–2). Praktikada TCP/IP işləyir, OSI isə izah üçündür.",
    [
        S("Real model: TCP/IP",
          "TCP/IP modeli internetin real işlədiyi praktiki modeldir (DoD modeli də deyilir). OSI daha çox öyrənmə və troubleshooting üçün \"xəritə\"dir.\n"
          "Yaddaş açarı: OSI-nin yuxarı 3 qatı (Application, Presentation, Session) TCP/IP-də 1 Application qatıdır. Aşağı 2 qatı (Data Link, Physical) 1 Network Access qatıdır. Ortadakı Transport və Network eyni qalır.",
          "OSI ətraflı ensiklopediyadır, TCP/IP isə cibdə gəzdirilən qısa kitabça.",
          "Mühəndislər \"L7 problemi\" deyəndə OSI-dən, \"TCP/IP stack\" deyəndə isə real işləyən protokol dəstindən danışırlar.",
          table=[["OSI (7 layer)", "TCP/IP (4 layer)", "Yenilənmiş TCP/IP (5 layer)", "Protokol nümunələri", "PDU"],
                 ["7 Application / 6 Presentation / 5 Session", "Application", "Application", "HTTP, HTTPS, DNS, DHCP, SMTP, POP3, IMAP, FTP, SSH", "Data"],
                 ["4 Transport", "Transport", "Transport", "TCP, UDP", "Segment / Datagram"],
                 ["3 Network", "Internet", "Network", "IPv4, IPv6, ICMP", "Packet"],
                 ["2 Data Link", "Network Access (Link)", "Data Link", "Ethernet, Wi-Fi, ARP", "Frame"],
                 ["1 Physical", "Network Access (Link)", "Physical", "UTP, fiber, radio", "Bits"]]),
        S("ARP və ICMP hansı qatdadır?",
          "ARP Layer 2 ilə Layer 3 arasında \"körpü\"dür: Ethernet frame-in içində daşınır (EtherType 0x0806), amma vəzifəsi IP (L3) ünvanını MAC (L2) ünvanına çevirməkdir. Bəzi mənbələr onu L2, bəziləri \"L2.5\" adlandırır. "
          "ICMP isə IP paketinin içində daşınsa da, Layer 3 protokolu sayılır.",
          "ARP iki şöbə arasında tərcüməçidir: \"bu ünvan (IP) hansı qapıdır (MAC)?\"",
          "ping (ICMP) portu yoxdur, ona görə \"ping işləyir, amma sayt açılmır\" vəziyyəti mümkündür: L3 işləyir, problem yuxarı qatdadır."),
    ],
    [
        Q("q1", "TCP/IP modelinin Application qatı OSI-nin hansı qatlarını əhatə edir?", ["Yalnız 7", "5, 6 və 7", "4 və 7", "1 və 2"], 1, "TCP/IP Application qatı OSI-nin Session, Presentation və Application qatlarını birləşdirir."),
        Q("q2", "OSI-nin Network qatı TCP/IP-də necə adlanır?", ["Network Access", "Internet", "Transport", "Link"], 1, "OSI Layer 3 TCP/IP-də Internet qatıdır."),
        Q("q3", "ARP-nin Ethernet frame-dəki EtherType dəyəri hansıdır?", ["0x0800", "0x0806", "0x86DD", "0x8100"], 1, "0x0806 ARP-dir. 0x0800 IPv4, 0x86DD IPv6, 0x8100 isə 802.1Q VLAN tag-ıdır."),
    ],
    [PT("t1-m", "OSI Model tabında qatları oxu", "ok", [
        ("sim", "Simulation → filter: ICMP. PC0-dan ping 192.168.1.20."),
        ("sim", "Event List-də PC0-dakı ilk ICMP zərfinə klikləyin → OSI Model tabı."),
        ("look", "Out Layers sütunu: Layer 3 (IP), Layer 2 (Ethernet II), Layer 1 (Port FastEthernet0). ICMP-də Layer 4 və 7 boşdur — çünki ping tətbiq/port istifadə etmir."),
        ("do", "Sonra HTTP paketi üçün eynisini edin (Web Browser ilə)."),
        ("look", "HTTP paketində Layer 7 (HTTP) və Layer 4 (TCP, portlar) da doludur."),
    ], "Hər protokolun bütün 7 qatı işlətmədiyini gördünüz: ICMP L3-də, HTTP isə L7-yə qədər."),
     PT("t1-n", "PT-nin OSI görünüşünü TCP/IP-yə çevir", "ok", [
        ("sim", "Əvvəlki tapşırığın HTTP paketində OSI Model tabını açın."),
        ("look", "Layer 7 (HTTP) → TCP/IP Application; Layer 4 (TCP) → Transport; Layer 3 (IP) → Internet; Layer 2+1 (Ethernet, port) → Network Access."),
        ("check", "Kağıza 2 sütun çəkin (OSI | TCP/IP) və PT-də gördüyünüz hər qatı uyğun sütuna yazın."),
     ], "PT OSI qatlarını göstərir, siz isə onları TCP/IP-nin 4 qatına bağladınız.")],
)

ENCAP = L(
    "encap", "Encapsulation və decapsulation",
    "Göndərən tərəf məlumatı başlıqlarla bükür (encapsulation), qəbul edən tərəf isə açır (decapsulation) — matryoşka kimi.",
    [
        S("Başlıqlar bir-birinin içində",
          "Encapsulation (qablaşdırma) məlumat göndərilərkən yuxarıdan aşağı hər layer-in öz başlığını (header) əlavə etməsidir. Decapsulation qəbul edən tərəfdə aşağıdan yuxarı başlıqların bir-bir oxunub çıxarılmasıdır.",
          "Hədiyyəni (DATA) qutuya qoyub üstünə \"Mənzil 443\" yazırsınız (TCP). Sonra böyük qutuya qoyub \"Bakı, Nizami küç. 10\" yazırsınız (IP). Sonra kuryer çantasına qoyub \"Kuryer Əli → Kuryer Vəli\" yazırsınız (Ethernet). Alan tərəf əks ardıcıllıqla açır.",
          "Saytı açanda brauzerin GET sorğusu kabelə düşməzdən əvvəl üç başlıq (TCP, IP, Ethernet) və FCS alır.",
          code="L7  DATA                              \"GET /index.html\"\nL4  [TCP hdr][DATA]                   = SEGMENT  (portlar, seq)\nL3  [IP hdr][TCP hdr][DATA]           = PACKET   (IP ünvanlar, TTL)\nL2  [ETH hdr][IP][TCP][DATA][FCS]     = FRAME    (MAC ünvanlar)\nL1  0101101001110010110100101011100   = BITS"),
        S("Addım-addım",
          "• Tətbiq (brauzer) DATA yaradır.\n• L6 formatlayır və ya şifrələyir, L5 sessiyanı idarə edir.\n• L4 TCP başlığını (portlar 49152 → 80) əlavə edir → Segment.\n• L3 IP başlığını (192.168.1.10 → 192.168.1.20) əlavə edir → Packet.\n"
          "• L2 Ethernet başlığını (MAC-lar) və FCS əlavə edir → Frame.\n• L1 bitləri siqnala çevirir və kabelə ötürür.\n"
          "• Qəbul edən tərəf L1 → L7 istiqamətində hər başlığı yoxlayıb çıxarır: MAC mənimdir? → IP mənimdir? → port hansı proqramındır? → tətbiq məlumatı oxuyur.",
          "Hər qat \"bu mənə aiddirmi?\" soruşur. Cavab \"bəli\"dirsə, öz zərfini açıb içini yuxarı verir.",
          "Switch zərfin yalnız ən üst qatına (Ethernet) baxır, router bir qat dərinə (IP), firewall isə daha dərinə (portlar).",
          note="SOC baxışı: Wireshark-da paketə klikləyəndə gördüyünüz \"Ethernet II → Internet Protocol → TCP → HTTP\" ağacı məhz encapsulation-ın açılmış görünüşüdür.", kind="soc"),
    ],
    [
        Q("q1", "Encapsulation zamanı hansı başlıq ən son (ən xaricdə) əlavə olunur?", ["TCP", "IP", "Ethernet (L2)", "HTTP"], 2, "Aşağı qatlar başlığı sonra əlavə edir. Ən xarici başlıq Data Link (Ethernet) başlığıdır."),
        Q("q2", "Qəbul edən tərəf başlıqları hansı ardıcıllıqla açır?", ["L7 → L1", "L1 → L7", "Təsadüfi", "Yalnız L3-ü açır"], 1, "Decapsulation aşağıdan yuxarı gedir: bitlər → frame → packet → segment → data."),
        Q("q3", "FCS frame-in harasında yerləşir?", ["Başlanğıcında", "Sonunda (trailer)", "IP başlığında", "TCP başlığında"], 1, "FCS frame-in sonuna (trailer) əlavə olunur."),
    ],
    [PT("t1-o", "Inbound və Outbound PDU-nu müqayisə et", "ok", [
        ("sim", "Simulation → HTTP filtri. PC0 brauzerdən http://192.168.1.100."),
        ("sim", "HTTP paketi Server0-a çatanda zərfə klikləyin."),
        ("look", "OSI Model tabında In Layers (aşağıdan yuxarı açılma = decapsulation) və Out Layers (cavab üçün yuxarıdan aşağı bükülmə = encapsulation) sütunlarını müqayisə edin."),
        ("look", "Inbound PDU Details tabında başlıqlar ardıcıllığını görün: Ethernet II → IP → TCP → HTTP."),
    ], "Server-də gələn paket aşağıdan yuxarı açılır, cavab isə yuxarıdan aşağı bükülür.")],
)

PDU = L(
    "pdu", "Data, Segment, Packet, Frame, Bits",
    "Hər qatda PDU-nun adı fərqlidir: Data (L7) → Segment (L4) → Packet (L3) → Frame (L2) → Bits (L1).",
    [
        S("PDU adları",
          "Bir cümlə ilə: \"Switch frame ötürür, router packet yönləndirir, TCP segment göndərir, kabel bit daşıyır.\"",
          "Eyni yük anbarda \"qutu\", maşında \"palet\", gəmidə \"konteyner\" adlanır — hansı səviyyədə olduğuna görə.",
          "Mühəndis \"frame-lər itir\" deyirsə, problem L2-dədir (kabel, switch). \"Packet-lər itir\" deyirsə, L3-dədir (routing).",
          table=[["PDU", "Layer", "Nəyi ehtiva edir?", "Əsas ünvan"],
                 ["Data", "7–5", "Tətbiqin məlumatı (HTTP sorğusu, e-mail mətni)", "— (URL, e-mail ünvanı)"],
                 ["Segment (TCP) / Datagram (UDP)", "4", "Transport header + data", "Port nömrələri"],
                 ["Packet", "3", "IP header + segment", "IP ünvanları"],
                 ["Frame", "2", "Ethernet header + packet + FCS", "MAC ünvanları"],
                 ["Bits", "1", "0 və 1-lərin fiziki siqnalı", "—"]]),
    ],
    [
        Q("q1", "Router hansı PDU ilə işləyir?", ["Frame", "Packet", "Segment", "Bits"], 1, "Router L3 cihazıdır, packet yönləndirir."),
        Q("q2", "Port nömrələri hansı PDU-nun başlığındadır?", ["Frame", "Packet", "Segment", "Bits"], 2, "Portlar L4 başlığındadır, yəni segmentdə (və ya datagramda)."),
        Q("q3", "UDP-nin PDU-su necə adlanır?", ["Segment", "Datagram", "Frame", "Cell"], 1, "UDP-də L4 PDU-su datagram adlanır."),
    ],
    [PT("t1-p", "PDU növünü PT-də müəyyən et", "ok", [
        ("sim", "HTTP paketinin OSI Model tabında hər Layer sətrinə baxın."),
        ("look", "Layer 4-də TCP məlumatları (segment), Layer 3-də IP (packet), Layer 2-də Ethernet II (frame), Layer 1-də port (bits)."),
        ("check", "Switch0 üzərindəki zərfə klikləyin: Switch-də yalnız Layer 2 və 1 işləyir — çünki switch frame səviyyəsində qərar verir."),
    ], "Switch-də L3 qərarı yoxdur, PC və server-də isə bütün qatlar işləyir.")],
)

TROUBLESHOOT = L(
    "osi-troubleshooting", "OSI üzrə troubleshooting və hücumların qatlara görə xəritəsi",
    "Problem axtararkən OSI qatlarını ardıcıl yoxlayın: aşağıdan yuxarı (kabel → IP → port → tətbiq), yuxarıdan aşağı və ya ortadan (ping ilə L3-dən) başlayaraq. Hər qatın öz alətləri və öz hücumları var.",
    [
        S("Üç yanaşma",
          "• Bottom-up (aşağıdan yuxarı) — L1-dən başlayın: kabel, link işığı, port statusu → IP/mask → ARP → port/xidmət → tətbiq. Fiziki problem şübhəsi olanda və ya yeni quraşdırmada ən etibarlıdır.\n"
          "• Top-down (yuxarıdan aşağı) — tətbiqdən başlayın: sayt açılırmı, xəta mesajı nədir? Problem bir tətbiqə aid görünəndə.\n"
          "• Divide and conquer (ortadan) — ping ilə L3-ü yoxlayın: ping işləyirsə L1–L3 qaydasındadır, problem yuxarıdadır; işləmirsə aşağıdadır. Təcrübəli mühəndislərin ən çox istifadə etdiyi üsul.",
          "Maşın işə düşmürsə: benzin varmı (L1), akkumulyator varmı, açar düzgündürmü... Və ya əvvəlcə mühərrikin səsinə qulaq asırsınız (ortadan).",
          "\"Internet yoxdur\" şikayəti: ping 8.8.8.8 işləyir, amma ping google.com işləmir → L3 qaydasındadır, problem DNS-dədir (L7)."),
        S("Qat → simptom → alət",
          "Hər qat üçün tipik simptom və yoxlama aləti:",
          "Doğru qatı tapmaq problemin yarısını həll etməkdir.",
          table=[["Qat", "Tipik simptom", "Yoxlama aləti"],
                 ["L1 Physical", "Link işığı yoxdur, port down, CRC xətaları", "Kabel testeri, show interfaces, PT-də kabel rəngi"],
                 ["L2 Data Link", "MAC öyrənilmir, VLAN səhv, err-disabled, loop", "show mac address-table, show vlan, arp -a"],
                 ["L3 Network", "Başqa şəbəkəyə çıxmır, gateway səhv, IP konflikti", "ipconfig, ping, tracert, show ip route"],
                 ["L4 Transport", "Port bağlıdır, firewall bloklayır, bağlantı reset olur", "netstat, Test-NetConnection -Port, telnet <ip> <port>"],
                 ["L5–L7", "Sayt açılmır, DNS cavab vermir, sertifikat xətası, login olmur", "nslookup, brauzer xətası, curl, tətbiq logları"]]),
        S("Hücumlar qatlara görə",
          "SOC alertlərini də qatlara görə düşünmək faydalıdır: hansı qatda baş verir, harada görünür, kim müdafiə edir?",
          "Hər mərtəbənin öz oğrusu və öz kilidi var.",
          table=[["Qat", "Hücum nümunəsi", "Harada görünür?", "Müdafiə"],
                 ["L1", "Kabelə fiziki qoşulma, TAP, rozetkaya icazəsiz cihaz", "Switch port up/down logları", "Fiziki təhlükəsizlik, istifadə olunmayan portları bağlamaq"],
                 ["L2", "ARP spoofing, MAC flooding, VLAN hopping", "Switch logları (DAI, port-security), IDS", "DAI, DHCP Snooping, Port Security"],
                 ["L3", "IP spoofing, ICMP flood, ping sweep", "Firewall, IDS, NetFlow", "ACL, anti-spoofing (uRPF), rate limit"],
                 ["L4", "SYN flood, port scan", "Firewall, IDS (Suricata), Zeek conn.log", "SYN cookies, firewall, IPS"],
                 ["L7", "Phishing, SQL injection, DNS tunneling, brute-force login", "Proxy, WAF, DNS logları, tətbiq logları", "WAF, e-poçt filtri, MFA, DNS monitorinqi"]],
          note="\"L7 firewall\", \"L4 load balancer\", \"L3 switch\" kimi ifadələr bu xəritədən gəlir: cihaz hansı qatdakı məlumata baxıb qərar verirsə, o qatın adını daşıyır.", kind="soc"),
    ],
    [
        Q("q1", "ping 8.8.8.8 işləyir, ping google.com işləmir. Problem ən çox hansı qatdadır?", ["L1", "L2", "L3", "L7 (DNS)"], 3, "L3 əlaqə var; ad həlli (DNS, tətbiq qatı) işləmir."),
        Q("q2", "SYN flood hansı qatın hücumudur?", ["L2", "L4", "L7", "L1"], 1, "SYN flood TCP (Transport) qatındakı bağlantı qurma mexanizmindən istifadə edir."),
        Q("q3", "Divide and conquer yanaşmasında ilk addım adətən nədir?", ["Kabeli dəyişmək", "ping ilə L3-ü yoxlamaq", "Brauzeri yenidən quraşdırmaq", "Router-i reload etmək"], 1, "ping L1–L3-ün vəziyyətini bir addımda göstərir."),
        Q("q4", "ARP spoofing-ə qarşı müdafiə hansı qatda qurulur?", ["L2 (switch: DAI)", "L4", "L7", "L1"], 0, "ARP L2 protokoludur; DAI switch-də işləyir."),
    ],
)

LESSONS = (OSI_INTRO, LAYERS_TOP, LAYERS_MID, LAYERS_LOW, TCPIP, ENCAP, PDU, TROUBLESHOOT)

FAQ = (
    ("OSI modeli real həyatda istifadə olunurmu, yoxsa yalnız nəzəriyyədir?", "Protokol yığını kimi real həyatda TCP/IP işləyir. Amma OSI ortaq dil kimi hər yerdə istifadə olunur: \"L2 problemi\", \"L7 firewall\", \"L4 load balancer\", \"L3 switch\" ifadələri OSI-dən gəlir. Troubleshooting də OSI üzrə aparılır."),
    ("Qatların sırasını necə yadda saxlayım?", "Aşağıdan yuxarı (1→7) ingiliscə: \"Please Do Not Throw Sausage Pizza Away\" — Physical, Data Link, Network, Transport, Session, Presentation, Application. Ən vacibi isə hər qatın nə etdiyini və hansı ünvanla işlədiyini bilməkdir: L2 MAC, L3 IP, L4 port."),
    ("HTTPS-də şifrələmə hansı qatdadır?", "TLS ənənəvi olaraq L6 (Presentation) ilə əlaqələndirilir, amma praktikada L4 ilə L7 arasında oturur — TCP-nin üstündə, HTTP-nin altında. TCP/IP modelində isə Application qatının bir hissəsi sayılır. İmtahanlarda çox vaxt \"L6\" cavabı gözlənilir."),
    ("Switch niyə yalnız L2-də işləyir, amma \"L3 switch\" də var?", "Adi (L2) switch yalnız MAC-a baxır. L3 (multilayer) switch isə IP-yə də baxıb VLAN-lar arasında routing edə bilir — bir qutuda həm switch, həm router. Bunu Modul 15-də öyrənəcəyik."),
    ("Encapsulation zamanı məlumat böyüyürmü?", "Bəli: hər qat öz başlığını əlavə edir (TCP ~20 bayt, IP ~20 bayt, Ethernet 14 bayt + FCS 4 bayt). Ona görə throughput həmişə bandwidth-dən bir qədər az olur, kiçik paketlərdə isə başlıqların payı daha böyükdür."),
    ("Wireshark-da gördüyüm ağac OSI-yə uyğundurmu?", "Bəli: Frame (L1 məlumatı) → Ethernet II (L2) → Internet Protocol (L3) → TCP/UDP (L4) → HTTP/DNS (L7). Wireshark hər paketi məhz decapsulation ardıcıllığı ilə açıb göstərir."),
)

LAB = (
    T("o1", "capture", "Capture-da paket 3-ü (ICMP) açın. Ethernet II başlığı hansı OSI qatına aiddir?", options=("Layer 1", "Layer 2", "Layer 3", "Layer 4"), correct=1,
      hint="Paket 3 → başlıq ağacı", explanation="Ethernet II — Data Link (L2) başlığıdır: MAC ünvanları burada."),
    T("o2", "capture", "Paket 5 (DNS) hansı L4 protokolu ilə gedir?", accept=("udp",), hint="Paket 5 → UDP bölməsi",
      explanation="DNS sorğusu UDP üzərindən (dest port 53) göndərilir."),
    T("o3", "capture", "Paket 5-də hədəf port nömrəsi neçədir?", accept=("53",), hint="UDP → Destination port",
      explanation="53 — DNS. Port L4 başlığındadır."),
    T("o4", "capture", "Paket 1 (ARP)-də hansı başlıq YOXDUR?", options=("Ethernet II", "ARP", "IPv4 başlığı", "Source MAC"), correct=2,
      hint="Paket 1-in başlıq ağacına baxın", explanation="ARP birbaşa Ethernet üzərindədir (EtherType 0x0806); IP başlığı yoxdur."),
    T("o5", "capture", "Paket 3-də IPv4 başlığındakı Protocol sahəsinin dəyəri neçədir?", accept=("1", "icmp", "icmp (1)"),
      hint="Paket 3 → IPv4 → Protocol", explanation="Protocol 1 = ICMP. (6 = TCP, 17 = UDP.)"),
    T("o6", "terminal", "ping 192.168.20.80 işləyir, amma brauzerdə intranet.netlab.local açılmır. nslookup intranet.netlab.local nə qaytarır (IP)?", accept=("192.168.20.80",),
      hint="nslookup intranet.netlab.local", explanation="DNS işləyir və düzgün IP qaytarır. Deməli L3 və DNS qaydasındadır — növbəti addım L4/L7: port 80/443 açıqdır, veb xidmət işləyirmi?"),
    T("o7", "evidence", "İstifadəçi: \"Kabel yaşıldır, ipconfig düzgündür, ping 192.168.20.80 → Reply, amma http://intranet açılmır: 'Connection refused'.\" Problem ən çox hansı qatdadır?",
      options=("L1", "L2", "L3", "L4/L7 — xidmət portu bağlıdır və ya veb server işləmir"), correct=3,
      evidence="ping OK (L3 işləyir) · TCP 80 → RST (Connection refused)", explanation="Connection refused — host cavab verir, amma həmin portda proqram dinləmir (L4/L7)."),
    T("o8", "evidence", "Alert: \"Bir daxili hostdan 2 dəqiqədə 3000 TCP SYN, 1200 fərqli porta\". Bu hansı qatın hadisəsidir və nə adlanır?",
      options=("L2 — MAC flooding", "L4 — port scan", "L7 — phishing", "L1 — kabel qırılması"), correct=1,
      evidence="[IDS] src=192.168.10.77 dst=192.168.20.21 flags=S ports=1-1200 count=3000 window=120s",
      explanation="Çoxlu fərqli porta SYN — Transport qatında port skanı."),
    T("o9", "evidence", "Encapsulation ardıcıllığını göndərən tərəfdə düzgün yazın: hansı PDU Packet-dən dərhal SONRA yaranır (aşağı qatda)?", accept=("frame", "çərçivə"),
      evidence="Data → Segment → Packet → ? → Bits", explanation="Packet (L3) Ethernet başlığı və FCS ilə Frame-ə (L2) çevrilir."),
    T("o10", "evidence", "Hansı cihaz yalnız L1 və L2-də qərar verir?", options=("Router", "Switch", "Firewall (L7)", "Veb server"), correct=1,
      explanation="Switch frame səviyyəsində (MAC) qərar verir; Packet Tracer-də switch-in OSI Model tabında yalnız L1–L2 aktivdir."),
)

SOC = Soc(
    "Növbənin başlanğıcı: alertləri qatlara görə çeşidlə",
    "Səhər növbəsini qəbul edirsiniz. Gecə SIEM-də müxtəlif mənbələrdən 5 alert toplanıb. Tier 1 analitik kimi hər birinin OSI qatını və məntiqli ilk yoxlama alətini müəyyən edin, sonra hansının dərhal eskalasiya tələb etdiyini qərarlaşdırın. Bütün məlumatlar sintetikdir.",
    (
        ("A1 — switch syslog", "02:14:07 SW-ACCESS-2 %LINK-3-UPDOWN: Interface FastEthernet0/14, changed state to down\n02:14:09 SW-ACCESS-2 %LINK-3-UPDOWN: Interface FastEthernet0/14, changed state to up\n02:14:12 SW-ACCESS-2 %LINK-3-UPDOWN: Interface FastEthernet0/14, changed state to down"),
        ("A2 — IDS", "[IDS] 03:02:41 ARP DUPLICATE-IP ip=192.168.10.1 mac1=000c.29aa.1001 mac2=00d0.ba00.7777"),
        ("A3 — firewall", "04:10:55 DENY TCP 192.168.10.77:51000-51400 -> 192.168.20.21:1-1024 count=1024 window=30s"),
        ("A4 — proxy / web", "05:33:12 user=a.mammadova url=http://intranet-login.example.net/owa category=Uncategorized action=ALLOWED referer=email"),
        ("A5 — DNS server", "06:01:20 query=aGVsbG8.x7f2.example.org type=TXT client=192.168.10.31 (450 oxşar sorğu 10 dəqiqədə)"),
    ),
    (
        T("s1", "evidence", "A1 (port tez-tez up/down) hansı qatın hadisəsidir?", options=("L1 Physical", "L3 Network", "L4 Transport", "L7 Application"), correct=0,
          explanation="Link flapping fiziki qatdır: kabel, port, rozetka və ya fiziki müdaxilə."),
        T("s2", "evidence", "A2 (gateway IP-si üçün iki MAC) hansı hücumun əlamətidir?", options=("SYN flood", "ARP spoofing (L2)", "Phishing", "DNS tunneling"), correct=1,
          explanation="192.168.10.1 gateway-dir; ikinci MAC (00d0.ba00.7777) saxta ARP cavablarının əlamətidir."),
        T("s3", "evidence", "A3 hansı qatdadır və nə adlanır?", options=("L2 — MAC flooding", "L4 — port scan", "L7 — SQL injection", "L1 — kabel"), correct=1,
          explanation="Bir mənbədən 30 saniyədə 1024 fərqli porta TCP cəhdi — Transport qatında port skanı."),
        T("s4", "evidence", "A4 və A5 hansı qatın hadisələridir?", accept=("7", "l7", "layer 7", "application"),
          explanation="Phishing linki (HTTP) və DNS TXT sorğuları — tətbiq qatı (L7)."),
        T("s5", "evidence", "A5-də qəribə subdomain-lərə çoxlu TXT sorğusu nəyin şübhəsidir?", options=("Normal Windows yeniləməsi", "DNS tunneling / məlumat sızması", "DHCP problemi", "Duplex mismatch"), correct=1,
          explanation="Uzun, base64-ə bənzər subdomain-lərə təkrarlanan TXT sorğuları DNS tunneling əlamətidir (Modul 10 və 21)."),
        T("s6", "evidence", "Hansı alert gateway-ə qarşı aktiv MITM ola biləcəyi üçün ən təcili eskalasiya tələb edir?", options=("A1", "A2", "A4", "Heç biri"), correct=1,
          explanation="A2 bütün subnetin trafikini ələ keçirə bilən aktiv hücum ola bilər. (A3, A4, A5 də araşdırılmalıdır, amma A2-nin təsir sahəsi ən genişdir.)"),
    ),
    "Hər alertin qatını, ilk yoxlama addımını və eskalasiya qərarınızı 4–6 cümlə ilə yazın.",
    "A1 — L1: Fa0/14-ün flapping-i; kabel jurnalı ilə rozetkanı tapıb fiziki yoxlama, gecə saatı olduğu üçün fiziki müdaxilə də istisna edilmir. A2 — L2: gateway 192.168.10.1 üçün ikinci MAC 00d0.ba00.7777 — ARP spoofing şübhəsi; show mac address-table address 00d0.ba00.7777 ilə portu tapıb izolyasiya, ən təcili eskalasiya. "
    "A3 — L4: 192.168.10.77-dən 192.168.20.21-ə port skanı; mənbə cihazın sahibini (DHCP/MAC) tapmaq. A4 — L7: e-poçtdan gələn phishing linki — istifadəçi ilə əlaqə, parol sıfırlama ehtimalı. A5 — L7: DNS tunneling şübhəsi — 192.168.10.31 hostunun EDR-i və DNS loglarının dərin analizi.",
    ("A1 = L1", "A2 = L2 ARP spoofing", "A3 = L4 port scan", "A4/A5 = L7", "DNS tunneling", "Ən təcili: A2", "İlk alət/addım hər alert üçün"),
)

MODULE = TrackModule(
    key="osi-tcpip", num=2, category="basics", title="OSI & TCP/IP Models", title_az="OSI və TCP/IP modelləri", icon="🧱",
    summary="OSI modelinin 7 qatı, hər qatın işi və cihazları, TCP/IP modeli, encapsulation/decapsulation, PDU adları, OSI üzrə troubleshooting və hücumların qatlara görə xəritəsi.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=_V1.capture, soc=SOC,
    real_tools=(
        ("Wireshark", "Paketə klik → başlıq ağacı", "Frame → Ethernet II → IP → TCP/UDP → tətbiq (decapsulation)"),
        ("Wireshark", "frame.len > 1000", "Böyük paketlər (başlıq/məlumat nisbəti)"),
        ("Windows CMD", "ping / nslookup", "Divide and conquer: L3 və L7-nin ayrıca yoxlanması"),
        ("PowerShell", "Test-NetConnection <host> -Port 443", "L4: port açıqdırmı"),
    ),
)

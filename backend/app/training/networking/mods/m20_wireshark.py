"""Module 20: Wireshark Analysis (new material: where and how to capture (SPAN, TAP, promiscuous mode, ring buffers), capture vs display
filters, the Wireshark window and columns, display filter syntax and operators, Follow Stream and Export Objects, Statistics
(Conversations, Endpoints, Protocol Hierarchy, IO Graph), TCP analysis and Expert Info, a method for finding malicious traffic, tshark and
evidence handling). The lab capture is a synthetic infection: phishing download, HTTP beaconing, internal SMB scan and an upload.
All data is synthetic; 203.0.113.0/24 is a documentation range."""
from __future__ import annotations

from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.model import P
from app.training.networking.track import Soc, TrackModule

CAPTURE_WHERE = L(
    "capture-basics", "Harada və necə capture edilir?",
    "Wireshark yalnız interfeysə çatan paketləri görür. Switch hər portda yalnız həmin port üçün olan trafiki göndərir — başqa cihazların trafikini görmək üçün SPAN (port mirroring), TAP və ya şübhəli host-un özündə capture lazımdır. Capture yalnız icazəli, öz/laboratoriya şəbəkənizdə edilir.",
    [
        S("Capture nöqtələri",
          "• Host-un özündə — ən sadə; amma ələ keçmiş host-a etibar etmək olmaz.\n• SPAN/mirror portu — switch bir və ya bir neçə portun/VLAN-ın surətini analiz portuna göndərir (Cisco: monitor session 1 source interface fa0/12 → destination interface fa0/24). Yüklənmədə paket itirə bilər.\n"
          "• Network TAP — kabelə qoşulan passiv cihaz; paket itirmir, sübut üçün ən etibarlısı.\n• Sensor (Zeek/Suricata/Security Onion) — daimi capture, ring buffer ilə son N saat.\n"
          "Promiscuous mode — kartın özünə ünvanlanmayan paketləri də qəbul etməsi. Wi-Fi-da başqalarının trafiki üçün monitor mode lazımdır (və şifrələmə açarları).",
          "Capture — təhlükəsizlik kamerası quraşdırmaq kimidir: kameranı yanlış dəhlizə qoysanız, hadisə baş versə də, görüntüdə olmayacaq.",
          code="SW1(config)# monitor session 1 source interface fa0/12 both\nSW1(config)# monitor session 1 destination interface fa0/24\nSW1# show monitor session 1\n\n"
               "# Uzun capture: ring buffer (10 fayl × 100 MB), yalnız lab interfeysində\ndumpcap -i eth1 -b filesize:102400 -b files:10 -w /cases/IR-2026-118/sensor.pcapng"),
        S("Capture filter (BPF) və display filter fərqi",
          "Capture filter capture zamanı tətbiq olunur — uyğun gəlməyən paket heç yazılmır (geri qaytarmaq olmaz). Sintaksis BPF-dir: host 192.168.10.31 and port 80, net 192.168.10.0/24, not arp. Display filter isə artıq yazılmış paketləri göstərir/gizlədir: ip.addr == 192.168.10.31 && http. İnsident araşdırmasında adətən geniş capture + dar display filter seçilir.",
          table=[["Məqsəd", "Capture filter (BPF)", "Display filter"], ["Bir host", "host 192.168.10.31", "ip.addr == 192.168.10.31"], ["Port", "port 53", "udp.port == 53 || tcp.port == 53"],
                 ["Şəbəkə", "net 192.168.10.0/24", "ip.addr == 192.168.10.0/24"], ["İstisna", "not arp", "!arp"], ["Mənbə", "src host 10.8.0.23", "ip.src == 10.8.0.23"]],
          note="Hüquqi tərəf: paket capture-də parollar, şəxsi məlumatlar, e-poçt məzmunu ola bilər. Korporativ siyasət, icazə və minimum lazımi həcm (məs. yalnız başlıqlar: snaplen) vacibdir.", kind="warn"),
    ],
    [
        Q("q1", "Switch-də başqa PC-nin trafikini görmək üçün nə lazımdır?", ["Promiscuous mode kifayətdir", "SPAN/mirror portu və ya TAP", "Daha sürətli kart", "DNS"], 1, "Switch trafiki yalnız təyinat portuna göndərir."),
        Q("q2", "Capture filter ilə səhvən lazımi paketləri kənarlaşdırsanız?", ["Display filter ilə geri qaytarmaq olar", "Geri qaytarmaq olmaz — paketlər yazılmayıb", "Wireshark avtomatik bərpa edir", "Fərq etməz"], 1, "Capture filter yazmanı məhdudlaşdırır."),
        Q("q3", "Sübut kimi ən etibarlı capture nöqtəsi?", ["Ələ keçmiş host-un özü", "Network TAP", "Wi-Fi", "Proxy"], 1, "Passiv, itkisiz."),
    ],
    [PT("t20-a", "Packet Tracer → Wireshark: eyni trafiki iki yerdə gör", "lim", [
        ("sim", "Packet Tracer Simulation-da Event List — paketlərin PT daxilindəki \"capture\"-i; filtr ilə protokolları seçin (Edit Filters)."),
        ("do", "PT-də real .pcap yaratmaq olmur — Wireshark üçün öz kompüterinizdə (icazəli) capture edin və ya bu platformanın sintetik capture-indən istifadə edin."),
        ("site", "Öz kompüterinizdə: Wireshark → interfeys seçin → capture filter: host <öz IP-niz> and port 53 → nslookup example.com."),
        ("look", "Statistics → Protocol Hierarchy və Conversations."),
    ], "PT Simulation ilə Wireshark-ın oxşarlıq və fərqlərini anlamaq.", "PT-nin Simulation rejimi PDU-ları qatlar üzrə göstərir, amma real bayt səviyyəsində analiz Wireshark-dadır.")],
)

UI = L(
    "interface", "Wireshark pəncərəsi: sütunlar, vaxt və rənglər",
    "Üç panel: paket siyahısı (No, Time, Source, Destination, Protocol, Length, Info), paket detalları (qatlar: Frame → Ethernet → IP → TCP/UDP → tətbiq), bayt paneli (hex/ASCII). Hər sahəyə sağ klik → Apply as Filter / Apply as Column.",
    [
        S("Vaxt formatı və sütunlar",
          "View → Time Display Format: \"Seconds since beginning of capture\" (default), \"UTC Date and Time of Day\" (insident zaman xətti üçün ən yaxşısı), \"Seconds since previous displayed packet\" (beaconing intervalını görmək üçün). Faydalı əlavə sütunlar: http.host, tls.handshake.extensions_server_name (SNI), dns.qry.name, tcp.stream, http.user_agent.\n"
          "Coloring rules: qara fon + qırmızı mətn — TCP problemləri (RST, retransmission); açıq bənövşəyi — TCP; açıq mavi — UDP/DNS; yaşıl — HTTP. Rənglər ipucudur, hökm deyil.",
          "Wireshark-ın üç paneli — kitabın mündəricatı (siyahı), fəsil (detallar) və səhifənin özü (baytlar)."),
        S("Profil yaratmaq",
          "SOC analitikləri ayrıca \"SOC\" profili saxlayır: UTC vaxtı, əlavə sütunlar, ad həlli söndürülmüş (Name Resolution off — DNS sorğuları göndərməmək və IP-ləri olduğu kimi görmək üçün). Edit → Configuration Profiles.",
          note="Bu platformanın capture görüntüləyicisində də eyni məntiq var: paketi seçin → aşağıda qatlar; yuxarıda display filter.", kind="tip"),
    ],
    [
        Q("q1", "Beaconing intervalını görmək üçün hansı vaxt formatı əlverişlidir?", ["Seconds since beginning", "Seconds since previous displayed packet", "Yalnız tarix", "Heç biri"], 1, "Filtr + previous displayed → interval."),
        Q("q2", "Niyə SOC profilində ad həlli (name resolution) söndürülür?", ["Sürət üçün", "Xarici DNS sorğuları göndərməmək və xam IP-ləri görmək üçün", "Rənglər üçün", "Lisenziya"], 1, "Analiz hücumçuya \"siqnal\" verməməlidir."),
    ],
)

FILTERS = L(
    "display-filters", "Display filter sintaksisi",
    "Display filter: sahə operator dəyər. Operatorlar: == != > < >= <= contains matches; birləşdirmə: && (and), || (or), ! (not), mötərizələr. Sahə adları protokol.sahə formatındadır: ip.src, tcp.flags.syn, http.request.method, dns.qry.name.",
    [
        S("Ən çox istifadə olunan filtrlər",
          "Filtr çubuğu yaşıl — düzgün, qırmızı — səhv sintaksis. Sağ klik → Prepare as Filter ilə sahəni avtomatik yazdırmaq olar.",
          table=[["Filtr", "Nə tapır?"], ["ip.addr == 192.168.10.31", "Host-un bütün trafiki"], ["tcp.flags.syn == 1 && tcp.flags.ack == 0", "Yalnız əlaqə başlanğıcları (scan aşkarlama)"],
                 ["tcp.flags.reset == 1", "RST — rədd olunan əlaqələr"], ["http.request", "Bütün HTTP sorğuları"], ["http.request.method == \"POST\"", "Məlumat göndərən sorğular (beacon, exfil)"],
                 ["http.user_agent contains \"curl\"", "Qeyri-brauzer klientlər"], ["dns.qry.name contains \"example\"", "Domen axtarışı"], ["tls.handshake.extensions_server_name", "TLS-də SNI (şifrəli trafikdə hədəf ad)"],
                 ["frame.len > 1000", "Böyük paketlər"], ["tcp.analysis.retransmission", "Təkrar göndərilən paketlər"], ["!(arp || dns || icmp)", "\"Səs-küyü\" gizlətmək"]],
          code="(http.request || tls.handshake.type == 1) && ip.src == 192.168.10.31\ntcp.port == 445 && tcp.flags.syn == 1 && tcp.flags.ack == 0\nframe contains \"PASS\""),
        S("Tələlər",
          "• ip.addr != 10.0.0.1 hər iki istiqamətdə gizlətmir (ip.addr-ın iki dəyəri var) — düzgün: !(ip.addr == 10.0.0.1).\n• \"contains\" böyük/kiçik hərfə həssasdır Wireshark-da (bu platformada həssas deyil); \"matches\" regex-dir: http.host matches \"(?i)invoice\".\n• dns filtri həm sorğu, həm cavab göstərir — dns.flags.response == 0 yalnız sorğular.",
          note="Bu platformanın görüntüləyicisi ən çox istifadə olunan sahələri dəstəkləyir: ip.*, tcp/udp port, tcp.flags.*, http.*, dns.qry.name, tls SNI, frame.len, contains, mötərizə və not/!.", kind="tip"),
    ],
    [
        Q("q1", "Yalnız SYN (SYN/ACK olmadan) paketlərini hansı filtr göstərir?", ["tcp.flags.syn == 1", "tcp.flags.syn == 1 && tcp.flags.ack == 0", "tcp.flags.ack == 1", "tcp.syn"], 1, "SYN/ACK-də ack=1."),
        Q("q2", "10.0.0.1 ilə bağlı bütün paketləri gizlətmək üçün düzgün filtr?", ["ip.addr != 10.0.0.1", "!(ip.addr == 10.0.0.1)", "ip.src != 10.0.0.1", "not 10.0.0.1"], 1, "ip.addr != hər paketdə digər ünvana görə uyğun gələ bilər."),
        Q("q3", "Şifrəli HTTPS-də hədəf saytın adını hansı sahədə görə bilərsiniz?", ["http.host", "tls.handshake.extensions_server_name (SNI)", "tcp.port", "frame.len"], 1, "Client Hello-dakı SNI açıqdır (ECH istisna)."),
    ],
)

STREAMS = L(
    "streams-objects", "Follow Stream və Export Objects",
    "Follow → TCP/HTTP/TLS Stream bir sessiyanın bütün məzmununu ardıcıl mətn kimi göstərir (müştəri qırmızı, server mavi). File → Export Objects → HTTP/SMB/FTP-DATA/IMF ötürülən faylları çıxarır — zərərli fayllar yalnız izolə edilmiş mühitdə saxlanılır və açılmır, yalnız hash-lənir.",
    [
        S("Follow Stream",
          "tcp.stream == N — bir sessiyanı seçir. Follow Stream-də HTTP başlıqları, POST gövdəsi, FTP/SMTP/Telnet əmrləri, parollar görünür. TLS üçün açar olmadan məzmun görünmür (SSLKEYLOGFILE yalnız öz lab-ınızda).",
          code="POST /api/v2/sync HTTP/1.1\nHost: 203.0.113.66:8080\nUser-Agent: Mozilla/4.0 (compatible; MSIE 7.0; SyncAgent)\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 64\n\nid=FIN09-7c1e&st=idle&h=PC-FIN-09&u=l.rzayeva\n\nHTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"task\":\"collect\",\"arg\":\"C:\\\\Users\\\\l.rzayeva\\\\Documents\\\\*.xlsx\"}"),
        S("Export Objects və təhlükəsizlik",
          "Export → HTTP siyahısında fayl adı, Content-Type, ölçü. Addımlar: faylı izolə edilmiş qovluğa saxlayın → SHA-256 hesablayın → hash-i TI-də (VirusTotal hash axtarışı, daxili TI) yoxlayın → faylı icra etməyin, açmayın. Faylın özünü xarici xidmətlərə yükləmək məxfi məlumat sızdıra bilər — siyasətə əməl edin.",
          note="Bu platformada heç bir fayl ixrac edilmir və icra olunmur — capture sintetikdir; tapşırıqlarda yalnız metadata (ad, tip, ölçü, hash) analiz olunur.", kind="warn"),
    ],
    [
        Q("q1", "Bir TCP sessiyasının bütün məzmununu oxumaq üçün?", ["Statistics → IO Graph", "Follow → TCP Stream", "Expert Info", "Coloring rules"], 1, "Sessiya mətni."),
        Q("q2", "Export Objects ilə çıxarılan şübhəli fayl üçün düzgün addım?", ["Açıb baxmaq", "İzolə edilmiş yerdə saxlamaq, hash hesablamaq, TI-də hash-i yoxlamaq — icra etməmək", "E-poçtla göndərmək", "Silmək"], 1, "Sübut və təhlükəsizlik."),
    ],
)

STATS = L(
    "statistics", "Statistics: Conversations, Endpoints, Protocol Hierarchy, IO Graph",
    "Böyük capture-də paket-paket baxmaq mümkün deyil — əvvəl statistika ilə \"xəritə\" çıxarılır: kim ən çox danışır, hansı protokollar var, trafik zamanla necə dəyişir.",
    [
        S("Alətlər",
          "• Protocol Hierarchy — protokolların payı; gözlənilməz protokol (IRC, Tor, qeyri-standart portda HTTP) diqqət çəkir.\n• Conversations — IP/TCP/UDP cütləri, paket və bayt sayı, müddət; ən böyük çıxış (Bytes A→B) exfiltration-a işarə ola bilər.\n"
          "• Endpoints — hər ünvanın ümumi trafiki.\n• IO Graph — zamanla trafik; müntəzəm \"dişlər\" beaconing, qəfil sıçrayış — yükləmə/exfil.\n• Expert Info — Warning/Error: RST, retransmission, malformed.\n• Resolved Addresses, HTTP → Requests/Load Distribution, DNS statistikası.",
          table=[["Sual", "Alət"], ["Ən çox məlumat kim göndərib?", "Conversations → Bytes A→B üzrə sırala"], ["Hansı protokollar var?", "Protocol Hierarchy"], ["Müntəzəm əlaqə varmı?", "IO Graph + filtr"], ["Şəbəkə problemləri?", "Expert Info"]]),
        S("Beaconing necə görünür?",
          "Zərərli proqram C2 serverinə müntəzəm intervalla (məs. 60 s ± jitter) kiçik, oxşar ölçülü sorğular göndərir. Əlamətlər: eyni host/URI, eyni ölçü, müntəzəm interval, qeyri-adi user-agent, iş saatından kənar davam etməsi. Normal tətbiqlər də (yeniləmə, telemetriya) beacon edir — domen reputasiyası və kontekst vacibdir.",
          note="Modul 22-də Zeek conn.log ilə beaconing-i statistik olaraq (interval, sapma) tapacaqsınız.", kind="soc"),
    ],
    [
        Q("q1", "Exfiltration şübhəsini ən tez hansı statistika göstərir?", ["Coloring rules", "Conversations (Bytes A→B)", "Time format", "Profiles"], 1, "Çıxış həcmi."),
        Q("q2", "IO Graph-da hər 60 saniyədən bir kiçik sıçrayışlar. Nə ola bilər?", ["Normal veb gəzinti", "Beaconing (C2 və ya telemetriya) — yoxlanmalıdır", "ARP", "Retransmission"], 1, "Müntəzəmlik əsas əlamətdir."),
    ],
)

TCPAN = L(
    "tcp-analysis", "TCP analizi: handshake, RST, retransmission, Expert Info",
    "TCP problemləri həm performans, həm təhlükəsizlik siqnalı ola bilər: çoxlu SYN + RST — port scan; çoxlu SYN + cavab yoxdur — firewall drop və ya bağlı host; retransmission — itki/tıxac; Zero Window — qəbuledici yüklənib.",
    [
        S("Nümunələr",
          "TCP başlığındakı bayraqlar (SYN, ACK, RST, FIN, PSH) əlaqənin vəziyyətini göstərir. Expert Info (Analyze → Expert Information) bu problemləri avtomatik qruplaşdırır: Warning — RST, Zero Window; Note — retransmission, duplicate ACK.",
          table=[["Görüntü", "Mənası", "Təhlükəsizlik baxımı"], ["SYN → SYN/ACK → ACK", "Uğurlu əlaqə", "—"], ["SYN → RST/ACK", "Port bağlıdır", "Çox host/portda — scan"], ["SYN → (cavab yoxdur, təkrar SYN)", "Filtrlənir/host yoxdur", "Firewall drop"],
                 ["Bir mənbədən 1 portu çox host-a SYN", "Horizontal scan", "Worm/lateral movement (445, 3389)"], ["Bir host-un çox portuna SYN", "Vertical scan", "Kəşfiyyat"], ["[TCP Retransmission]", "Paket təkrar göndərilib", "Adətən şəbəkə problemi"]],
          code="tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 445\ntcp.flags.reset == 1\ntcp.analysis.retransmission"),
    ],
    [
        Q("q1", "192.168.10.31 bir neçə saniyədə 192.168.10.0/24-dəki 40 host-un 445 portuna SYN göndərib. Bu?", ["Vertical scan", "Horizontal scan — SMB üzərindən yayılma/kəşfiyyat", "Normal", "DNS"], 1, "Bir port, çox host."),
        Q("q2", "SYN → RST/ACK nə deməkdir?", ["Port açıqdır", "Host var, port bağlıdır", "Host yoxdur", "Firewall drop"], 1, "Host cavab verib, amma xidmət yoxdur."),
    ],
)

METHOD = L(
    "hunting-method", "Zərərli trafiki tapmaq metodikası və tshark",
    "Sistemli yanaşma: 1) kontekst (alert, host, vaxt) → 2) statistika (protokollar, söhbətlər) → 3) DNS (hansı domenlər?) → 4) HTTP/TLS (host, SNI, URI, user-agent, fayllar) → 5) müntəzəmlik (beacon) → 6) daxili yayılma (SMB/RDP scan) → 7) çıxış həcmi (exfil) → 8) IOC-ları çıxarıb sənədləşdirmək.",
    [
        S("tshark — komanda sətrində Wireshark",
          "Böyük PCAP-ları və avtomatlaşdırmanı tshark ilə etmək rahatdır. -r fayl, -Y display filter, -T fields -e sahə, -q -z statistika.",
          code="tshark -r case.pcapng -Y 'dns.flags.response == 0' -T fields -e frame.time_utc -e ip.src -e dns.qry.name\n"
               "tshark -r case.pcapng -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri -e http.user_agent\n"
               "tshark -r case.pcapng -q -z conv,ip\ntshark -r case.pcapng -q -z http,tree\nsha256sum case.pcapng > case.pcapng.sha256"),
        S("Sübutun idarə olunması",
          "PCAP sübutdur: orijinalı dəyişməyin (yalnız surətlə işləyin), SHA-256 hash qeyd edin, kim/nə vaxt/haradan capture etdiyini yazın (chain of custody), məxfi məlumat olduğu üçün giriş məhdud olsun, saxlama müddəti siyasətə uyğun. Hesabatda IOC-lar: IP, domen, URI, user-agent, fayl hash-i, JA3/JA4.",
          note="Real PCAP-larla məşq üçün ictimai, təhlil üçün nəzərdə tutulmuş sintetik/təlim PCAP-larından istifadə edin və onları yalnız izolə edilmiş analiz VM-ində açın.", kind="warn"),
    ],
    [
        Q("q1", "tshark-da display filter hansı parametrlə verilir?", ["-f", "-Y", "-w", "-i"], 1, "-f capture filter-dir."),
        Q("q2", "PCAP-ı sübut kimi saxlayarkən ilk addım?", ["Faylı redaktə etmək", "Hash (SHA-256) hesablayıb qeyd etmək və surətlə işləmək", "E-poçtla göndərmək", "Sıxmaq"], 1, "Bütövlük sübutu."),
        Q("q3", "Metodikada DNS niyə erkən yoxlanılır?", ["Ən böyük protokoldur", "Host-un hansı domenlərlə əlaqə qurmaq istədiyini — hətta şifrəli trafikdən əvvəl — göstərir", "Şifrəlidir", "Vacib deyil"], 1, "DNS — niyyətin izi."),
    ],
)

LESSONS = (CAPTURE_WHERE, UI, FILTERS, STREAMS, STATS, TCPAN, METHOD)

FAQ = (
    ("Wireshark və tshark arasında fərq?", "Eyni mühərrik: Wireshark qrafik, tshark komanda sətri. Böyük fayllar, skriptlər və serverlər üçün tshark; vizual araşdırma üçün Wireshark."),
    ("Niyə HTTPS məzmununu görmürəm?", "TLS şifrəlidir. Görünənlər: IP, port, SNI, sertifikat (TLS 1.2-də), JA3/JA4, ölçülər və vaxt. Məzmun üçün TLS inspection (proxy) və ya lab-da SSLKEYLOGFILE lazımdır."),
    ("Capture faylı çox böyükdür, nə edim?", "editcap ilə vaxta görə kəsin (-A/-B), tshark -Y ilə lazımi trafiki yeni fayla yazın, Statistics ilə əvvəl xəritə çıxarın. Daimi monitorinqdə tam PCAP əvəzinə Zeek logları saxlanılır."),
    ("pcap və pcapng fərqi?", "pcapng daha yeni formatdır: bir neçə interfeys, şərhlər, daha zəngin metadata. Köhnə alətlər üçün pcap-a çevirmək olar (editcap -F pcap)."),
    ("Display filter niyə qırmızıdır?", "Sintaksis səhvidir: sahə adı yanlış, dırnaqlar çatışmır və ya == əvəzinə = yazılıb. Sahə adını detallar panelində sağ klik → Copy → Field Name ilə götürün."),
    ("Zərərli PCAP-ı açmaq təhlükəlidirmi?", "Wireshark dissector-larında zəifliklər olub — həmişə yenilənmiş versiya, izolə edilmiş VM, və çıxarılan faylları icra etməmək."),
    ("Ən çox edilən səhvlər hansılardır?", "Yanlış yerdə capture (switch-də SPAN-sız); capture filter ilə lazımi trafiki atmaq; vaxt zonasını qeyd etməmək; ip.addr != tələsi; şübhəli faylı açmaq; orijinal PCAP-ı dəyişmək; yalnız rənglərə əsasən qərar vermək."),
)

V = "192.168.10.31"
C2 = "203.0.113.66"
UA = "User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; SyncAgent)"


def _beacon(no: int, t: str, port: int, stream: int) -> P:
    return P(no, t, V, C2, "HTTP", 412, "POST /api/v2/sync HTTP/1.1",
             ("TCP", (f"Source port: {port}", "Destination port: 8080", "Flags: 0x018 (PSH, ACK)", f"Stream index: {stream}")),
             ("HTTP", ("Request Method: POST", "Request URI: /api/v2/sync", f"Host: {C2}:8080", UA, "Content-Length: 64", "Body: id=FIN09-7c1e&st=idle&h=PC-FIN-09&u=l.rzayeva")))


CAPTURE = (
    P(1, "0.000", V, "ff:ff:ff:ff:ff:ff", "ARP", 42, "Who has 192.168.10.1? Tell 192.168.10.31", ("ARP", ("Opcode: request (1)", "Sender IP: 192.168.10.31", "Target IP: 192.168.10.1"))),
    P(2, "0.512", V, "192.168.10.53", "DNS", 78, "Standard query 0x51a2 A www.example.com",
      ("UDP", ("Source port: 53110", "Destination port: 53")), ("DNS", ("Query: www.example.com type A",))),
    P(3, "0.540", V, "198.51.100.80", "TLS", 517, "Client Hello (SNI=www.example.com)",
      ("TCP", ("Source port: 50201", "Destination port: 443", "Flags: 0x018 (PSH, ACK)", "Stream index: 0")), ("TLS", ("Handshake Type: Client Hello (1)", "Server Name: www.example.com", "JA3: 773906b0efdefa24a7f2b8eb6985bf37"))),
    P(4, "12.004", V, "192.168.10.53", "DNS", 90, "Standard query 0x7f10 A invoice-docs-review.example",
      ("UDP", ("Source port: 53188", "Destination port: 53")), ("DNS", ("Query: invoice-docs-review.example type A",))),
    P(5, "12.031", "192.168.10.53", V, "DNS", 106, "Standard query response 0x7f10 A invoice-docs-review.example A 203.0.113.66",
      ("UDP", ("Source port: 53", "Destination port: 53188")), ("DNS", ("Query: invoice-docs-review.example type A", "Answer: invoice-docs-review.example A 203.0.113.66 (TTL 300)", "Domain age (TI enrichment): 2 days"))),
    P(6, "12.040", V, C2, "TCP", 66, "50240 → 80 [SYN]", ("TCP", ("Source port: 50240", "Destination port: 80", "Flags: 0x002 (SYN)", "Stream index: 1"))),
    P(7, "12.102", C2, V, "TCP", 66, "80 → 50240 [SYN, ACK]", ("TCP", ("Source port: 80", "Destination port: 50240", "Flags: 0x012 (SYN, ACK)", "Stream index: 1"))),
    P(8, "12.110", V, C2, "HTTP", 388, "GET /docs/Invoice_2026_12.hta HTTP/1.1",
      ("TCP", ("Source port: 50240", "Destination port: 80", "Flags: 0x018 (PSH, ACK)", "Stream index: 1")),
      ("HTTP", ("Request Method: GET", "Request URI: /docs/Invoice_2026_12.hta", "Host: invoice-docs-review.example", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/131.0", "Referer: (yoxdur — e-poçt linkindən)"))),
    P(9, "12.380", C2, V, "HTTP", 1514, "HTTP/1.1 200 OK (application/hta)",
      ("TCP", ("Source port: 80", "Destination port: 50240", "Flags: 0x018 (PSH, ACK)", "Stream index: 1")),
      ("HTTP", ("Status Code: 200", "Content-Type: application/hta", "Content-Length: 7342", "Content-Disposition: attachment; filename=\"Invoice_2026_12.hta\"", "File SHA-256 (export, sintetik): 4be1c0d2a9e7f3b6a8c5d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1"))),
    P(10, "14.920", V, C2, "TCP", 1514, "[TCP Retransmission] 50240 → 80 [ACK]",
      ("TCP", ("Source port: 50240", "Destination port: 80", "Flags: 0x010 (ACK)", "Stream index: 1"))),
    _beacon(11, "31.500", 50262, 2),
    P(12, "31.640", C2, V, "HTTP", 220, "HTTP/1.1 200 OK (application/json)",
      ("TCP", ("Source port: 8080", "Destination port: 50262", "Flags: 0x018 (PSH, ACK)", "Stream index: 2")), ("HTTP", ("Status Code: 200", "Content-Type: application/json", "Body: {\"task\":\"sleep\",\"arg\":\"60\"}"))),
    _beacon(13, "91.502", 50263, 3),
    P(14, "91.630", C2, V, "HTTP", 260, "HTTP/1.1 200 OK (application/json)",
      ("TCP", ("Source port: 8080", "Destination port: 50263", "Flags: 0x018 (PSH, ACK)", "Stream index: 3")),
      ("HTTP", ("Status Code: 200", "Content-Type: application/json", "Body: {\"task\":\"scan\",\"arg\":\"192.168.10.0/24:445\"}"))),
    P(15, "93.010", V, "192.168.10.20", "TCP", 66, "50301 → 445 [SYN]", ("TCP", ("Source port: 50301", "Destination port: 445", "Flags: 0x002 (SYN)"))),
    P(16, "93.011", V, "192.168.10.21", "TCP", 66, "50302 → 445 [SYN]", ("TCP", ("Source port: 50302", "Destination port: 445", "Flags: 0x002 (SYN)"))),
    P(17, "93.012", V, "192.168.10.22", "TCP", 66, "50303 → 445 [SYN]", ("TCP", ("Source port: 50303", "Destination port: 445", "Flags: 0x002 (SYN)"))),
    P(18, "93.013", V, "192.168.10.23", "TCP", 66, "50304 → 445 [SYN]", ("TCP", ("Source port: 50304", "Destination port: 445", "Flags: 0x002 (SYN)"))),
    P(19, "93.014", V, "192.168.10.24", "TCP", 66, "50305 → 445 [SYN]", ("TCP", ("Source port: 50305", "Destination port: 445", "Flags: 0x002 (SYN)"))),
    P(20, "93.015", "192.168.10.20", V, "TCP", 66, "445 → 50301 [SYN, ACK]", ("TCP", ("Source port: 445", "Destination port: 50301", "Flags: 0x012 (SYN, ACK)"))),
    P(21, "93.016", "192.168.10.22", V, "TCP", 54, "445 → 50303 [RST, ACK]", ("TCP", ("Source port: 445", "Destination port: 50303", "Flags: 0x014 (RST, ACK)"))),
    _beacon(22, "151.498", 50310, 4),
    P(23, "151.620", C2, V, "HTTP", 300, "HTTP/1.1 200 OK (application/json)",
      ("TCP", ("Source port: 8080", "Destination port: 50310", "Flags: 0x018 (PSH, ACK)", "Stream index: 4")),
      ("HTTP", ("Status Code: 200", "Content-Type: application/json", "Body: {\"task\":\"collect\",\"arg\":\"C:\\\\Users\\\\l.rzayeva\\\\Documents\\\\*.xlsx\"}"))),
    P(24, "158.230", V, C2, "HTTP", 1514, "POST /api/v2/upload HTTP/1.1 (multipart/form-data)",
      ("TCP", ("Source port: 50311", "Destination port: 8080", "Flags: 0x018 (PSH, ACK)", "Stream index: 5")),
      ("HTTP", ("Request Method: POST", "Request URI: /api/v2/upload", f"Host: {C2}:8080", UA, "Content-Type: multipart/form-data", "Content-Length: 4812733", "Form item: filename=\"docs_FIN09.zip\""))),
    _beacon(25, "211.501", 50320, 6),
)

LAB = (
    T("w1", "capture", "dns.qry.name == \"invoice-docs-review.example\" filtri ilə: domen hansı IP-yə həll olunub?", "Answer: 203.0.113.66 (TTL 300); TI zənginləşdirməsi: domen 2 günlükdür.", accept=(C2,), hint='Filtr: dns.qry.name == "invoice-docs-review.example"'),
    T("w2", "capture", "http.request.method == \"GET\": hansı fayl yüklənib? (fayl adı)", "GET /docs/Invoice_2026_12.hta — HTA (HTML Application) mshta.exe ilə icra olunur və fişinqdə tez-tez istifadə edilir.",
      accept=("invoice_2026_12.hta", "/docs/invoice_2026_12.hta"), hint='Filtr: http.request.method == "GET"'),
    T("w3", "capture", "Paket 9: serverin cavabındakı Content-Type nədir və niyə təhlükəlidir?", "application/hta — brauzer onu yükləyir, istifadəçi açanda mshta.exe skripti tam istifadəçi hüquqları ilə icra edir.",
      options=("text/html — adi səhifə", "application/hta — icra olunan HTML tətbiqi", "image/png", "application/pdf"), correct=1, hint="Filtr: http.response.code == 200"),
    T("w4", "capture", "http.request.method == \"POST\" && http.request.uri contains \"sync\": neçə beacon sorğusu var?", "4 sorğu (paket 11, 13, 22, 25) — eyni URI, eyni ölçü (412).", accept=("4",), hint='Filtr: http.request.uri contains "sync"'),
    T("w5", "capture", "Beacon-lar arasında interval təxminən neçə saniyədir?", "31.5 → 91.5 → 151.5 → 211.5 — 60 saniyə; cavabda da {\"task\":\"sleep\",\"arg\":\"60\"}.", accept=("60", "60 s", "60 saniyə"), hint="Time sütununa baxın"),
    T("w6", "capture", "http.user_agent contains \"syncagent\": beacon-ların User-Agent-i niyə şübhəlidir?", "Mozilla/4.0 (compatible; MSIE 7.0; SyncAgent) — 2006-cı il brauzeri və qeyri-standart token; Windows 10 PC-də Edge 131 ilə yanaşı — avtomatlaşdırılmış klient.",
      options=("Müasir Edge-dir", "MSIE 7.0 + SyncAgent — köhnə/saxta UA, brauzer deyil", "Boşdur", "curl"), correct=1, hint='Filtr: http.user_agent contains "syncagent"'),
    T("w7", "capture", "Paket 14: C2 server hansı tapşırığı verib?", "{\"task\":\"scan\",\"arg\":\"192.168.10.0/24:445\"} — SMB scan; ardınca paket 15–21.",
      options=("sleep", "scan 192.168.10.0/24:445", "collect", "upload"), correct=1, hint="Filtr: http.response"),
    T("w8", "capture", "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 445: neçə host-a SYN göndərilib?", "5 host (192.168.10.20–.24) — horizontal scan.", accept=("5",), hint="Filtr: tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 445"),
    T("w9", "capture", "Hansı host-un 445 portu açıqdır (SYN/ACK)?", "192.168.10.20 — SYN, ACK; .22 isə RST (bağlı).", accept=("192.168.10.20",), hint="Filtr: tcp.flags.syn == 1 && tcp.flags.ack == 1"),
    T("w10", "capture", "frame.len > 1000 && http.request: hansı fayl adı ilə məlumat çıxarılıb?", "POST /api/v2/upload — docs_FIN09.zip, Content-Length 4 812 733 bayt (~4.6 MB) — exfiltration.", accept=("docs_fin09.zip",), hint="Filtr: frame.len > 1000 && http.request"),
    T("w11", "capture", "Paket 10 [TCP Retransmission] nəyi göstərir?", "Bir seqment təkrar göndərilib — itki/gecikmə; bu kontekstdə təhlükəsizlik siqnalı deyil.",
      options=("Hücum", "Paket itkisi/gecikmə səbəbilə təkrar göndərmə — şəbəkə problemi", "Şifrələmə", "DNS xətası"), correct=1, hint="Filtr: tcp.analysis.retransmission"),
    T("w12", "capture", "Paket 3: legitim trafikin TLS SNI dəyəri?", "Server Name: www.example.com — şifrəli trafikdə belə hədəf ad Client Hello-da görünür.", accept=("www.example.com",), hint="Filtr: tls.handshake.extensions_server_name"),
    T("w13", "evidence", "Bunlardan hansı capture filter (BPF) sintaksisidir?", "host 192.168.10.31 and port 8080 — BPF; digərləri display filter-dir.",
      options=("ip.addr == 192.168.10.31 && tcp.port == 8080", "host 192.168.10.31 and port 8080", "http.request", "tcp.flags.syn == 1"), correct=1),
    T("w14", "evidence", "Statistics → Conversations çıxışına görə ən böyük çıxış (A→B) hansı cütdədir?", "192.168.10.31 → 203.0.113.66: 4.71 MB A→B — upload (exfil) ilə uyğun.",
      accept=("203.0.113.66", "192.168.10.31 -> 203.0.113.66", "192.168.10.31 → 203.0.113.66"),
      evidence="IPv4 Conversations\nAddress A        Address B        Packets  Bytes A→B   Bytes B→A   Duration\n192.168.10.31    203.0.113.66     3 412    4.71 MB     96 KB       199.5 s\n192.168.10.31    198.51.100.80    48       12 KB       310 KB      4.2 s\n192.168.10.31    192.168.10.53    6        480 B       620 B       12.0 s\n192.168.10.31    192.168.10.20    3        180 B       66 B        0.01 s"),
    T("w15", "evidence", "Bu tshark əmri nə çıxarır?", "Bütün HTTP sorğuları üçün mənbə IP, Host, URI və User-Agent — IOC siyahısı üçün.",
      options=("DNS cavabları", "HTTP sorğularının mənbəyi, host, URI və user-agent sahələri", "Faylları icra edir", "TLS açarları"), correct=1,
      evidence="tshark -r IR-2026-131.pcapng -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri -e http.user_agent"),
    T("w16", "evidence", "Bu capture üçün IOC-lardan hansı ən dəqiq (ən az false positive) aşkarlama verir?", "SHA-256 hash və tam URI+UA kombinasiyası dəqiqdir; IP dəyişə bilər, domen tez dəyişir. Hamısı hesabata yazılır, amma bloklama/ov üçün kombinasiya ən etibarlısıdır.",
      options=("Yalnız 8080 portu", "HTA faylının SHA-256 hash-i və /api/v2/sync + SyncAgent UA kombinasiyası", "Yalnız HTTP protokolu", "192.168.10.31"), correct=1),
)

SOC = Soc(
    "DNS ilə gizli kanal: anomal sorğu axını",
    "DNS server monitorinqi bir iş stansiyasından qəfil çoxlu uzun sorğu bildirir. Sizə sintetik PCAP xülasəsi, DNS statistikası və tshark çıxışı verilib. Bunun DNS tunneling olub-olmadığını müəyyən edin.",
    (
        ("tshark çıxışı (sintetik)",
         "tshark -r dns-case.pcapng -Y 'dns.flags.response == 0 && ip.src == 192.168.10.44' -T fields -e frame.time_utc -e dns.qry.type -e dns.qry.name\n"
         "2026-12-15 01:12:04Z  TXT  mzxw6ytboi2dsnrqgaydmnzv.0001.t.cdn-metrics.example\n2026-12-15 01:12:04Z  TXT  gezdgnbvgy3tqojqgezdgnbv.0002.t.cdn-metrics.example\n"
         "2026-12-15 01:12:05Z  TXT  nzxgs4zanfzsa4tfmfwca3dp.0003.t.cdn-metrics.example\n... (01:12–01:58 arası 18 440 sorğu, hamısı *.t.cdn-metrics.example)\n2026-12-15 01:58:41Z  TXT  fin.18440.t.cdn-metrics.example"),
        ("Statistika (sintetik)",
         "Host 192.168.10.44 (PC-HR-04), son 24 saat: adi gündə ~900 DNS sorğusu/gün, bu gecə 46 dəqiqədə 18 440.\nSorğu tipi: TXT 99.6%; orta ad uzunluğu 58 simvol; unikal subdomain: 18 440 (təkrar yoxdur).\n"
         "Cavablar: TXT \"ok\" / kiçik base32 bloklar.\ncdn-metrics.example: qeydiyyat 4 gün əvvəl, NS serveri 203.0.113.140, TI: məlum deyil.\nProxy logu: 192.168.10.44 bu gecə heç bir HTTP/HTTPS sorğusu etməyib (proxy bloklama siyasəti var)."),
        ("Kontekst",
         "PC-HR-04 — HR şöbəsi, istifadəçi s.hasanli (bu gecə ofisdə deyil). EDR: 00:55-də yeni planlaşdırılmış tapşırıq \"MetricsUpdater\" — powershell.exe -w hidden -ep bypass -f C:\\ProgramData\\mu.ps1"),
    ),
    (
        T("q1", "evidence", "Bu trafik hansı texnikadır?", "DNS tunneling — base32 kodlanmış məlumat subdomain-lərdə, ardıcıl sıra nömrələri (0001…18440), TXT sorğular, yeni domen, proxy bağlı olduğu üçün DNS kanalı seçilib.",
          options=("Normal CDN trafiki", "DNS tunneling ilə exfiltration/C2", "DNS amplification DDoS", "DHCP problemi"), correct=1),
        T("q2", "evidence", "Tunnel domeni (ikinci səviyyə)?", "cdn-metrics.example — bütün sorğular *.t.cdn-metrics.example.", accept=("cdn-metrics.example", "t.cdn-metrics.example")),
        T("q3", "evidence", "Hər sorğuda ~24 simvol base32 məlumat var (5 bit/simvol). Təxminən neçə KB məlumat çıxarılıb? (18 440 sorğu; tam ədəd, KB)",
          "24 × 5 bit = 120 bit = 15 bayt/sorğu; 18 440 × 15 ≈ 276 600 bayt ≈ 270 KB (təxmini; 260–280 qəbul olunur).",
          accept=("270", "270 kb", "~270", "276", "276 kb", "277", "280", "260")),
        T("q4", "evidence", "Bunu hansı DNS əlamətləri ilə aşkarlamaq olar (SIEM/Zeek qaydası)?", "Bir host-dan bir domenə qeyri-adi çox sorğu, uzun/yüksək entropiyalı subdomain-lər, TXT payının yüksəkliyi, unikal subdomain sayı, yeni qeydiyyatlı domen.",
          options=("Yalnız sorğu sayı > 1", "Host başına domen üzrə sorğu həcmi, subdomain uzunluğu/entropiyası, TXT payı, unikal subdomain sayı və domen yaşı", "Yalnız A sorğuları", "DNS-i söndürmək"), correct=1),
        T("q5", "evidence", "Dərhal addımlar?", "PC-HR-04-ü izolə et, cdn-metrics.example-i DNS-də sinkhole/blokla, planlaşdırılmış tapşırığı və mu.ps1-i EDR ilə topla (icra etmədən), hansı faylların oxunduğunu araşdır, daxili DNS-dən başqa xarici DNS-ə çıxışı blokla, digər host-larda eyni domeni ov et, eskalasiya.",
          options=("DNS serverini yenidən başlatmaq",
                   "Host-u izolə etmək, domeni DNS-də bloklamaq/sinkhole, MetricsUpdater tapşırığını və mu.ps1-i EDR ilə toplamaq (icra etmədən), 00:55-dən əvvəlki giriş vektorunu və oxunan HR fayllarını araşdırmaq, bütün host-larda cdn-metrics.example sorğularını ov etmək, IR-ə eskalasiya",
                   "Yalnız istifadəçiyə parol dəyişdirmək", "Heç nə — DNS təhlükəsizdir"), correct=1),
    ),
    "Nə baş verdiyini, sübutları, təxmini məlumat həcmini, aşkarlama məntiqini və tədbirləri yazın.",
    "PC-HR-04 (192.168.10.44, s.hasanli) 01:12–01:58 arası cdn-metrics.example domeninə 18 440 TXT sorğusu göndərib; subdomain-lər base32 kodlu, ardıcıl nömrələnmiş və unikaldır — DNS tunneling ilə exfiltration. Proxy bloklandığı üçün zərərli skript (00:55-də yaradılan \"MetricsUpdater\" tapşırığı, mu.ps1) DNS kanalını seçib. "
    "Hər sorğu ~15 bayt daşıyır → ~270 KB məlumat (HR sənədləri ehtimalı). Domen 4 günlükdür, NS 203.0.113.140.\n"
    "Tədbirlər: host-u izolə etmək; domeni sinkhole/bloklamaq; tapşırığı və skripti EDR ilə toplamaq (icra etmədən), giriş vektorunu (e-poçt, yükləmə) və oxunan faylları araşdırmaq; bütün mühitdə domen üzrə ov; yalnız daxili resolver-lərə DNS icazəsi, xarici 53/853/DoH-u bloklamaq; "
    "DNS analitikası qaydaları (sorğu həcmi, uzunluq, entropiya, TXT payı, yeni domen); HR məlumatı olduğu üçün hüquq/məxfilik komandası ilə eskalasiya.",
    ("DNS tunneling — base32 subdomain-lər, TXT", "cdn-metrics.example, 4 günlük domen", "~18 440 × 15 B ≈ 270 KB", "Proxy bağlı → DNS kanalı", "İzolə, sinkhole, EDR, ov, xarici DNS-i blokla"),
)

MODULE = TrackModule(
    key="wireshark", num=20, category="soc", title="Wireshark Analysis", title_az="Wireshark ilə analiz", icon="🦈",
    summary="Capture nöqtələri (SPAN, TAP), capture və display filter, pəncərə və vaxt formatı, filter sintaksisi, Follow Stream və Export Objects, Statistics (Conversations, Protocol Hierarchy, IO Graph), "
            "TCP analizi, zərərli trafiki tapmaq metodikası, tshark və sübutun idarə olunması — fişinq yükləməsi, beaconing, SMB scan və exfiltration capture-i ilə.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=CAPTURE, cli="",
    real_tools=(("Wireshark", "http.request  |  tcp.flags.syn == 1 && tcp.flags.ack == 0", "Sorğular və scan"), ("Wireshark", "Statistics → Conversations / Protocol Hierarchy / IO Graph", "Trafik xəritəsi"),
                ("Wireshark", "Follow → TCP Stream  |  File → Export Objects → HTTP", "Sessiya məzmunu və fayllar"), ("tshark", "tshark -r f.pcapng -Y 'http.request' -T fields -e http.host", "Avtomatlaşdırma"),
                ("Cisco CLI", "monitor session 1 source interface ...", "SPAN portu"), ("dumpcap", "dumpcap -i eth1 -b filesize:102400 -b files:10", "Ring buffer capture")),
    soc=SOC, platform=(("Learning: SIEM", "/learning/topics/siem"),),
)

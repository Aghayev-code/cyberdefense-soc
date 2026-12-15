"""Module 8: TCP, UDP and ports (from the artifact topic 1, sub-topics 11-12, plus handshake, flags, netstat, service discovery)."""
from __future__ import annotations

from app.training.networking.model import P
from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.track import Soc, TrackModule

PORTS = L(
    "ports", "Port anlayışı və port aralıqları",
    "IP cihazı tapır, port isə cihazdakı proqramı: HTTP 80, HTTPS 443, DNS 53, FTP 21, SMTP 25. Client təsadüfi böyük port işlədir.",
    [
        S("Port nədir?",
          "IP ünvanı paketi kompüterə çatdırır, port nömrəsi isə həmin kompüterdə hansı proqrama çatdırılacağını göstərir. Port 16 bitlik ədəddir (0–65535).",
          "IP çoxmənzilli binanın ünvanıdır, port isə mənzil nömrəsi. Kuryer binaya (IP) gəlir, amma bağlamanı konkret mənzilə verir, məsələn 443-cü \"veb server mənzili\"nə.",
          "Bir serverdə həm veb sayt (port 80/443), həm də DNS (port 53) işləyə bilər. Hansı xidmətin cavab verəcəyini port müəyyən edir.",
          table=[["Aralıq", "Adı", "Kim istifadə edir?", "Nümunə"],
                 ["0 – 1023", "Well-known ports (məşhur portlar)", "Standart server xidmətləri", "80 HTTP, 443 HTTPS, 53 DNS, 25 SMTP, 21 FTP, 22 SSH"],
                 ["1024 – 49151", "Registered ports (qeydiyyatlı)", "Konkret tətbiqlər", "3389 RDP, 3306 MySQL, 8080 alternativ HTTP"],
                 ["49152 – 65535", "Dynamic / Ephemeral (müvəqqəti)", "Client-in avtomatik seçdiyi mənbə portu", "Brauzer: 50123 → server: 443"]]),
        S("Socket",
          "Socket = IP + Port + Protokol, məsələn: 192.168.1.10:50123 → 10.10.10.3:443 (TCP). Bir kompüterdə eyni anda onlarla brauzer tabı açıq ola bilər. Hər biri fərqli source port istifadə etdiyi üçün cavablar qarışmır.",
          "Socket telefon zənginin tam qeydidir: kim (IP), hansı xətdən (port), hansı operatorla (protokol).",
          "Brauzerdə 10 tab açıqdır. Server hamısına 443-dən cavab verir, amma hər cavab tabın öz source portuna qayıdır.",
          code="192.168.1.10:50123  →  10.10.10.3:443   (TCP)\n192.168.1.10:50124  →  10.10.10.3:443   (TCP)\n192.168.1.10:61001  →  192.168.1.53:53   (UDP)"),
        S("Ən vacib portlar (yadda saxlayın)",
          "SOC analitiki bu portları görəndə xidməti dərhal tanımalıdır.",
          "Bu portlar binadakı məşhur mənzillərdir: hamı bilir ki, 443-də \"təhlükəsiz veb\" yaşayır.",
          "Firewall logunda \"dst_port=3389\" görmək — kimsə RDP ilə uzaqdan masaüstünə qoşulmağa çalışır deməkdir.",
          table=[["Port", "Protokol", "Xidmət"], ["20/21", "TCP", "FTP (data / control)"], ["22", "TCP", "SSH, SFTP"], ["23", "TCP", "Telnet (şifrəsiz!)"],
                 ["25", "TCP", "SMTP"], ["53", "UDP/TCP", "DNS"], ["67/68", "UDP", "DHCP (server / client)"], ["80", "TCP", "HTTP"],
                 ["110", "TCP", "POP3"], ["143", "TCP", "IMAP"], ["443", "TCP", "HTTPS"], ["445", "TCP", "SMB"], ["3389", "TCP", "RDP"]],
          note="Qeyri-standart portda tanış xidmət (məsələn 8443-də HTTPS və ya 4444-də nəsə) həmişə əlavə yoxlama tələb edir: zərərli proqramlar tez-tez qeyri-adi portlardan istifadə edir.", kind="soc"),
    ],
    [
        Q("q1", "Port nömrəsi nəyi müəyyən edir?", ["Hansı kompüterə çatdırılacağını", "Kompüterdə hansı proqrama (xidmətə) çatdırılacağını", "Hansı router-dən keçəcəyini", "Kabelin sürətini"], 1, "IP cihazı, port isə cihazdakı proqramı (xidməti) müəyyən edir."),
        Q("q2", "HTTPS standart olaraq hansı portu istifadə edir?", ["80", "53", "443", "3389"], 2, "HTTPS 443/TCP, HTTP isə 80/TCP portunu istifadə edir."),
        Q("q3", "Brauzerin seçdiyi 50123 kimi source port hansı aralığa aiddir?", ["Well-known", "Registered", "Dynamic / Ephemeral", "Reserved"], 2, "49152–65535 aralığı müvəqqəti (ephemeral) portlardır, client onları avtomatik seçir."),
        Q("q4", "Firewall logunda dst_port=3389 görünür. Bu hansı xidmətdir?", ["SSH", "RDP (uzaq masaüstü)", "SMB", "DNS"], 1, "3389/TCP RDP-nin portudur."),
    ],
    [PT("t1-k", "HTTP paketində portları gör", "ok", [
        ("sim", "Simulation Mode → Edit Filters → yalnız HTTP və TCP."),
        ("do", "PC0 → Web Browser → http://192.168.1.100 → Go."),
        ("sim", "Capture/Forward ilə irəliləyin; Event List-də HTTP sətrinə klikləyin."),
        ("look", "OSI Model tabı → Layer 4: Src Port: 1025 (və ya başqa böyük ədəd), Dst Port: 80. Cavab paketində portlar yer dəyişir."),
    ], "Client tərəf təsadüfi port, server tərəf tanınmış port 80 istifadə edir.")],
)

TCP_UDP = L(
    "tcp-udp", "TCP və UDP",
    "TCP əvvəlcə əlaqə qurur (SYN → SYN-ACK → ACK) və itəni təkrar göndərir: web, mail, FTP. UDP əlaqəsiz və sürətlidir: DNS, DHCP, video, səs.",
    [
        S("İki nəqliyyat protokolu",
          "Transport layer-in (L4) iki əsas protokolu var: TCP və UDP.",
          "TCP sifarişli məktubdur: alanda imza atılır, itərsə poçt yenidən göndərir, çoxsəhifəli sənəd düzgün sırada yığılır. UDP radio yayımıdır: kim eşitdi, eşitdi; bir söz qaçsa, təkrarlanmır, amma heç kim də gözləmir.",
          "Faylı yükləyəndə (TCP) bir bayt da itməməlidir. Video zəngdə (UDP) bir kadr itsə, onu sonra göstərməyin mənası yoxdur — söhbət davam edir.",
          table=[["Xüsusiyyət", "TCP (Transmission Control Protocol)", "UDP (User Datagram Protocol)"],
                 ["Bağlantı", "Bağlantı yönümlü (connection-oriented): əvvəlcə 3-way handshake", "Bağlantısız (connectionless): birbaşa göndərir"],
                 ["Etibarlılıq", "Zəmanətli: hər hissə ACK ilə təsdiqlənir, itən yenidən göndərilir", "Zəmanət yoxdur, itən itir"],
                 ["Sıra", "Sequence nömrələri ilə düzgün sıra təmin olunur", "Sıra təmin olunmur"],
                 ["Axın nəzarəti", "Var (window size, congestion control)", "Yoxdur"],
                 ["Başlıq ölçüsü", "Minimum 20 bayt", "8 bayt"],
                 ["Sürət / gecikmə", "Bir qədər yavaş", "Çox sürətli, aşağı gecikmə"],
                 ["PDU adı", "Segment", "Datagram"],
                 ["İstifadə", "HTTP/HTTPS, SMTP, POP3, IMAP, FTP, SSH, Telnet", "DNS, DHCP, VoIP, video zəng, onlayn oyun, TFTP, SNMP, Syslog"]]),
        S("TCP 3-way handshake",
          "TCP məlumat göndərməzdən əvvəl üç paketlə əlaqə qurur:\n"
          "• SYN — client: \"Danışaq?\"\n• SYN+ACK — server: \"Hazıram, sən də hazırsan?\"\n• ACK — client: \"Hazıram.\" Əlaqə quruldu, indi HTTP data gedə bilər.",
          "Telefonla danışmazdan əvvəl \"Alo?\" — \"Bəli, eşidirəm, siz eşidirsiniz?\" — \"Bəli\" demək kimi.",
          "Sayt açılmayanda Wireshark-da yalnız SYN görürsünüzsə və cavab gəlmirsə, server ya söndürülüb, ya da firewall bağlantını bloklayır.",
          code="Client                Server\n  | ---- SYN ---------> |\n  | <--- SYN, ACK ------ |\n  | ---- ACK ---------> |\n  | ==== data ========= |"),
    ],
    [
        Q("q1", "Hansı protokol itən məlumatı yenidən göndərir?", ["UDP", "TCP", "ICMP", "ARP"], 1, "TCP ACK və retransmission ilə çatdırılmanı zəmanət edir."),
        Q("q2", "TCP handshake-in düzgün ardıcıllığı hansıdır?", ["SYN → ACK → SYN-ACK", "SYN → SYN-ACK → ACK", "ACK → SYN → FIN", "SYN-ACK → SYN → ACK"], 1, "Client SYN göndərir, server SYN-ACK ilə cavab verir, client ACK ilə təsdiqləyir."),
        Q("q3", "DNS sorğuları adətən hansı protokol və portla gedir?", ["TCP 80", "UDP 53", "TCP 25", "UDP 67"], 1, "DNS sorğuları adətən UDP 53 ilə gedir (böyük cavablar və zone transfer üçün TCP 53)."),
        Q("q4", "Video zəng üçün niyə UDP üstün tutulur?", ["Çünki şifrələnir", "Çünki aşağı gecikmə vacibdir və itən kadrı təkrar göndərməyin mənası yoxdur", "Çünki portu yoxdur", "Çünki TCP video ötürə bilmir"], 1, "Real vaxt tətbiqlərində gecikmə etibarlılıqdan vacibdir."),
    ],
    [PT("t1-l", "TCP handshake və UDP-ni müqayisə et", "ok", [
        ("sim", "Simulation → Edit Filters → TCP və DNS (digərləri işarəsiz)."),
        ("do", "PC0 → Web Browser → http://192.168.1.100 → Go. Capture/Forward ilə irəliləyin."),
        ("look", "İlk 3 TCP paketinə klikləyin → Layer 4-də TCP Flags: SYN, sonra SYN+ACK, sonra ACK."),
        ("do", "Server0 → Services → DNS → On edin, Name test.local, Address 192.168.1.100, Add. PC0 → IP Configuration → DNS Server 192.168.1.100. Brauzerdə http://test.local."),
        ("look", "DNS paketinə klikləyin: Layer 4 UDP, Dst Port 53 — handshake yoxdur, birbaşa sorğu gedir."),
    ], "TCP əvvəl 3 paketlə əlaqə qurur, UDP (DNS) isə dərhal sorğu göndərir.")],
)

FLAGS = L(
    "tcp-flags", "TCP başlığı, flag-lar və bağlantının həyat dövrü",
    "TCP başlığında portlar, sequence/acknowledgment nömrələri, pəncərə ölçüsü və flag-lar var. SYN bağlantı açır, ACK təsdiqləyir, FIN nəzakətlə bağlayır, RST qəfil kəsir, PSH məlumatı dərhal ötürür. Flag kombinasiyaları skanları və hücumları tanımağa kömək edir.",
    [
        S("TCP başlığının əsas sahələri",
          "• Source Port / Destination Port (16 bit hər biri).\n• Sequence Number — bu seqmentin ilk baytının nömrəsi (məlumatı sıraya düzmək üçün).\n• Acknowledgment Number — \"bu nömrəyə qədər aldım, növbətini gözləyirəm\".\n"
          "• Flags — SYN, ACK, FIN, RST, PSH, URG (və ECE/CWR).\n• Window — qəbul edənin hələ ala biləcəyi məlumat həcmi (flow control).\n• Checksum — xətanın aşkarlanması.",
          "Sequence nömrələri kitabın səhifə nömrələridir: səhifələr qarışıq gəlsə də, düzgün sıraya düzmək olar; itən səhifə yenidən istənilir.",
          table=[["Flag", "Mənası", "Harada görünür?"],
                 ["SYN", "Bağlantı açmaq, sequence nömrəsini sinxronlaşdırmaq", "Handshake-in 1-ci və 2-ci addımı"],
                 ["ACK", "Alınanı təsdiqləmək", "Handshake-dən sonrakı demək olar ki, bütün seqmentlər"],
                 ["FIN", "Göndərəcəyim məlumat bitdi — nəzakətli bağlama", "Bağlantının sonu (4 addımlı bağlama)"],
                 ["RST", "Bağlantını dərhal kəs / bu portda heç kim yoxdur", "Bağlı porta SYN-ə cavab, xəta, firewall reset"],
                 ["PSH", "Məlumatı buferdə saxlamadan tətbiqə ver", "İnteraktiv trafik, HTTP cavabları"],
                 ["URG", "Təcili məlumat (nadir)", "Köhnə Telnet; bu gün demək olar ki, yoxdur"]]),
        S("Bağlantının açılması və bağlanması",
          "Açılma (3-way handshake): Client → SYN → Server; Server → SYN-ACK → Client; Client → ACK → Server. Bundan sonra məlumat ötürülür.\n"
          "Bağlanma (4 addım): FIN → ACK, sonra qarşı tərəf FIN → ACK. Bağlantını ilk bağlayan tərəf bir müddət TIME_WAIT vəziyyətində qalır (gecikmiş paketlər üçün).\n"
          "Bağlı porta SYN göndəriləndə server RST-ACK qaytarır (\"Connection refused\"). Firewall isə SYN-i səssizcə ata bilər — onda client cavab gözləyib timeout alır.",
          "Telefon zəngi: \"Alo?\" (SYN) — \"Alo, eşidirəm\" (SYN-ACK) — \"Yaxşı, danışıram\" (ACK). Sonda: \"Sağ ol\" (FIN) — \"Sağ ol\" (ACK)...",
          code="Client                         Server :443\n  │ ── SYN  seq=1000 ───────────▶ │\n  │ ◀── SYN-ACK seq=5000 ack=1001  │\n  │ ── ACK  ack=5001 ───────────▶ │   bağlantı ESTABLISHED\n  │ ══ məlumat (PSH,ACK) ═══════▶ │\n  │ ── FIN,ACK ─────────────────▶ │\n  │ ◀── ACK ; ◀── FIN,ACK         │\n  │ ── ACK ─────────────────────▶ │   client: TIME_WAIT"),
        S("Flag-lar və SOC",
          "Flag nümunələri hücumu tanımağa kömək edir:\n"
          "• Çoxlu SYN, az ACK — SYN scan (yarımçıq bağlantılar) və ya SYN flood.\n• Bir mənbədən çox porta SYN, cavabda çoxlu RST — port scan (bağlı portlar RST qaytarır).\n"
          "• Qəribə kombinasiyalar: FIN+PSH+URG (\"Xmas scan\"), heç bir flag (\"NULL scan\") — normal trafikdə olmur, skan alətlərinin əlamətidir.\n"
          "• Uzun müddət açıq qalan, az məlumat daşıyan bağlantılar — C2 beacon şübhəsi (Modul 22).",
          "Flag-lar söhbətin intonasiyasıdır: eyni sözlər, amma tonu şübhəli ola bilər.",
          code="Wireshark filtrləri:\ntcp.flags.syn == 1 && tcp.flags.ack == 0      ! yalnız SYN (bağlantı cəhdləri)\ntcp.flags.reset == 1                           ! RST paketləri\ntcp.flags == 0x029                             ! FIN+PSH+URG (Xmas)\ntcp.analysis.retransmission                    ! təkrar göndərmələr (itki)",
          note="Zeek conn.log-da conn_state sahəsi bunu xülasə edir: S0 — SYN göndərilib, cavab yoxdur; REJ — RST ilə rədd edilib; SF — normal açılıb-bağlanıb. Bunu Modul 22-də işləyəcəyik.", kind="soc"),
    ],
    [
        Q("q1", "Bağlı TCP porta SYN göndəriləndə server adətən nə qaytarır?", ["SYN-ACK", "RST(-ACK)", "FIN", "Heç nə"], 1, "Bağlı port RST ilə cavab verir: Connection refused."),
        Q("q2", "Hansı flag bağlantını nəzakətlə bağlayır?", ["RST", "SYN", "FIN", "URG"], 2, "FIN \"göndərəcəyim bitdi\" deməkdir; RST isə qəfil kəsir."),
        Q("q3", "Sequence nömrəsinin vəzifəsi nədir?", ["Portu seçmək", "Baytların sırasını izləmək və itkini aşkarlamaq", "IP-ni şifrələmək", "TTL-i saymaq"], 1, "TCP sequence/ack nömrələri ilə etibarlı, sıralı çatdırılma təmin edir."),
        Q("q4", "Bir mənbədən minlərlə SYN, demək olar ki, heç bir ACK yoxdur. Bu nədir?", ["Normal veb trafik", "SYN scan və ya SYN flood", "DNS sorğusu", "ARP spoofing"], 1, "Handshake tamamlanmır — skan və ya flood əlamətidir."),
    ],
)

NETSTAT = L(
    "netstat", "netstat və socket-lər: kompüterimdə kim kiminlə danışır?",
    "netstat (və ya PowerShell Get-NetTCPConnection, Linux ss) kompüterin açıq bağlantılarını və dinləyən portlarını göstərir. -a dinləyənləri, -n rəqəmləri, -o proses ID-ni əlavə edir. Naməlum dinləyən port və ya qəribə xarici bağlantı insident araşdırmasının başlanğıcıdır.",
    [
        S("netstat çıxışını oxumaq",
          "Hər sətir bir socket-dir: Proto, Local Address (mənim IP:portum), Foreign Address (qarşı tərəf), State və PID.\n"
          "Vəziyyətlər: LISTENING — port gələn bağlantı gözləyir (server rolu); ESTABLISHED — aktiv bağlantı; TIME_WAIT — bağlantı yenicə bağlanıb; SYN_SENT — bağlantı cəhdi, cavab gözlənilir (çoxlu SYN_SENT → skan və ya bloklanmış çıxış); CLOSE_WAIT — qarşı tərəf bağlayıb, proqram hələ bağlamayıb.\n"
          "0.0.0.0:445 — bütün interfeyslərdə 445-i dinləyir; 127.0.0.1:xxxx — yalnız kompüterin özündən çatılır.",
          "netstat evin bütün telefon xətlərinin siyahısıdır: hansı xətt danışır, hansı zəng gözləyir, kim zəng edir.",
          code="C:\\>netstat -ano\n\nActive Connections\n\n  Proto  Local Address          Foreign Address        State           PID\n  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       912\n  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4\n  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1176\n  TCP    0.0.0.0:4444           0.0.0.0:0              LISTENING       6120\n  UDP    0.0.0.0:68             *:*                                    1288\n  TCP    192.168.10.25:50123    192.168.20.80:80       ESTABLISHED     4120\n  TCP    192.168.10.25:50511    192.168.20.25:25       TIME_WAIT       0\n  TCP    192.168.10.25:50980    203.0.113.10:443       ESTABLISHED     4120"),
        S("Şübhəli nümunələr",
          "• Tanınmayan yüksək portda LISTENING (məs. 4444, 1337, 31337) — arxa qapı (backdoor) və ya icazəsiz proqram şübhəsi. 4444 bir çox hücum alətinin default portudur.\n"
          "• İş stansiyasında 3389 (RDP) LISTENING — siyasətə ziddirsə, açıq hücum səthidir.\n• Naməlum xarici IP-yə uzunmüddətli ESTABLISHED — C2 (command and control) şübhəsi.\n• Çoxlu SYN_SENT müxtəlif IP-lərə — kompüter skan edir (zərərli proqram, worm).\n"
          "Növbəti addım: PID-ni prosesə bağlamaq (tasklist /fi \"PID eq 6120\" və ya Task Manager → Details) və prosesin faylını, imzasını, başlama vaxtını yoxlamaq.",
          "Evdə heç kimin tanımadığı telefon xəttinin zəng gözləməsi — kim çəkib bu xətti?",
          code="C:\\>tasklist /fi \"PID eq 6120\"\nImage Name                     PID Session Name        Session#    Mem Usage\n========================= ======== ================ =========== ============\nupdsvc.exe                    6120 Console                    1      8,412 K\n\nPowerShell alternativi:\nGet-NetTCPConnection -State Listen | Sort-Object LocalPort\nGet-Process -Id 6120 | Select-Object Name, Path, StartTime",
          note="SOC baxışı: EDR alətləri eyni məlumatı (proses → socket) avtomatik toplayır. netstat isə hər Windows-da olan, ilk 5 dəqiqədə istifadə olunan alətdir. Nəticəni dəyişməzdən əvvəl çıxışı fayla yazıb sübut kimi saxlayın: netstat -ano > netstat.txt", kind="soc"),
    ],
    [
        Q("q1", "netstat-da LISTENING nə deməkdir?", ["Bağlantı bağlanıb", "Port gələn bağlantıları gözləyir (server rolu)", "Paket itib", "DNS sorğusu gedir"], 1, "LISTENING — proqram həmin portda gələn bağlantı gözləyir."),
        Q("q2", "netstat-da proses ID-ni göstərən parametr hansıdır?", ["-a", "-n", "-o", "-r"], 2, "-o owning process ID-ni əlavə edir; -ano ən çox istifadə olunan kombinasiyadır."),
        Q("q3", "İş stansiyasında 0.0.0.0:4444 LISTENING görünür. Düzgün ilk addım hansıdır?", ["Görməzdən gəlmək", "PID-ni prosesə bağlamaq, çıxışı sübut kimi saxlamaq və SOC-a bildirmək", "Kompüteri dərhal formatlamaq", "Portu routerdə açmaq"], 1, "Əvvəlcə nə olduğunu müəyyən edirik və sübutu qoruyuruq."),
        Q("q4", "127.0.0.1:5000 LISTENING nə deməkdir?", ["Port internetdən açıqdır", "Port yalnız kompüterin özündən çatılır", "Port bağlıdır", "UDP-dir"], 1, "Loopback-da dinləyən xidmət şəbəkədən görünmür."),
    ],
)

NMAP = L(
    "service-discovery", "Xidmət kəşfi: Nmap — yalnız icazəli laboratoriyada",
    "Nmap şəbəkədə canlı hostları (host discovery) və açıq portları/xidmətləri (port scan) tapan alətdir. Müdafiəçilər onu öz şəbəkələrinin inventarı və zəifliklərin yoxlanması üçün, hücumçular isə kəşfiyyat üçün istifadə edir. İcazəsiz skan qanunsuzdur; bu platformada yalnız sintetik lab şəbəkəsi skan olunur.",
    [
        S("Etika və qanun",
          "Port skanı \"zərərsiz\" görünsə də, başqasının sisteminə icazəsiz skan bir çox ölkədə qanun pozuntusu, şirkətlərdə isə siyasət pozuntusudur. Qayda: yalnız öz və ya yazılı icazə alınmış şəbəkənizi skan edin (pentest müqaviləsi, laboratoriya). İş yerində skan etməzdən əvvəl şəbəkə və SOC komandasına xəbər verin — əks halda alert yaradacaqsınız.",
          "Qonşunun qapı-pəncərəsini yoxlamaq üçün onun icazəsi lazımdır — niyyətiniz yaxşı olsa belə.",
          note="Platformanın Lab Terminalındakı nmap əmri real skan etmir: yalnız 192.168.10.0/24 və 192.168.20.0/24 sintetik lab şəbəkəsinin simulyasiya olunmuş cavablarını göstərir.", kind="warn"),
        S("Əsas skan növləri",
          "• Host discovery (ping scan): nmap -sn 192.168.20.0/24 — hansı hostlar canlıdır (ICMP, ARP, TCP 80/443 sorğuları ilə).\n"
          "• TCP SYN scan (\"half-open\"): nmap -sS <host> — SYN göndərir; SYN-ACK gəlsə port açıqdır (sonra RST ilə bağlayır), RST gəlsə bağlıdır, cavab yoxdursa filtered (firewall).\n"
          "• TCP connect scan: nmap -sT — tam handshake (admin hüququ olmadan).\n• UDP scan: nmap -sU — yavaş və qeyri-müəyyən (cavab olmaması açıq və ya filtered ola bilər).\n"
          "• Versiya aşkarlama: nmap -sV — portda hansı proqram və versiya işləyir.\n• Default 1000 ən populyar port skan olunur; -p 1-65535 bütün portlar.",
          "Host discovery evlərin işığının yanıb-yanmadığına baxmaqdır; port scan isə hər evin qapı və pəncərələrini yoxlamaq.",
          table=[["Nmap nəticəsi", "Nə deməkdir?", "Paket səviyyəsində"], ["open", "Portda xidmət dinləyir", "SYN → SYN-ACK"], ["closed", "Host var, portda heç kim yoxdur", "SYN → RST"], ["filtered", "Firewall cavabı bloklayır", "SYN → (cavab yoxdur) və ya ICMP unreachable"]],
          code="$ nmap -sn 192.168.20.0/24\nNmap scan report for r1.netlab.local (192.168.20.1)\nHost is up.\nNmap scan report for intranet.netlab.local (192.168.20.80)\nHost is up.\n...\n\n$ nmap 192.168.20.21\nPORT      STATE  SERVICE\n21/tcp    open   ftp\n22/tcp    open   ssh"),
        S("Skan şəbəkədə necə görünür? (müdafiəçi baxışı)",
          "• Firewall/IDS: bir mənbədən qısa müddətdə çoxlu fərqli porta (vertical scan) və ya çoxlu hosta eyni porta (horizontal scan) bağlantı cəhdləri.\n"
          "• Zeek conn.log: eyni mənbədən çoxlu S0/REJ vəziyyətli qısa bağlantılar.\n• Suricata qaydaları: \"ET SCAN Nmap\", \"ET SCAN Potential SSH Scan\".\n"
          "• Ardıcıl port nömrələri, çox qısa interval, eyni source port — alət əlamətləri.\n"
          "Daxili hostdan skan xüsusilə ciddidir: ya icazəsiz fəaliyyət (işçi, alət), ya da kompromis olmuş kompüterin lateral movement kəşfiyyatı.",
          "Gecə bütün qapıların dəstəyini bir-bir yoxlayan adam — mühafizə kamerası onu dərhal görür.",
          code="NÜMUNƏ LOG — sintetik\n10:41:02 DENY TCP 192.168.10.77:40112 -> 192.168.20.21:23\n10:41:02 DENY TCP 192.168.10.77:40112 -> 192.168.20.21:25\n10:41:02 DENY TCP 192.168.10.77:40112 -> 192.168.20.21:53\n... (1000 sətir, 14 saniyə)\n[IDS] ET SCAN Possible Nmap SYN scan src=192.168.10.77 dst=192.168.20.21",
          note="SOC qərarı üçün suallar: skan icazəli idimi (change ticket, pentest təqvimi)? Mənbə kimdir (DHCP/MAC → istifadəçi)? Skan uğurlu olubmu (açıq portlar tapılıbmı) və ardınca həmin portlara real bağlantı olubmu?", kind="soc"),
    ],
    [
        Q("q1", "nmap -sn nə edir?", ["Bütün 65535 portu skan edir", "Yalnız canlı hostları tapır (host discovery)", "Hostu söndürür", "Şifrələri sınayır"], 1, "-sn port skanı etmədən host discovery edir."),
        Q("q2", "SYN scan-da SYN göndərilib, cavab gəlməyib. Nmap portu necə göstərir?", ["open", "closed", "filtered", "up"], 2, "Cavab yoxdursa, firewall bloklayır — filtered."),
        Q("q3", "Başqa şirkətin serverini \"yoxlamaq üçün\" icazəsiz skan etmək...", ["Həmişə qanunidir", "Qanun və siyasət pozuntusu ola bilər — yazılı icazə lazımdır", "Yalnız gecə qanunidir", "Yalnız UDP olsa qanunidir"], 1, "İcazəsiz skan qanuni və etik problemdir."),
        Q("q4", "Bir mənbədən çoxlu hosta eyni porta (məs. 445) cəhd nə adlanır?", ["Vertical scan", "Horizontal scan", "SYN-ACK", "DNS sweep"], 1, "Horizontal — eyni port, çox host (worm-lar bunu edir); vertical — bir host, çox port."),
    ],
    [PT("t-nmap-pt", "Packet Tracer-də portların açıq/bağlı olmasını yoxla", "lim", [
        ("do", "Server-də Services tabında HTTP-ni On, FTP-ni Off edin."),
        ("sim", "Simulation → filter TCP. PC-dən brauzerlə http://<server IP> açın: SYN → SYN-ACK → ACK görünür (port 80 açıq)."),
        ("do", "PC → Desktop → Command Prompt: ftp <server IP>."),
        ("look", "FTP söndürülüb: SYN-ə RST cavabı (port 21 bağlı) görünür."),
    ], "Açıq port SYN-ACK, bağlı port RST ilə cavab verir — Nmap-in open/closed nəticələri məhz bundan çıxır.",
       "Packet Tracer-də Nmap yoxdur; skan məntiqi handshake paketləri ilə əyani göstərilir. Nmap məşqi platformanın Lab Terminalındadır (yalnız sintetik lab şəbəkəsi).")],
)

RELIABILITY = L(
    "tcp-reliability", "TCP etibarlılığı: sequence/ack, pəncərə və tıxac nəzarəti",
    "TCP hər baytı nömrələyir (sequence number), qəbuledici aldığını təsdiqləyir (acknowledgment), itən seqmentləri yenidən göndərir (retransmission), qəbuledicinin imkanına görə sürəti tənzimləyir (window — flow control) və şəbəkə tıxacına reaksiya verir (congestion control: slow start, congestion avoidance).",
    [
        S("Sequence və acknowledgment",
          "Handshake-də hər tərəf təsadüfi başlanğıc nömrəsi (ISN) seçir. Wireshark rahatlıq üçün nisbi nömrələr göstərir (Seq=1). ACK = \"növbəti gözlədiyim bayt\". Məsələn, müştəri Seq=1 ilə 500 bayt göndərir → server ACK=501 cavabı verir.",
          "Kitab səhifələrini nömrələyib poçtla göndərmək kimidir: alan \"501-ci səhifədən davam et\" yazırsa, 1–500 çatıb; 300-cü itibsə, \"301-dən\" yazacaq və göndərən yenidən göndərəcək.",
          code="1  Client → Server  [SYN] Seq=0\n2  Server → Client  [SYN, ACK] Seq=0 Ack=1\n3  Client → Server  [ACK] Seq=1 Ack=1\n4  Client → Server  [PSH, ACK] Seq=1 Ack=1 Len=500\n5  Server → Client  [ACK] Seq=1 Ack=501\n6  Client → Server  [PSH, ACK] Seq=501 Ack=1 Len=500\n7  (itdi)  ...  Server → Client [ACK] Ack=501 (Dup ACK)\n8  Client → Server  [TCP Retransmission] Seq=501 Len=500"),
        S("Window, MSS və tıxac",
          "• Window size — qəbuledicinin təsdiq gözləmədən qəbul edə biləcəyi bayt miqdarı (window scaling ilə böyüdülür). Window = 0 (Zero Window) — qəbuledici doludur, göndərən gözləməlidir.\n• MSS — bir seqmentdəki maksimum data (adətən 1460 = 1500 MTU − 20 IP − 20 TCP). VPN/tunellərdə MTU kiçilir — böyük paketlər \"ilişir\" (MTU problemləri).\n"
          "• Slow start — əlaqə kiçik pəncərə ilə başlayır və itki olmadıqca sürətlə artır; itki olanda azalır. Ona görə də qısa əlaqələr tam sürətə çatmır.",
          table=[["Wireshark mesajı", "Mənası"], ["[TCP Retransmission]", "Seqment təkrar göndərilib"], ["[TCP Dup ACK]", "Qəbuledici eyni ACK-i təkrarlayır — boşluq var"], ["[TCP ZeroWindow]", "Qəbuledicinin buferi doludur"], ["[TCP Previous segment not captured]", "Capture-də boşluq (itki və ya capture problemi)"]],
          note="SOC baxışı: çox sayda retransmission və RST həm şəbəkə problemi, həm də IPS-in sessiyanı kəsməsi və ya scan nəticəsi ola bilər — kontekstə (mənbə, hədəf, vaxt) baxın.", kind="soc"),
    ],
    [
        Q("q1", "Müştəri Seq=1, Len=500 göndərir. Serverin gözlənilən ACK nömrəsi?", ["500", "501", "1", "1000"], 1, "Növbəti gözlənilən bayt."),
        Q("q2", "Zero Window nə deməkdir?", ["Əlaqə bağlanıb", "Qəbuledicinin buferi doludur — göndərən gözləməlidir", "Port bağlıdır", "Paket itib"], 1, "Flow control."),
        Q("q3", "Standart Ethernet-də TCP MSS adətən neçədir?", ["1500", "1460", "576", "65535"], 1, "1500 − 40."),
        Q("q4", "Dup ACK-lər ardınca retransmission nəyi göstərir?", ["Normal bağlanma", "Bir seqment itib və yenidən göndərilib", "Hücum", "DNS"], 1, "Fast retransmit."),
    ],
    [PT("p8-seq", "Sequence/ACK nömrələrini izlə", "ok", [
        ("do", "PC → Server HTTP (Web Browser) — Simulation rejimində."),
        ("sim", "TCP PDU-larını açın: Outbound PDU Details → TCP: Sequence Number, Ack Number, Window."),
        ("look", "Hər data seqmentindən sonra ACK-in data uzunluğu qədər artması."),
    ], "TCP nömrələməsini görmək.")],
)

UDP_APPS = L(
    "udp-services", "UDP xidmətləri, QUIC və amplification",
    "UDP əlaqəsizdir: handshake yoxdur, təsdiq yoxdur, sıra yoxdur — sadə və sürətli. Etibarlılıq lazımdırsa, tətbiq özü təmin edir (DNS təkrar sorğu, QUIC öz mexanizmi). Real vaxt (səs, video, oyun) üçün gecikmiş paket itmiş paketdən pisdir — UDP seçilir.",
    [
        S("UDP üzərində işləyən xidmətlər",
          "UDP başlığı cəmi 8 baytdır: mənbə portu, təyinat portu, uzunluq, checksum. TCP-nin 20+ baytlıq başlığı və handshake-i ilə müqayisədə çox yüngüldür.",
          table=[["Xidmət", "Port", "Niyə UDP?"], ["DNS", "53", "Kiçik sorğu/cavab, sürət (böyük cavablar/zone transfer — TCP 53)"], ["DHCP", "67/68", "Müştərinin hələ IP-si yoxdur — broadcast"], ["NTP", "123", "Kiçik, tez-tez"],
                 ["SNMP / trap", "161 / 162", "Yüngül monitorinq"], ["Syslog", "514", "Sadə log göndərmə (itə bilər!)"], ["TFTP", "69", "Sadə fayl ötürmə (cihaz konfiqləri, PXE)"], ["RTP (VoIP)", "dinamik", "Real vaxt"], ["QUIC / HTTP/3", "443/UDP", "Daha tez əlaqə, TLS 1.3 daxilində"],
                 ["WireGuard / IPsec NAT-T", "51820 / 4500", "VPN tunelləri"]]),
        S("QUIC və görünürlük",
          "QUIC (HTTP/3) TLS 1.3-ü nəqliyyata birləşdirir və UDP 443 üzərində işləyir. Brauzerlər (Chrome, Edge) Google/YouTube kimi saytlarla QUIC istifadə edir. Bir çox proxy və TLS inspection həlli QUIC-i görə bilmir — ona görə korporativ şəbəkələr çox vaxt UDP 443-ü bloklayır ki, brauzer TCP/HTTPS-ə qayıtsın və trafik yoxlanıla bilsin.",
          note="Firewall-da \"UDP 443 allow any\" qaydası proxy-dən yan keçən kanal ola bilər — siyasətlə uyğunluğu yoxlayın.", kind="soc"),
        S("UDP amplification (müdafiəçi baxışı)",
          "UDP-də mənbə IP saxtalaşdırıla bilər (handshake yoxdur). Hücumçu qurbanın IP-si ilə kiçik sorğu göndərir, açıq server böyük cavabı qurbana göndərir: DNS (open resolver, ANY), NTP (monlist), memcached (11211), SSDP (1900), CLDAP (389). Gücləndirmə əmsalı 50–50 000× ola bilər.\n"
          "Müdafiə: internetə açıq resolver/NTP/memcached olmamalı; BCP38 (çıxışda saxta mənbə IP-ləri bloklamaq); rate limiting; DDoS qoruması.",
          note="Öz şəbəkənizdə açıq UDP xidmətlərini yalnız icazəli inventar skanları ilə yoxlayın. Başqalarının serverlərini \"amplifikasiya üçün\" yoxlamaq qanunsuzdur.", kind="warn"),
    ],
    [
        Q("q1", "DHCP niyə UDP istifadə edir?", ["Daha təhlükəsizdir", "Müştərinin hələ IP-si yoxdur, broadcast ilə sadə mübadilə lazımdır", "TCP qadağandır", "Şifrələmə üçün"], 1, "TCP handshake üçün ünvan lazımdır."),
        Q("q2", "Korporativ firewall-lar niyə UDP 443-ü (QUIC) tez-tez bloklayır?", ["QUIC yavaşdır", "Proxy/TLS inspection QUIC-i görə bilmir; brauzer TCP/HTTPS-ə qayıdır", "QUIC zərərlidir", "443 yalnız TCP-dir"], 1, "Görünürlük."),
        Q("q3", "UDP amplification niyə mümkündür?", ["UDP şifrəlidir", "Handshake olmadığı üçün mənbə IP saxtalaşdırıla bilər və cavab qurbana gedir", "TCP-dən yavaşdır", "Port yoxdur"], 1, "Spoofing + böyük cavab."),
    ],
)

PORTS_SOC = L(
    "ports-soc", "Port ≠ tətbiq: SOC üçün port analizi",
    "Port yalnız konvensiyadır: 443-də HTTPS olmayan trafik, 8080-də C2, 53-də tunel ola bilər. NGFW tətbiqi trafikin məzmunundan tanıyır (App-ID); klassik firewall yalnız portu görür. Analitik həm portu, həm protokolun real davranışını yoxlayır.",
    [
        S("Diqqət çəkən nümunələr",
          "Aşağıdakı nümunələrin hər biri tək başına sübut deyil, amma araşdırmaya başlamaq üçün yaxşı sualdır.",
          table=[["Görüntü", "Niyə şübhəli?"], ["443/TCP, amma TLS handshake yoxdur", "Port icazəlidir deyə seçilmiş qeyri-TLS kanal"], ["53/UDP xarici serverə birbaşa (daxili resolver yan keçilir)", "DNS tunel və ya siyasətdən yayınma"],
                 ["İş stansiyasında dinlənən port (LISTENING) 4444, 1337, 31337", "Backdoor/bind shell"], ["Daxili host-dan çoxlu 445/3389", "Lateral movement"], ["Gecə yüksək portdan xarici IP-yə uzun sessiya", "C2 / exfil"], ["Server-dən internetə 22/TCP", "Reverse tunnel"]],
          code="netstat -ano | findstr LISTENING\n  TCP    0.0.0.0:4444    0.0.0.0:0    LISTENING    6612\ntasklist /fi \"PID eq 6612\"\n  svch0st.exe     6612 Console    1    8 412 K     <-- ad saxtadır (0 ≠ o)"),
        S("Baseline və inventar",
          "Hər server üçün gözlənilən portların siyahısı (baseline) olmalıdır: DC — 53, 88, 135, 389, 445, 636, 3268; veb server — 80/443. Baseline-dan kənar yeni dinlənən port — dəyişiklik və ya kompromis. İnventar skanları (icazəli Nmap, zəiflik skaneri) və EDR telemetriyası bunu müntəzəm yoxlayır.",
          note="Port nömrəsinə görə hökm verməyin, amma portu sual kimi istifadə edin: \"bu xidmət burada niyə var və kim açıb?\"", kind="soc"),
    ],
    [
        Q("q1", "443/TCP-də TLS handshake olmadan xam data. Nə deməkdir?", ["Normal HTTPS", "443 portu icazəli olduğu üçün istifadə olunan qeyri-standart kanal — şübhəli", "DNS", "Heç nə"], 1, "Port ≠ protokol."),
        Q("q2", "İş stansiyasında 0.0.0.0:4444 LISTENING, proses svch0st.exe. Növbəti addım?", ["Gözləmək", "Prosesi, yolunu, imzasını və əlaqələri EDR ilə araşdırmaq, eskalasiya", "Portu dəyişmək", "Yenidən başlatmaq"], 1, "Backdoor şübhəsi."),
        Q("q3", "Serverin port baseline-ı nə üçündür?", ["Sürət", "Gözlənilməz yeni xidmətləri (dəyişiklik/kompromis) aşkarlamaq", "Lisenziya", "DNS"], 1, "Normal nədir — bilmək."),
    ],
)

TCP_ATTACKS = L(
    "tcp-attacks", "TCP-yə qarşı hücumlar və müdafiə",
    "TCP-nin vəziyyət maşını hücumlar üçün də istifadə olunur: SYN flood yarımçıq əlaqələrlə serverin cədvəlini doldurur; RST injection əlaqəni kəsir; sequence prediction (köhnə) sessiyaya müdaxilə edirdi. Müasir müdafiə: SYN cookies, təsadüfi ISN, şifrələmə (TLS) və DDoS qoruması.",
    [
        S("SYN flood və SYN cookies",
          "Hücumçu (çox vaxt saxta mənbə IP-ləri ilə) minlərlə SYN göndərir, ACK göndərmir — server hər biri üçün yarımçıq (SYN_RECEIVED) qeyd saxlayır və cədvəl dolur, legitim istifadəçilər qoşula bilmir. SYN cookies: server vəziyyəti saxlamır, məlumatı SYN/ACK-in sequence nömrəsinə kodlayır; yalnız düzgün ACK gələndə əlaqə yaradılır.",
          code="netstat -an | find /c \"SYN_RECEIVED\"\n  4812          <-- normalda bir neçə\n\nWireshark: tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.dst == 192.168.20.80\nStatistics → Endpoints: minlərlə fərqli mənbə IP (spoofed)"),
        S("Digər nümunələr",
          "• RST injection / session reset — üçüncü tərəf düzgün sequence pəncərəsi ilə RST göndərib əlaqəni kəsir (bəzi senzura sistemləri, IPS reject də belə işləyir).\n• Slowloris kimi \"aşağı və yavaş\" hücumlar — çoxlu yarımçıq HTTP sorğusu ilə veb serverin əlaqə limitini tutmaq.\n"
          "• Port scan texnikaları (SYN, FIN, Xmas, NULL) — flag kombinasiyaları ilə portların vəziyyətini öyrənmək (Modul 8, Nmap dərsi).\nMüdafiəçi üçün: anomal flag kombinasiyaları (FIN+PSH+URG, heç bir flag), SYN/ACK nisbətinin pozulması, bir hədəfə qəfil çoxlu yarımçıq əlaqə.",
          table=[["Göstərici", "Normal", "Hücum əlaməti"], ["SYN : SYN/ACK : ACK", "≈ 1 : 1 : 1", "Çoxlu SYN, az ACK"], ["SYN_RECEIVED sayı", "Az", "Minlərlə"], ["Flag-lar", "SYN, ACK, PSH, FIN, RST", "Xmas (FIN+PSH+URG), NULL"]],
          note="DDoS-a cavab SOC-un tək işi deyil: provayder/DDoS xidməti, şəbəkə komandası və biznes ilə koordinasiya. SOC-un rolu — aşkarlamaq, hədəfi və növünü müəyyənləşdirmək, eskalasiya etmək və hücumun pərdə (diversiya) olub-olmadığını izləmək.", kind="soc"),
    ],
    [
        Q("q1", "SYN flood-un məqsədi?", ["Parolları oğurlamaq", "Yarımçıq əlaqələrlə serverin əlaqə cədvəlini doldurub xidməti əlçatmaz etmək", "DNS dəyişmək", "Fayl yükləmək"], 1, "DoS."),
        Q("q2", "SYN cookies necə kömək edir?", ["SYN-ləri bloklayır", "Server yarımçıq əlaqə üçün yaddaş ayırmır; vəziyyəti sequence nömrəsində kodlayır", "IP-ləri gizlədir", "Şifrələyir"], 1, "Vəziyyətsiz SYN/ACK."),
        Q("q3", "FIN+PSH+URG flag-lı paketlər çox görünür. Bu?", ["Normal bağlanma", "Xmas scan — kəşfiyyat", "DHCP", "Retransmission"], 1, "Qeyri-adi kombinasiya."),
    ],
)

LESSONS = (PORTS, TCP_UDP, FLAGS, RELIABILITY, UDP_APPS, NETSTAT, PORTS_SOC, NMAP, TCP_ATTACKS)

FAQ = (
    ("TCP-ni, yoxsa UDP-ni nə vaxt istifadə etmək lazımdır?", "Məlumatın tam və düzgün çatması vacibdirsə (veb səhifə, e-mail, fayl, bank əməliyyatı) — TCP. Sürət və aşağı gecikmə vacibdirsə, bəzi itkilər dözülə biləndirsə (səsli/video zəng, canlı yayım, oyun) və ya sorğu çox kiçikdirsə (DNS, DHCP) — UDP. Qeyd: müasir QUIC (HTTP/3) protokolu UDP üzərində işləyir, amma etibarlılığı özü təmin edir."),
    ("Port nömrəsi ilə switch portu (Fa0/1) eyni şeydirmi?", "Xeyr! Switch portu (Fa0/1, Gi0/1) — fiziki yuva, Layer 1–2. TCP/UDP portu (80, 443) — kompüterin daxilində proqramı göstərən məntiqi nömrə, Layer 4. Eyni söz, tamamilə fərqli anlayışlar."),
    ("Xidməti qeyri-standart porta köçürmək (məs. SSH-i 2222-yə) təhlükəsizlik verirmi?", "Yalnız avtomatik \"səs-küyü\" azaldır (botlar 22-ni yoxlayır), amma skan onu asanlıqla tapır. Bu, \"gizlətmə ilə təhlükəsizlik\"dir — əsl müdafiə güclü autentifikasiya (açar, MFA), yeniləmələr və firewall-da mənbə məhdudiyyətidir."),
    ("Niyə client-in portu hər dəfə fərqlidir (50123, 50980...)?", "Client əməliyyat sistemindən müvəqqəti (ephemeral) port alır: Windows-da 49152–65535. Bu, eyni kompüterdən eyni serverə bir neçə paralel bağlantını bir-birindən ayırmağa imkan verir (socket = IP:port cütü)."),
    ("ping işləyir, amma sayt açılmır. Port problemi olarmı?", "Bəli. ping ICMP-dir, portu yoxdur. Veb üçün TCP 80/443 açıq olmalıdır. Test-NetConnection <host> -Port 443 (PowerShell) və ya brauzerin xətası (Connection refused — port bağlı; timeout — firewall) problemi göstərir."),
    ("UDP-də \"bağlantı\" yoxdursa, firewall cavabları necə buraxır?", "Stateful firewall UDP üçün də \"psevdo-sessiya\" saxlayır: daxildən 53-ə sorğu gedibsə, qısa müddət ərzində geri gələn cavab buraxılır. Bunu Modul 19-da öyrənəcəyik."),
    ("Nmap-ı öz evimdə işlətmək olarmı?", "Öz ev şəbəkənizdə, öz cihazlarınızı öyrənmək üçün bəli. Amma provayderin, qonşunun, iş yerinin və ya internetdəki başqa sistemlərin icazəsiz skanı qanun və siyasət pozuntusudur. Bu platformada isə yalnız sintetik lab şəbəkəsi simulyasiya olunur."),
)

CAPTURE = (
    P(1, "0.000", "192.168.10.25", "192.168.20.80", "TCP", 66, "50123 → 80 [SYN] Seq=0 Win=64240",
      ("IPv4", ("Source: 192.168.10.25", "Destination: 192.168.20.80", "Protocol: TCP (6)")),
      ("TCP", ("Source port: 50123", "Destination port: 80", "Flags: 0x002 (SYN)", "Sequence number: 0 (relative)"))),
    P(2, "0.001", "192.168.20.80", "192.168.10.25", "TCP", 66, "80 → 50123 [SYN, ACK] Seq=0 Ack=1",
      ("TCP", ("Source port: 80", "Destination port: 50123", "Flags: 0x012 (SYN, ACK)", "Acknowledgment number: 1 (relative)"))),
    P(3, "0.002", "192.168.10.25", "192.168.20.80", "TCP", 54, "50123 → 80 [ACK] Seq=1 Ack=1",
      ("TCP", ("Flags: 0x010 (ACK)",))),
    P(4, "0.003", "192.168.10.25", "192.168.20.80", "HTTP", 412, "GET /index.html HTTP/1.1",
      ("TCP", ("Source port: 50123", "Destination port: 80", "Flags: 0x018 (PSH, ACK)")),
      ("HTTP", ("GET /index.html HTTP/1.1", "Host: intranet.netlab.local"))),
    P(5, "0.010", "192.168.20.80", "192.168.10.25", "HTTP", 1250, "HTTP/1.1 200 OK (text/html)",
      ("TCP", ("Source port: 80", "Destination port: 50123", "Flags: 0x018 (PSH, ACK)")),
      ("HTTP", ("HTTP/1.1 200 OK", "Content-Type: text/html"))),
    P(6, "0.500", "192.168.10.25", "192.168.10.53", "DNS", 80, "Standard query A mail.netlab.local",
      ("UDP", ("Source port: 53311", "Destination port: 53", "Length: 46")), ("DNS", ("Query: mail.netlab.local type A",))),
    P(7, "0.501", "192.168.10.53", "192.168.10.25", "DNS", 96, "Standard query response A 192.168.20.25",
      ("UDP", ("Source port: 53", "Destination port: 53311")), ("DNS", ("Answer: mail.netlab.local A 192.168.20.25",))),
    P(8, "3.100", "192.168.10.77", "192.168.20.21", "TCP", 58, "40112 → 21 [SYN]",
      ("TCP", ("Source port: 40112", "Destination port: 21", "Flags: 0x002 (SYN)"))),
    P(9, "3.101", "192.168.20.21", "192.168.10.77", "TCP", 58, "21 → 40112 [SYN, ACK]",
      ("TCP", ("Source port: 21", "Destination port: 40112", "Flags: 0x012 (SYN, ACK)"))),
    P(10, "3.101", "192.168.10.77", "192.168.20.21", "TCP", 54, "40112 → 21 [RST]",
      ("TCP", ("Flags: 0x004 (RST)",), )),
    P(11, "3.102", "192.168.10.77", "192.168.20.21", "TCP", 58, "40112 → 23 [SYN]",
      ("TCP", ("Source port: 40112", "Destination port: 23", "Flags: 0x002 (SYN)"))),
    P(12, "3.103", "192.168.20.21", "192.168.10.77", "TCP", 54, "23 → 40112 [RST, ACK]",
      ("TCP", ("Source port: 23", "Destination port: 40112", "Flags: 0x014 (RST, ACK)"))),
    P(13, "3.104", "192.168.10.77", "192.168.20.21", "TCP", 58, "40112 → 22 [SYN]",
      ("TCP", ("Source port: 40112", "Destination port: 22", "Flags: 0x002 (SYN)"))),
    P(14, "3.105", "192.168.20.21", "192.168.10.77", "TCP", 58, "22 → 40112 [SYN, ACK]",
      ("TCP", ("Source port: 22", "Destination port: 40112", "Flags: 0x012 (SYN, ACK)"))),
    P(15, "3.105", "192.168.10.77", "192.168.20.21", "TCP", 54, "40112 → 22 [RST]",
      ("TCP", ("Flags: 0x004 (RST)",))),
)

LAB = (
    T("t1", "capture", "Paket 1–3 hansı prosesi göstərir?", options=("DNS sorğusu", "TCP 3-way handshake", "ARP", "Port scan"), correct=1,
      hint="Filtr: tcp — paket 1, 2, 3", explanation="SYN → SYN-ACK → ACK: bağlantı açılır."),
    T("t2", "capture", "Paket 1-də client-in (source) portu neçədir?", accept=("50123",), hint="Paket 1 → TCP → Source port",
      explanation="50123 — müvəqqəti (ephemeral) client portu; server portu 80-dir."),
    T("t3", "capture", "Paket 6 hansı L4 protokolu ilə gedir və handshake varmı?", options=("TCP, handshake var", "UDP, handshake yoxdur", "TCP, handshake yoxdur", "ICMP"), correct=1,
      hint="Paket 6 → UDP", explanation="DNS sorğusu UDP 53 ilə birbaşa göndərilir — əvvəlcədən bağlantı qurulmur."),
    T("t4", "capture", "Paket 8–15: 192.168.10.77 hansı porta SYN göndərib RST-ACK alıb (bağlı port)?", accept=("23",), hint="Filtr: ip.src == 192.168.20.21",
      explanation="Port 23 RST-ACK ilə cavab verdi — bağlıdır. 21 və 22 SYN-ACK qaytardı — açıqdır."),
    T("t5", "capture", "Paket 9-dan sonra 192.168.10.77 niyə ACK yox, RST göndərir (paket 10)?", options=("Şəbəkə xətası", "Bu, SYN (half-open) scan-dır: açıq portu öyrəndikdən sonra bağlantını tamamlamır", "Server bağlıdır", "DNS səhvi"), correct=1,
      explanation="SYN scan: SYN-ACK gəlirsə port açıqdır, alət dərhal RST ilə bağlayır — handshake heç vaxt tamamlanmır."),
    T("t6", "terminal", "netstat -ano: PC-ANALYST-də hansı qeyri-adi yüksək port LISTENING vəziyyətindədir?", accept=("4444",), hint="netstat -ano",
      explanation="0.0.0.0:4444 LISTENING (PID 6120) — standart Windows xidməti deyil; bir çox hücum alətinin default portudur. Araşdırılmalıdır."),
    T("t7", "terminal", "Həmin portun prosesinin PID-i neçədir?", accept=("6120",), hint="netstat -ano → PID sütunu",
      explanation="PID 6120 — növbəti addım: tasklist /fi \"PID eq 6120\" ilə prosesin adını və yolunu tapmaq."),
    T("t8", "terminal", "netstat: PC-ANALYST hansı xarici (public) IP ilə HTTPS bağlantısındadır?", accept=("203.0.113.10",), hint="netstat",
      explanation="192.168.10.25:50980 → 203.0.113.10:443 ESTABLISHED — www.example.com."),
    T("t9", "terminal", "Lab şəbəkəsində: nmap -sn 192.168.20.0/24 — neçə host canlıdır?", accept=("4",), hint="nmap -sn 192.168.20.0/24",
      explanation="r1 (.1), mail (.25), ftp (.21) və intranet (.80) — nmap xülasəsində \"4 hosts up\"."),
    T("t10", "terminal", "nmap 192.168.20.25 — mail serverində hansı açıq port IMAP-dır?", accept=("143", "143/tcp"), hint="nmap 192.168.20.25",
      explanation="143/tcp imap; 25 smtp, 110 pop3, 587 submission."),
    T("t11", "evidence", "Hansı xidmət UDP istifadə edir?", options=("HTTPS 443", "SSH 22", "DHCP 67/68", "SMTP 25"), correct=2,
      explanation="DHCP UDP 67 (server) / 68 (client) istifadə edir."),
    T("t12", "evidence", "Firewall logu: bir daxili hostdan 14 saniyədə eyni serverin 1000 fərqli portuna DENY. Bu hansı skan növüdür?", options=("Horizontal scan", "Vertical scan", "Ping sweep", "ARP scan"), correct=1,
      evidence="10:41:02–10:41:16 DENY TCP 192.168.10.77 -> 192.168.20.21:1-1000", explanation="Bir host, çox port — vertical scan."),
    T("t13", "evidence", "Müştəri Seq=1, Len=1460 göndərib. Server hansı ACK nömrəsini göndərməlidir?", "1 + 1460 = 1461 — növbəti gözlənilən bayt.", accept=("1461",),
      evidence="4  192.168.10.25 → 192.168.20.80  [PSH, ACK] Seq=1 Ack=1 Win=64240 Len=1460\n5  192.168.20.80 → 192.168.10.25  [ACK] Seq=1 Ack=?"),
    T("t14", "evidence", "Bu netstat çıxışına görə veb server hansı hücuma məruz qalır?", "Çoxlu SYN_RECEIVED, müxtəlif (saxta) mənbələr, yalnız 80 portu — SYN flood; SYN cookies, rate limit və DDoS qoruması.",
      options=("Port scan", "SYN flood — yarımçıq əlaqələr cədvəli doldurur", "Normal yük", "DNS tunel"), correct=1,
      evidence="C:\\> netstat -an | find /c \"SYN_RECEIVED\"\n4812\nC:\\> netstat -an | find \"SYN_RECEIVED\" | more\n  TCP  192.168.20.80:80  198.51.100.14:31277   SYN_RECEIVED\n  TCP  192.168.20.80:80  203.0.113.201:5512    SYN_RECEIVED\n  TCP  192.168.20.80:80  192.0.2.77:44120      SYN_RECEIVED\n  ..."),
    T("t15", "evidence", "Bu iş stansiyasında hansı tapıntı ən şübhəlidir?", "0.0.0.0:4444 LISTENING — svch0st.exe (saxta ad, C:\\Users\\Public) — bind shell/backdoor şübhəsi.",
      options=("135 RPC", "445 SMB", "4444 LISTENING — svch0st.exe C:\\Users\\Public-dan", "UDP 5353 mDNS"), correct=2,
      evidence="Proto  Local Address     State       PID   Image\nTCP    0.0.0.0:135       LISTENING   1012  svchost.exe (C:\\Windows\\System32)\nTCP    0.0.0.0:445       LISTENING   4     System\nTCP    0.0.0.0:4444      LISTENING   6612  svch0st.exe (C:\\Users\\Public)\nUDP    0.0.0.0:5353      *:*         2240  chrome.exe"),
)

SOC = Soc(
    "Daxili hostdan port skanı və şübhəli dinləyən port",
    "Suricata alerti: \"ET SCAN Possible Nmap SYN scan\" — mənbə daxili şəbəkədədir. Eyni saatlarda PC-ANALYST-in EDR-i 4444-cü portda dinləyən naməlum proses barədə xəbərdarlıq edib. Sübutları birləşdirib nə baş verdiyini və ilk addımları müəyyən edin. Bütün məlumatlar sintetikdir.",
    (
        ("Suricata alert", "2026-12-12 10:41:03 [1:2009582] ET SCAN Possible Nmap SYN scan  192.168.10.77:40112 -> 192.168.20.21:21  TCP  flags=S"),
        ("Firewall (R1 ACL) xülasəsi", "10:41:02–10:41:16 src=192.168.10.77 dst=192.168.20.21 dst_ports=1-1000 TCP SYN count=1000 → 998 RST/DENY, 2 SYN-ACK (21, 22)\n10:43:40 src=192.168.10.77 dst=192.168.20.21:22 TCP ESTABLISHED bytes=48211 duration=312s"),
        ("SSH server auth.log (ftp.netlab.local, sintetik)", "10:43:41 sshd: Failed password for root from 192.168.10.77 port 40250\n10:43:44 sshd: Failed password for admin from 192.168.10.77 port 40251\n... 212 uğursuz cəhd ...\n10:48:52 sshd: Accepted password for backup from 192.168.10.77 port 40466"),
        ("DHCP lease", "192.168.10.77  00:1a:2b:3c:4d:77  hostname=PC-KASSA-2  (Kassa şöbəsi, istifadəçi: n.quliyev)"),
        ("PC-KASSA-2 — netstat -ano (EDR snapshot)", "TCP 0.0.0.0:4444      0.0.0.0:0           LISTENING    6120\nTCP 192.168.10.77:51544 198.51.100.200:443 ESTABLISHED  6120\nProcess 6120: C:\\Users\\Public\\updsvc.exe (imzasız, ilk görünmə 10:31)"),
        ("Change management / pentest təqvimi", "Dekabr ayında icazəli pentest və ya skan planlaşdırılmayıb."),
    ),
    (
        T("s1", "evidence", "Skanın mənbəyi hansı hostdur (hostname)?", accept=("pc-kassa-2", "pc kassa 2"),
          explanation="192.168.10.77 → DHCP → PC-KASSA-2 (Kassa şöbəsi)."),
        T("s2", "evidence", "Skan nəticəsində hansı iki port açıq tapılıb? Portları vergüllə yazın (kiçikdən böyüyə).", accept=("21, 22", "21,22", "21 22", "21 və 22"),
          explanation="998 port RST/DENY, 21 (FTP) və 22 (SSH) SYN-ACK qaytarıb."),
        T("s3", "evidence", "Skandan sonra hücumçu nə edib?", options=("Heç nə", "SSH-ə brute-force (212 uğursuz cəhd) və backup hesabı ilə uğurlu giriş", "DNS sorğusu", "Printer-ə çap"), correct=1,
          explanation="auth.log: çoxlu Failed password, sonra 10:48:52-də Accepted password for backup."),
        T("s4", "evidence", "PC-KASSA-2-də 4444 portunu dinləyən proses hansıdır?", accept=("updsvc.exe", "c:\\users\\public\\updsvc.exe"),
          explanation="PID 6120 — C:\\Users\\Public\\updsvc.exe, imzasız, 10:31-də ilk dəfə görünüb; eyni proses 198.51.100.200:443-ə də bağlıdır (C2 şübhəsi)."),
        T("s5", "evidence", "Ən ehtimal olunan ssenari hansıdır?",
          options=("İcazəli pentest", "İstifadəçi n.quliyev öz kompüterini yoxlayır", "PC-KASSA-2 10:31-də zərərli proqramla kompromis olub; hücumçu oradan daxili şəbəkəni skan edib, SSH-ə brute-force ilə backup hesabını ələ keçirib (lateral movement)", "Firewall xətası"), correct=2,
          explanation="Zaman xətti: 10:31 imzasız proses + xarici bağlantı → 10:41 skan → 10:43 brute-force → 10:48 uğurlu giriş. Pentest planlaşdırılmayıb."),
        T("s6", "evidence", "İlk cavab addımları hansılardır?",
          options=("PC-KASSA-2-ni söndürmək və diski formatlamaq", "PC-KASSA-2-ni şəbəkədən izolyasiya etmək (EDR/port), yaddaş və diski sübut kimi qorumaq, backup hesabının parolunu dəyişib sessiyalarını kəsmək, ftp serverində backup ilə edilənləri araşdırmaq, 198.51.100.200-ü bloklamaq",
                   "Yalnız Suricata alertini bağlamaq", "İstifadəçiyə e-poçt yazmaq"), correct=1,
          explanation="İzolyasiya + sübut + kompromis hesabın bağlanması + təsirin araşdırılması + C2-nin bloklanması."),
    ),
    "Zaman xəttini (10:31 → 10:48), mənbə və hədəfləri, istifadə olunan texnikaları (skan, brute-force, C2) və ilk cavab addımlarını 5–8 cümlə ilə yazın.",
    "10:31-də PC-KASSA-2 (192.168.10.77, n.quliyev) üzərində imzasız C:\\Users\\Public\\updsvc.exe (PID 6120) peyda olub: 4444-cü portu dinləyir və 198.51.100.200:443-ə daimi bağlantı saxlayır — C2 şübhəsi. 10:41-də həmin host 192.168.20.21-in 1000 portunu SYN scan ilə yoxlayıb (vertical scan), 21 və 22 açıq tapılıb. "
    "10:43–10:48 arasında SSH-ə 212 uğursuz giriş cəhdindən sonra backup hesabı ilə uğurlu giriş olub — lateral movement. İcazəli pentest yoxdur, bu təsdiqlənmiş insidentdir. "
    "Addımlar: PC-KASSA-2-ni izolyasiya etmək və yaddaş/disk sübutunu qorumaq, backup hesabının parolunu dəyişmək və sessiyalarını kəsmək, ftp serverində 10:48-dən sonrakı fəaliyyəti araşdırmaq, 198.51.100.200-ü firewall/proxy-də bloklamaq, digər hostlarda updsvc.exe və 4444 axtarmaq, SSH-də parol girişini söndürüb açar/MFA tətbiq etmək.",
    ("PC-KASSA-2 / 192.168.10.77", "10:31 updsvc.exe, 4444", "198.51.100.200 C2", "SYN scan, 21 və 22 açıq", "SSH brute-force → backup", "Lateral movement", "İzolyasiya + sübut", "Hesabın bloklanması"),
)

MODULE = TrackModule(
    key="tcp-udp", num=8, category="ip", title="TCP, UDP & Ports", title_az="TCP, UDP və portlar", icon="🚪",
    summary="Portlar və port aralıqları, socket, vacib portlar, TCP və UDP, 3-way handshake, TCP başlığı və flag-lar, bağlantının bağlanması, netstat ilə socket analizi, Nmap ilə xidmət kəşfi (yalnız icazəli lab), skanların SOC-da aşkarlanması.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=CAPTURE, soc=SOC,
    real_tools=(
        ("Windows CMD", "netstat -ano", "Açıq bağlantılar, dinləyən portlar və PID"),
        ("Windows CMD", "tasklist /fi \"PID eq <pid>\"", "PID → proses adı"),
        ("PowerShell", "Get-NetTCPConnection -State Listen", "Dinləyən TCP portları"),
        ("PowerShell", "Test-NetConnection <host> -Port 443", "Konkret TCP portunun əlçatanlığı"),
        ("Linux", "ss -tulpn", "Dinləyən TCP/UDP portları və proseslər"),
        ("Nmap (yalnız icazəli)", "nmap -sn <öz şəbəkəniz>", "Host discovery"),
        ("Wireshark", "tcp.flags.syn == 1 && tcp.flags.ack == 0", "Bağlantı cəhdləri (skan aşkarlama)"),
    ),
    platform=(("Log Explorer — şəbəkə logları", "/logs"),),
)

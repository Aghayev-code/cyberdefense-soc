"""Networking track, modules 7-9: mail server, FTP server, VLAN and static routing (same lab network as content_a)."""
from app.training.networking.model import P, Lesson, Module, Question, Section, Task

MAIL = Module(
    key="mail", num=7, title="Mail Server", title_az="Mail server", icon="📧",
    summary="Məktub necə gedir və necə gəlir: SMTP, POP3, IMAP, MX qeydi, phishing və SPF/DKIM/DMARC.",
    lessons=(
        Lesson("protocols", "SMTP, POP3, IMAP", (
            Section("Göndərmək və qəbul etmək",
                    "SMTP (TCP 25, müştəridən göndərmə üçün 587) məktubu göndərir və serverlər arasında daşıyır. Qəbul üçün POP3 (110) "
                    "məktubu yükləyib serverdən silir, IMAP (143) isə serverdə saxlayıb bütün cihazlarda sinxronlaşdırır. "
                    "Şifrəli variantlar: SMTPS 465, IMAPS 993, POP3S 995.",
                    "SMTP poçtalyondur, POP3 məktubu evə aparmaq, IMAP poçt qutusunu bulud kimi açıq saxlamaqdır.",
                    "Telefonda və noutbukda eyni qovluqları görürsünüzsə, IMAP işləyir."),
            Section("MX qeydi və məktubun yolu",
                    "Göndərən server alıcının domeni üçün DNS-dən MX qeydini soruşur və məktubu həmin serverə SMTP ilə ötürür. "
                    "MX qeydi səhvdirsə və ya yoxdursa, məktub çatmır və göndərənə “bounce” qayıdır.",
                    "MX şəhərin baş poçt şöbəsinin ünvanıdır.",
                    "nslookup -type=mx netlab.local → mail.netlab.local (prioritet 10)"),
        )),
        Lesson("soc", "SOC baxışı: phishing", (
            Section("Phishing və SPF/DKIM/DMARC",
                    "Phishing saxta göndərici ilə parol və ya ödəniş oğurlamaq cəhdidir. SPF hansı serverlərin domen adından göndərə "
                    "biləcəyini, DKIM məktubun imzasını, DMARC isə uyğunsuzluqda nə ediləcəyini müəyyən edir. Header-də "
                    "spf=fail / dkim=fail görürsünüzsə, göndərici saxtadır. Açıq relay (hər kəsin göndərə bildiyi server) spam mənbəyinə çevrilir.",
                    "SPF bina sakinlərinin siyahısıdır, DKIM məktubdakı möhür.",
                    "“bank-az.example” domenindən gələn, linki başqa domenə aparan “hesabınız bloklandı” məktubu."),
        )),
    ),
    questions=(
        Question("q1", "Məktub göndərmək üçün hansı protokol istifadə olunur?", ("POP3", "IMAP", "SMTP", "FTP"), 2, "SMTP göndərir, POP3/IMAP qəbul edir."),
        Question("q2", "Məktubları bütün cihazlarda serverdə saxlayan protokol?", ("POP3", "IMAP", "SMTP", "DNS"), 1, "IMAP serverdə saxlayır və sinxronlaşdırır."),
        Question("q3", "Domenin mail serverini hansı DNS qeydi göstərir?", ("A", "MX", "PTR", "CNAME"), 1, "MX."),
        Question("q4", "Header-də spf=fail nəyi göstərir?", ("Məktub şifrəlidir", "Göndərən server domen adından göndərməyə icazəli deyil", "Məktub böyükdür", "Alıcı yoxdur"), 1,
                 "SPF yoxlaması uğursuzdur: göndərən IP domenin icazəli serverləri siyahısında deyil."),
    ),
    tasks=(
        Task("t1", "capture", "Capture-da məktubun alıcısı (RCPT TO) kimdir?", accept=("rauf@netlab.local", "<rauf@netlab.local>"), hint="Filtr: smtp",
             explanation="Paket 4: RCPT TO:<rauf@netlab.local>."),
        Task("t2", "capture", "SMTP sessiyası serverin hansı portuna gedir?", accept=("25",), hint="TCP başlığında Destination port",
             explanation="Serverlərarası SMTP TCP 25 portunu işlədir."),
        Task("t3", "terminal", "netlab.local domeninin mail serveri (MX) hansıdır?", accept=("mail.netlab.local",),
             hint="Terminalda: nslookup -type=mx netlab.local", explanation="MX qeydi: mail.netlab.local (preference 10)."),
        Task("t4", "evidence", "Bu məktub haqqında düzgün nəticə hansıdır?", kind="choice",
             options=("Bankdan gələn həqiqi məktubdur", "Saxta göndəricidir (phishing): SPF və DKIM uğursuzdur, link başqa domenə aparır",
                      "Spam deyil, sadəcə reklamdır", "Daxili IT məktubudur"), correct=1,
             evidence="From: \"Bank Security\" <security@bank-az.example>\nReply-To: verify@mail-check.example\n"
                      "Authentication-Results: spf=fail smtp.mailfrom=bank-az.example; dkim=fail; dmarc=fail\n"
                      "Subject: Hesabınız bloklandı — 24 saat ərzində təsdiqləyin\nLink: http://bank-az-verify.example/login",
             explanation="SPF/DKIM/DMARC uğursuzdur, Reply-To başqa domendir, link saxta login səhifəsinə aparır, təcili ton var — klassik phishing."),
    ),
    packet_tracer=(
        "Switch-ə 2 PC və 1 Server qoşun; server həm DNS, həm EMAIL xidmətini işlətsin.",
        "Server → Services → EMAIL: Domain Name netlab.local, istifadəçilər aysel və rauf yaradın.",
        "DNS: mail.netlab.local üçün A qeydi əlavə edin.",
        "PC0 → Desktop → Email: aysel@netlab.local, incoming/outgoing server mail.netlab.local.",
        "Simulation rejimində filtrdə SMTP və POP3 saxlayıb aysel-dən rauf-a məktub göndərin, sonra rauf-da Receive basın.",
    ),
    real_tools=(
        ("Windows CMD", "nslookup -type=mx gmail.com", "Domenin mail serverləri"),
        ("Mail client", "Show original / View source", "Məktub header-i: SPF, DKIM, DMARC nəticələri"),
        ("Wireshark", "smtp || pop || imap", "Şifrəsiz mail trafiki (yalnız lab)"),
    ),
    capture=(
        P(1, "0.000", "192.168.10.25", "192.168.20.25", "TCP", 66, "50511 → 25 [SYN]", ("TCP", ("Source port: 50511", "Destination port: 25", "Flags: SYN"))),
        P(2, "0.004", "192.168.20.25", "192.168.10.25", "SMTP", 92, "S: 220 mail.netlab.local ESMTP ready", ("SMTP", ("Response: 220 mail.netlab.local ESMTP ready",))),
        P(3, "0.006", "192.168.10.25", "192.168.20.25", "SMTP", 84, "C: MAIL FROM:<aysel@netlab.local>",
          ("TCP", ("Source port: 50511", "Destination port: 25")), ("SMTP", ("Command: MAIL FROM:<aysel@netlab.local>",))),
        P(4, "0.008", "192.168.10.25", "192.168.20.25", "SMTP", 82, "C: RCPT TO:<rauf@netlab.local>", ("SMTP", ("Command: RCPT TO:<rauf@netlab.local>",))),
        P(5, "0.010", "192.168.20.25", "192.168.10.25", "SMTP", 70, "S: 250 OK", ("SMTP", ("Response: 250 OK",))),
        P(6, "0.012", "192.168.10.25", "192.168.20.25", "SMTP", 210, "C: DATA — Subject: Növbə qrafiki", ("SMTP", ("Command: DATA", "Subject: Növbə qrafiki"))),
    ),
    platform=(("Learning: Incident Response", "/learning/topics/incident-response"),),
)

FTP = Module(
    key="ftp", num=8, title="FTP Server", title_az="FTP server", icon="📂",
    summary="Fayl ötürmə: FTP 20/21, aktiv və passiv rejim, parolun açıq mətnlə getməsi, SFTP/FTPS və FTP-yə brute force.",
    lessons=(
        Lesson("ftp", "FTP necə işləyir?", (
            Section("İdarə və məlumat kanalları",
                    "FTP iki bağlantı işlədir: idarə kanalı TCP 21 (USER, PASS, LIST, STOR, RETR əmrləri) və məlumat kanalı "
                    "(aktiv rejimdə server 20-dən, passiv rejimdə serverin açdığı təsadüfi portdan). Cavab kodları: 220 hazır, "
                    "230 giriş uğurlu, 530 giriş uğursuz, 226 ötürmə bitdi.",
                    "21-ci port ofisin telefon xəttidir (danışıq), məlumat kanalı isə yük maşınıdır (fayl).",
                    "ftp ftp.netlab.local → USER aysel → PASS ... → 230 Login successful."),
        )),
        Lesson("security", "Təhlükəsizlik", (
            Section("Açıq mətn və təhlükəsiz alternativlər",
                    "Adi FTP heç nəyi şifrələmir: istifadəçi adı, parol və fayl şəbəkədə açıq görünür. Təhlükəsiz alternativlər: SFTP "
                    "(SSH üzərindən, port 22) və FTPS (TLS ilə). Anonim giriş bağlı olmalıdır.",
                    "FTP parolu açıqcanın arxasına yazmaq kimidir.",
                    "Wireshark-da “PASS Summer2026” sətri bütün parolu göstərir."),
            Section("SOC baxışı: brute force",
                    "Qısa müddətdə bir IP-dən çoxlu 530 (uğursuz giriş) cavabı brute force əlamətidir. Ən vacib sual: sonunda 230 "
                    "(uğurlu giriş) varmı? Varsa, hesab ələ keçirilmiş sayılır — parol dəyişdirilir, IP bloklanır, sessiyada nə edildiyi araşdırılır.",
                    "Qapının kilidini yüz dəfə müxtəlif açarla yoxlayan adam.",
                    "Gecə 02:00-da 203.0.113.66-dan 48 uğursuz giriş, sonra bir uğurlu giriş."),
        )),
    ),
    questions=(
        Question("q1", "FTP idarə kanalı hansı portdadır?", ("20", "21", "22", "23"), 1, "İdarə kanalı TCP 21."),
        Question("q2", "530 cavab kodu nə deməkdir?", ("Giriş uğurlu", "Giriş uğursuz", "Fayl ötürüldü", "Server hazırdır"), 1, "530 Login incorrect."),
        Question("q3", "Hansı fayl ötürmə üsulu parolu şifrələyir?", ("FTP", "TFTP", "SFTP", "HTTP"), 2, "SFTP SSH üzərindən işləyir."),
        Question("q4", "Brute force araşdırmasında ən vacib sual hansıdır?", ("Neçə dəfə cəhd edilib", "Uğurlu giriş (230) olubmu", "Fayl ölçüsü", "Port nömrəsi"), 1,
                 "Uğurlu giriş varsa, hücum uğurlu olub və hesab ələ keçirilib."),
    ),
    tasks=(
        Task("t1", "capture", "Capture-da FTP-yə hansı istifadəçi adı ilə daxil olunur?", accept=("aysel",), hint="Filtr: ftp",
             explanation="Paket 2: USER aysel."),
        Task("t2", "capture", "Bu capture-da hansı məlumat açıq görünür?", kind="choice",
             options=("Heç nə, hamısı şifrəlidir", "İstifadəçi adı və parol", "Yalnız IP ünvanları", "Yalnız fayl ölçüsü"), correct=1,
             explanation="FTP şifrələnmir: USER və PASS əmrləri açıq mətnlə görünür. Ona görə SFTP/FTPS istifadə olunmalıdır."),
        Task("t3", "evidence", "“FTP-yə gecə yarısı çoxlu uğursuz giriş.” Hücum hansı IP-dən gəlir?", accept=("203.0.113.66",),
             evidence="vsftpd.log\n02:13:01 FAIL LOGIN: Client \"203.0.113.66\", user \"admin\"\n02:13:02 FAIL LOGIN: Client \"203.0.113.66\", user \"admin\"\n"
                      "...  (46 oxşar sətir, user: admin, ftp, aysel)\n02:15:40 FAIL LOGIN: Client \"203.0.113.66\", user \"aysel\"\n"
                      "02:15:44 OK LOGIN: Client \"203.0.113.66\", user \"aysel\"\n02:15:52 OK DOWNLOAD: Client \"203.0.113.66\", \"/finance/budget-2027.xlsx\"",
             explanation="Bütün cəhdlər 203.0.113.66-dan gəlir."),
        Task("t4", "evidence", "Eyni loga görə nəticə hansıdır?", kind="choice",
             options=("Hücum uğursuz olub, heç nə etmək lazım deyil", "Hücum uğurlu olub: aysel hesabı ələ keçirilib və fayl yüklənib — incident",
                      "Bu, normal istifadəçi fəaliyyətidir", "Yalnız IP-ni bloklamaq kifayətdir"), correct=1,
             explanation="48 uğursuz cəhddən sonra OK LOGIN və fayl yükləməsi var: true positive, eskalasiya. Parol dəyişdirilir, IP bloklanır, "
                         "yüklənən faylın həssaslığı qiymətləndirilir."),
    ),
    packet_tracer=(
        "Switch-ə 1 PC və 1 Server qoşun (server 192.168.20.21).",
        "Server → Services → FTP: On, istifadəçi aysel, parol, icazələr (Write, Read, List) → Add.",
        "Simulation rejimində filtrdə FTP saxlayın.",
        "PC Command Prompt: ftp 192.168.20.21 → istifadəçi və parol daxil edin → dir → put sample.txt.",
        "FTP paketlərini açın: USER və PASS əmrlərinin açıq mətnlə getdiyini görün.",
    ),
    real_tools=(
        ("Wireshark", "ftp", "FTP əmrləri (USER, PASS, LIST) — yalnız öz labınızda"),
        ("Wireshark", "ftp.response.code == 530", "Uğursuz girişlər"),
        ("Nmap", "nmap -p 21,22 192.168.56.10", "Öz lab VM-inizdə FTP/SSH portları (yalnız icazəli hostlar)"),
    ),
    capture=(
        P(1, "0.000", "192.168.20.21", "192.168.10.25", "FTP", 86, "Response: 220 (vsFTPd 3.0.5)", ("TCP", ("Source port: 21", "Destination port: 50740")), ("FTP", ("Response code: 220",))),
        P(2, "1.204", "192.168.10.25", "192.168.20.21", "FTP", 77, "Request: USER aysel", ("TCP", ("Source port: 50740", "Destination port: 21")), ("FTP", ("Request command: USER", "Request arg: aysel"))),
        P(3, "1.205", "192.168.20.21", "192.168.10.25", "FTP", 100, "Response: 331 Please specify the password.", ("FTP", ("Response code: 331",))),
        P(4, "3.870", "192.168.10.25", "192.168.20.21", "FTP", 82, "Request: PASS Lab-Only-2026", ("FTP", ("Request command: PASS", "Request arg: Lab-Only-2026"))),
        P(5, "3.902", "192.168.20.21", "192.168.10.25", "FTP", 89, "Response: 230 Login successful.", ("FTP", ("Response code: 230",))),
        P(6, "5.110", "192.168.10.25", "192.168.20.21", "FTP", 80, "Request: STOR report.txt", ("FTP", ("Request command: STOR", "Request arg: report.txt"))),
    ),
    platform=(("Ssenari SCN-01 — Brute Force", "/learning/scenarios/SCN-01"), ("Ssenari SCN-08 — Unusual Data Transfer", "/learning/scenarios/SCN-08")),
)

VLAN = Module(
    key="vlan-routing", num=9, title="VLAN and Static Routing", title_az="VLAN və static routing", icon="🧱",
    summary="Bir switch-də bir neçə məntiqi şəbəkə: access və trunk port, 802.1Q tag, VLAN-lar arası routing və ip route.",
    lessons=(
        Lesson("vlan", "VLAN", (
            Section("Access və trunk",
                    "VLAN switch-i məntiqi olaraq bir neçə ayrı şəbəkəyə bölür: hər VLAN öz broadcast domenidir. Access port bir VLAN-a aiddir "
                    "(PC-lər üçün), trunk port isə bir neçə VLAN-ı daşıyır və hər frame-ə 802.1Q tag (VLAN ID) əlavə edir.",
                    "VLAN bir binanı mərtəbələrə bölməkdir; trunk bütün mərtəbələrə xidmət edən liftdir.",
                    "VLAN 10 — Satış, VLAN 20 — IT. Eyni switch-də olsalar da, bir-birini router olmadan görmürlər."),
        )),
        Lesson("intervlan", "VLAN-lar arası routing", (
            Section("Router-on-a-stick",
                    "Fərqli VLAN-lar fərqli şəbəkələrdir, aralarında router lazımdır. Router-on-a-stick-də bir fiziki interfeys bir neçə "
                    "subinterfeysə bölünür (g0/0.10, g0/0.20), hər biri öz VLAN-ının gateway-i olur (encapsulation dot1Q 10).",
                    "Bir liftçi bütün mərtəbələr arasında adamları daşıyır.",
                    "VLAN 10 PC-sinin gateway-i 192.168.10.1 (g0/0.10), VLAN 20-ninki 192.168.30.1 (g0/0.20)."),
        )),
        Lesson("static", "Static routing", (
            Section("ip route",
                    "Router yalnız birbaşa qoşulu şəbəkələri bilir. Uzaq şəbəkə üçün marşrut əl ilə yazılır: "
                    "ip route <şəbəkə> <mask> <next-hop>. Default route: ip route 0.0.0.0 0.0.0.0 <next-hop>. "
                    "Marşrut hər iki istiqamətdə lazımdır — cavab paketi də geri yol tapmalıdır.",
                    "Static route sürücüyə yazılı yol təsviridir: “o şəhərə bu körpüdən get”.",
                    "R1(config)# ip route 192.168.40.0 255.255.255.0 10.0.0.2"),
        )),
    ),
    questions=(
        Question("q1", "Bir neçə VLAN-ı daşıyan port necə adlanır?", ("Access", "Trunk", "Console", "Uplink"), 1, "Trunk port 802.1Q tag-ları ilə bir neçə VLAN daşıyır."),
        Question("q2", "802.1Q tag-ı nəyi göstərir?", ("MAC ünvanını", "VLAN ID-ni", "Port nömrəsini", "TTL-i"), 1, "Tag frame-in hansı VLAN-a aid olduğunu göstərir."),
        Question("q3", "Fərqli VLAN-dakı iki PC-nin əlaqəsi üçün nə lazımdır?", ("Hub", "Daha bir switch", "Router və ya Layer 3 switch", "DNS"), 2,
                 "VLAN-lar ayrı şəbəkələrdir; aralarında routing lazımdır."),
        Question("q4", "Default route necə yazılır?", ("ip route 0.0.0.0 0.0.0.0 <next-hop>", "ip default 0.0.0.0", "route add default", "ip route 255.255.255.255 0.0.0.0"), 0,
                 "0.0.0.0/0 — “qalan bütün şəbəkələr”."),
    ),
    tasks=(
        Task("t1", "evidence", "Fa0/5 portu hansı VLAN-dadır?", accept=("20", "vlan 20", "vlan20"),
             evidence="SW1# show vlan brief\nVLAN Name        Status    Ports\n1    default     active    Fa0/10, Fa0/11\n"
                      "10   SATIS       active    Fa0/1, Fa0/2, Fa0/3\n20   IT          active    Fa0/4, Fa0/5, Fa0/6",
             explanation="Fa0/5 VLAN 20 (IT) sətrindədir."),
        Task("t2", "capture", "Paket 1 trunk-dan hansı VLAN ID ilə keçir?", accept=("10", "vlan 10"), hint="Filtr: vlan",
             explanation="802.1Q başlığında ID: 10."),
        Task("t3", "evidence", "“Satış və IT bir-birini görmür.” R1-də hansı şəbəkəyə marşrut çatışmır?", accept=("192.168.40.0", "192.168.40.0/24"),
             evidence="R1# show ip route\nC    192.168.10.0/24 is directly connected, GigabitEthernet0/0\nC    10.0.0.0/30 is directly connected, Serial0/0/0\n\n"
                      "R2# show ip route\nC    192.168.40.0/24 is directly connected, GigabitEthernet0/0\nC    10.0.0.0/30 is directly connected, Serial0/0/0\n"
                      "S    192.168.10.0/24 [1/0] via 10.0.0.1",
             explanation="R2 192.168.10.0-a yolu bilir, amma R1 192.168.40.0/24-ü bilmir — paket gedə bilmir."),
        Task("t4", "evidence", "R1-də çatışmayan static marşrut əmrini yazın (next-hop R2 = 10.0.0.2).",
             accept=("ip route 192.168.40.0 255.255.255.0 10.0.0.2",),
             explanation="ip route 192.168.40.0 255.255.255.0 10.0.0.2 — indi hər iki istiqamətdə marşrut var."),
    ),
    packet_tracer=(
        "Switch-də VLAN 10 (SATIS) və VLAN 20 (IT) yaradın: vlan 10 → name SATIS.",
        "Fa0/1–3 → switchport mode access → switchport access vlan 10; Fa0/4–6 → vlan 20.",
        "Router-ə gedən portu trunk edin: switchport mode trunk.",
        "Router: interface g0/0.10 → encapsulation dot1Q 10 → ip address 192.168.10.1 255.255.255.0 (g0/0.20 üçün də).",
        "Simulation rejimində VLAN 10-dan VLAN 20-yə ping göndərin və trunk-da 802.1Q tag-ı açın.",
        "İkinci router əlavə edib ip route ilə uzaq şəbəkəyə static marşrut yazın, show ip route ilə yoxlayın.",
    ),
    real_tools=(
        ("Cisco CLI", "show vlan brief", "VLAN-lar və portlar"),
        ("Cisco CLI", "show interfaces trunk", "Trunk portlar və icazəli VLAN-lar"),
        ("Cisco CLI", "show ip route", "Static (S) və qoşulu (C) marşrutlar"),
        ("Wireshark", "vlan", "802.1Q tag-lı frame-lər (trunk-da capture)"),
    ),
    capture=(
        P(1, "0.000", "192.168.10.12", "192.168.30.20", "ICMP", 78, "Echo (ping) request — 802.1Q VLAN 10",
          ("Ethernet II", ("Destination: 00:0c:29:aa:10:01", "Source: 00:50:79:66:68:01", "Type: 802.1Q Virtual LAN (0x8100)")),
          ("802.1Q Virtual LAN", ("Priority: 0", "ID: 10")), ("IPv4", ("Source: 192.168.10.12", "Destination: 192.168.30.20"))),
        P(2, "0.002", "192.168.10.12", "192.168.30.20", "ICMP", 78, "Echo (ping) request — 802.1Q VLAN 20 (router-dən sonra)",
          ("802.1Q Virtual LAN", ("Priority: 0", "ID: 20")), ("IPv4", ("Source: 192.168.10.12", "Destination: 192.168.30.20", "TTL: 127"))),
        P(3, "0.004", "192.168.30.20", "192.168.10.12", "ICMP", 78, "Echo (ping) reply — 802.1Q VLAN 20",
          ("802.1Q Virtual LAN", ("ID: 20",)), ("IPv4", ("Source: 192.168.30.20", "Destination: 192.168.10.12"))),
    ),
    platform=(("Learning: SIEM", "/learning/topics/siem"),),
)

MODULES_C = (MAIL, FTP, VLAN)

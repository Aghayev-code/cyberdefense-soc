"""Module 18: NTP, SNMP, Syslog & SSH (new material: device management plane, NTP and stratum, why time matters for SOC, Syslog format and
severity levels, SNMP v1/v2c/v3, MIB/OID and traps, Telnet vs SSH, AAA and type 5/7/8/9 passwords, management ACLs, network device log
analysis). The lab router R1 answers the CLI tasks. All data is synthetic."""
from __future__ import annotations

from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.model import P
from app.training.networking.track import Soc, TrackModule

PLANE = L(
    "mgmt-plane", "İdarəetmə müstəvisi: cihazlar necə idarə və izlənir?",
    "Hər şəbəkə cihazının üç \"müstəvisi\" var: data (istifadəçi trafiki), control (routing protokolları) və management (SSH, SNMP, Syslog, NTP, AAA). Hücumçu üçün management müstəvisi ən qiymətli hədəfdir — cihazı idarə edən hər şeyi idarə edir.",
    [
        S("Dörd xidmət, bir məqsəd",
          "• NTP (UDP 123) — bütün cihazların saatı eyni olsun; loglar müqayisə oluna bilsin.\n"
          "• Syslog (UDP 514, TLS ilə TCP 6514) — cihaz hadisələrini mərkəzi log serverinə/SIEM-ə göndərmək.\n"
          "• SNMP (UDP 161 sorğu, 162 trap) — cihazın vəziyyətini (CPU, interfeys, trafik) oxumaq, monitorinq sistemlərinə (Zabbix, PRTG, LibreNMS) məlumat.\n"
          "• SSH (TCP 22) — şifrəli CLI idarəetməsi; Telnet (TCP 23) — şifrəsiz, qadağan olunmalıdır.\n"
          "• AAA (TACACS+ TCP 49, RADIUS UDP 1812/1813) — kim daxil olur, nə edə bilər, hansı əmrləri yazıb (accounting).",
          "Bina təhlükəsizliyi: kameraların saatı eyni olmalıdır (NTP), mühafizə jurnalı mərkəzə gedir (Syslog), sensorlar temperaturu göstərir (SNMP), açar yalnız şifrəli seyfdədir (SSH), hər girişin kim olduğu yazılır (AAA).",
          table=[["Xidmət", "Port", "SOC üçün nə verir?", "Tipik risk"], ["NTP", "UDP 123", "Dəqiq zaman xətti", "Səhv vaxt → korrelyasiya pozulur"], ["Syslog", "UDP 514 / TCP 6514", "Login, konfiq dəyişikliyi, interfeys hadisələri", "Açıq mətn, itirilə bilər, saxtalaşdırıla bilər"],
                 ["SNMP v2c", "UDP 161/162", "Performans, interfeys statistikası", "Community açıq mətn; \"public\"/\"private\""], ["SNMP v3", "UDP 161/162", "Eyni + autentifikasiya/şifrələmə", "Zəif parol"],
                 ["SSH", "TCP 22", "Şifrəli idarəetmə", "Zəif parol, köhnə alqoritmlər"], ["Telnet", "TCP 23", "—", "Parol açıq mətndə"]]),
        S("Out-of-band və management şəbəkəsi",
          "Ən yaxşı təcrübə: idarəetmə ayrıca şəbəkədə (management VLAN / OOB) — lab-da 10.99.0.0/24. Cihazların VTY xətləri yalnız bu şəbəkədən (və ya admin jump host-dan) giriş qəbul edir (access-class). İstifadəçi və qonaq seqmentlərindən router-in idarəetmə portlarına çıxış olmamalıdır.",
          note="Lab R1-də management ACL (VTY-MGMT) yaradılıb, amma VTY xətlərinə tətbiq edilməyib və Telnet açıqdır. Laboratoriyada bunu tapıb düzəldəcəksiniz.", kind="soc"),
    ],
    [
        Q("q1", "Syslog default olaraq hansı port və protokoldadır?", ["TCP 22", "UDP 514", "UDP 161", "TCP 49"], 1, "UDP 514; TLS ilə TCP 6514."),
        Q("q2", "SNMP trap-ları hansı porta göndərilir?", ["UDP 161", "UDP 162", "TCP 162", "UDP 123"], 1, "161 — sorğular agentə, 162 — trap-lar menecerə."),
        Q("q3", "Router-in idarəetmə müstəvisinə aid olmayan hansıdır?", ["SSH", "SNMP", "İstifadəçinin YouTube trafiki", "NTP"], 2, "O, data müstəvisidir."),
    ],
)

NTP = L(
    "ntp", "NTP: niyə vaxt SOC üçün vacibdir",
    "NTP cihaz saatlarını iyerarxik serverlərə (stratum 0 → 1 → 2 …) sinxronlaşdırır. Saatlar fərqli olsa, firewall, router və server loglarını bir zaman xəttinə düzmək mümkün olmur — insident araşdırması pozulur, sertifikatlar və Kerberos (5 dəqiqə tolerans) işləmir.",
    [
        S("Stratum və konfiqurasiya",
          "Stratum 0 — atom saatı/GPS (şəbəkədə deyil); stratum 1 — ona birbaşa qoşulu server; stratum 2 — stratum 1-dən alan; ... 16 — sinxronlaşmayıb. Şirkətdə adətən 2–3 daxili NTP server internet stratum 1/2-dən alır, bütün cihazlar isə daxili serverlərdən.\n"
          "Vaxt zonası: loglarda ya UTC, ya da açıq vaxt zonası (service timestamps log datetime msec localtime show-timezone) olmalıdır. SIEM hər mənbənin vaxt zonasını bilməlidir — AZT (UTC+4) ilə UTC qarışarsa, hadisələr 4 saat sürüşür.",
          "NTP — orkestrin dirijorudur: hər musiqiçi öz tempində çalsa, eyni not fərqli vaxtda səslənər.",
          code="R1(config)# clock timezone AZT 4 0\nR1(config)# ntp server 10.99.0.10 prefer\nR1(config)# ntp authenticate\nR1(config)# ntp authentication-key 1 hmac-sha2-256 <açar>\nR1(config)# ntp trusted-key 1\nR1(config)# service timestamps log datetime msec localtime show-timezone\nR1# show ntp status\nR1# show ntp associations\nR1# show clock"),
        S("SOC və NTP",
          "• Araşdırmada ilk sual: \"bu mənbənin saatı düzdürmü?\" — log-da 1993 və ya 2002 tarixləri saatın heç vaxt qurulmadığını göstərir (Cisco cihazı yenidən başlayanda default saat).\n"
          "• Hücumçu saatı dəyişib log-ları qarışdıra bilər; NTP autentifikasiyası və yalnız daxili serverlərə icazə.\n"
          "• NTP amplification (monlist) — köhnə NTP serverləri DDoS-da reflektor kimi istifadə olunub; internetə açıq NTP xidməti olmamalıdır.\n"
          "• Windows: w32tm /query /status; Linux: chronyc tracking / timedatectl.",
          code="R1# show ntp status\nClock is synchronized, stratum 3, reference is 10.99.0.10\nclock offset is 0.4120 msec, root delay is 21.30 msec",
          note="Packet Tracer-də NTP server (Server → Services → NTP) və router-də ntp server <IP> işləyir; show ntp status ilə yoxlayın. Autentifikasiya seçimləri məhduddur.", kind="pt"),
    ],
    [
        Q("q1", "Stratum 16 nə deməkdir?", ["Ən dəqiq saat", "Sinxronlaşmayıb", "GPS", "16 hop uzaqda"], 1, "16 — unsynchronized."),
        Q("q2", "Firewall logu UTC, router logu AZT (UTC+4) ilə yazır, SIEM hər ikisini \"yerli vaxt\" sayır. Nəticə?", ["Heç nə", "Hadisələr arasında 4 saat sürüşmə — zaman xətti səhv qurulur", "Loglar silinir", "NTP söndürülür"], 1, "Vaxt zonası normallaşdırılmalıdır."),
        Q("q3", "Kerberos autentifikasiyası saat fərqi neçə dəqiqəni keçəndə uğursuz olur (default)?", ["1", "5", "30", "60"], 1, "Default tolerans 5 dəqiqə."),
    ],
    [PT("t18-a", "NTP server qur və router-i sinxronlaşdır", "ok", [
        ("do", "Server-PT (10.99.0.10) → Services → NTP: On. Router R1 eyni şəbəkədə."),
        ("cmd", "R1(config)# ntp server 10.99.0.10"), ("cmd", "R1# show ntp status"), ("cmd", "R1# show clock"),
        ("look", "Bir neçə dəqiqədən sonra \"Clock is synchronized\" və serverin vaxtı."),
    ], "Router saatı NTP serverə sinxronlaşdı.", "PT-də sinxronlaşma bəzən Simulation-da bir neçə dəqiqə \"irəli\" sürüşdürmə tələb edir.")],
)

SYSLOG = L(
    "syslog", "Syslog: format, səviyyələr və mərkəzi toplama",
    "Cisco log formatı: zaman %FACILITY-SEVERITY-MNEMONIC: mətn. Severity 0–7: emergencies, alerts, critical, errors, warnings, notifications, informational, debugging. logging trap <səviyyə> — həmin və daha ciddi səviyyələr serverə gedir.",
    [
        S("Severity cədvəli",
          "Yadda saxlamaq üçün: \"Every Awesome Cisco Engineer Will Need Ice cream Daily\" (0–7). logging trap informational (6) — 0–6 göndərilir, debugging (7) yox. SOC üçün vacib olanların çoxu 4–6 səviyyəsindədir (login, konfiq dəyişikliyi) — ona görə trap səviyyəsi warnings-ə (4) endirilməməlidir.",
          table=[["Səviyyə", "Ad", "Nümunə"], ["0", "Emergencies", "Sistem istifadə edilə bilməz"], ["1", "Alerts", "Dərhal tədbir (temperatur)"], ["2", "Critical", "%PORT_SECURITY-2-PSECURE_VIOLATION"],
                 ["3", "Errors", "%LINK-3-UPDOWN"], ["4", "Warnings", "%SEC_LOGIN-4-LOGIN_FAILED, %CDP-4-NATIVE_VLAN_MISMATCH"], ["5", "Notifications", "%SYS-5-CONFIG_I, %OSPF-5-ADJCHG, %SEC_LOGIN-5-LOGIN_SUCCESS"],
                 ["6", "Informational", "%DHCPD-6-ADDRESS_ASSIGN, ACL log"], ["7", "Debugging", "debug çıxışı — istehsalda ehtiyatla"]],
          code="*Dec 15 02:10:03.902: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: cisco] [Source: 192.168.30.66] [localport: 23]\n  │                      │         │ │\n  zaman (NTP!)           facility  │ mnemonic\n                                   severity 5"),
        S("Konfiqurasiya və SIEM",
          "logging host 10.99.0.50; logging trap informational; logging source-interface Gi0/2 (həmişə eyni mənbə IP); logging buffered 16384 (yerli bufer — show logging). login on-failure log / login on-success log — SSH/Telnet girişlərini loglayır. archive → log config → logging enable — hər konfiqurasiya əmrini loglayır (%PARSER-5-CFGLOG_LOGGEDCMD).\n"
          "UDP syslog itirilə bilər və saxtalaşdırıla bilər (mənbə IP-si saxta UDP paket) — kritik mühitdə TCP/TLS və ya agent. SIEM-də mənbəni IP-yə görə yox, həm də hostname-ə görə tanımaq; gözlənilməz mənbədən gələn syslog-a diqqət.",
          note="SOC: \"heç bir log gəlmir\" də bir alertdir — cihazın log göndərməsinin dayanması (logging host silinib, interfeys down) hücumçunun izlərini gizlətməsi ola bilər. SIEM-də \"mənbə səssizdir\" qaydası olmalıdır.", kind="soc"),
    ],
    [
        Q("q1", "%SYS-5-CONFIG_I mesajının severity-si?", ["2 Critical", "4 Warnings", "5 Notifications", "6 Informational"], 2, "Ortadakı rəqəm severity-dir."),
        Q("q2", "logging trap warnings yazılıb. %SEC_LOGIN-5-LOGIN_SUCCESS serverə gedəcəkmi?", ["Bəli", "Xeyr — 5 warnings-dən (4) az ciddidir", "Yalnız buferə", "Yalnız konsola"], 1, "trap N — 0..N göndərilir; uğurlu girişlər itir!"),
        Q("q3", "Hər konfiqurasiya əmrini loglamaq üçün hansı funksiya?", ["logging buffered", "archive → log config → logging enable", "service timestamps", "snmp-server enable traps"], 1, "%PARSER-5-CFGLOG_LOGGEDCMD."),
    ],
    [PT("t18-b", "Syslog server qur və hadisələri topla", "ok", [
        ("do", "Server-PT (10.99.0.50) → Services → SYSLOG: On."),
        ("cmd", "R1(config)# logging host 10.99.0.50"), ("cmd", "R1(config)# logging trap informational"), ("cmd", "R1(config)# service timestamps log datetime msec"),
        ("do", "R1-də bir interfeysi shutdown / no shutdown edin və konfiqurasiya rejimindən çıxın."),
        ("look", "Server → Services → SYSLOG cədvəlində %LINK, %LINEPROTO və %SYS-5-CONFIG_I mesajları."),
    ], "Router hadisələri mərkəzi serverdə görünür.")],
)

SNMP = L(
    "snmp", "SNMP: v2c community, v3 və trap-lar",
    "SNMP menecer (monitorinq sistemi) agentdən (router) OID-lərlə məlumat oxuyur (GET) və ya yazır (SET); agent hadisədə trap göndərir. v1/v2c community string ilə \"autentifikasiya\" edir — açıq mətndə! v3 istifadəçi, autentifikasiya (SHA) və şifrələmə (AES) verir.",
    [
        S("Anlayışlar",
          "• MIB — məlumat bazasının strukturu; OID — ünvan: 1.3.6.1.2.1.1.5.0 = sysName, 1.3.6.1.2.1.2.2.1.10 = ifInOctets.\n"
          "• Community: RO (read-only) və RW (read-write). Default/zəif community-lər — \"public\" (RO), \"private\" (RW) — hücumçuların ilk yoxladığı şeydir. RW community ilə konfiqurasiyanı TFTP-yə kopyalamaq və ya dəyişmək mümkündür (CISCO-CONFIG-COPY-MIB).\n"
          "• SNMPv3: snmp-server group ADMIN v3 priv; snmp-server user mon ADMIN v3 auth sha <parol> priv aes 128 <parol>.\n"
          "• Community-yə ACL bağlamaq: snmp-server community N3tL4b-RO-2026 RO 1 — yalnız ACL 1-dəki menecerlər.",
          "SNMP v2c — anbar sayımını telefonla soruşmaq, parol əvəzinə \"public\" sözünü demək; xətti dinləyən hər kəs \"sözü\" öyrənir.",
          code="R1# show snmp community\nCommunity name: public\nCommunity name: N3tL4b-RO-2026   ...  access-list: 1\n\n$ snmpget -v2c -c N3tL4b-RO-2026 10.99.0.1 1.3.6.1.2.1.1.5.0   (yalnız öz labınızda)\nSNMPv2-MIB::sysName.0 = STRING: R1"),
        S("SOC baxışı",
          "Əlamətlər: %SNMP-3-AUTHFAIL (səhv community ilə sorğu — kəşfiyyat/brute force); gözlənilməz mənbədən UDP 161; SNMP SET əməliyyatları; RW community ilə konfiq kopyalanması (TFTP UDP 69 çıxışı).\n"
          "Müdafiə: v3 authPriv; v2c məcburidirsə — uzun təsadüfi community, yalnız RO, ACL; \"public/private\" silinir; SNMP yalnız management şəbəkəsindən; snmp-server enable traps + trap-ları SIEM-ə.",
          note="Lab R1-də hələ də \"public\" community var və ACL-siz — show snmp community ilə tapıb silin (no snmp-server community public). Loglarda 192.168.30.66-dan SNMP AUTHFAIL də var.", kind="soc"),
    ],
    [
        Q("q1", "SNMP v2c community string necə ötürülür?", ["Şifrəli", "Açıq mətn", "Hash-lənmiş", "Ötürülmür"], 1, "Wireshark-da görünür."),
        Q("q2", "Hansı SNMP versiyası autentifikasiya və şifrələmə dəstəkləyir?", ["v1", "v2c", "v3", "Heç biri"], 2, "v3 authPriv."),
        Q("q3", "RW community-nin sızmasının ən təhlükəli nəticəsi?", ["CPU-nu oxumaq", "Konfiqurasiyanı dəyişmək/kopyalamaq", "Uptime-ı görmək", "Heç nə"], 1, "SET əməliyyatları cihazı idarə edir."),
    ],
)

SSH = L(
    "ssh-aaa", "SSH, Telnet, parollar və AAA",
    "Telnet hər şeyi açıq mətndə ötürür — qadağandır. SSH v2: hostname + domain + RSA açarı (≥2048) + ip ssh version 2 + line vty → transport input ssh + login local/AAA + access-class. Parollar type 8/9 (scrypt/PBKDF2) ilə; type 7 asanlıqla deşifrə olunur.",
    [
        S("SSH konfiqurasiyası",
          "Tələblər: hostname (default \"Router\" olmamalı), ip domain name, crypto key generate rsa modulus 2048, yerli istifadəçi və ya AAA, ip ssh version 2, VTY-də transport input ssh. Əlavə: ip ssh time-out 60, ip ssh authentication-retries 3, login block-for 120 attempts 5 within 60 (brute force-a qarşı), exec-timeout 10 0.",
          code="R1(config)# hostname R1\nR1(config)# ip domain name netlab.local\nR1(config)# crypto key generate rsa modulus 2048\nR1(config)# username netadmin privilege 15 algorithm-type scrypt secret <güclü parol>\nR1(config)# ip ssh version 2\nR1(config)# login block-for 120 attempts 5 within 60\nR1(config)# line vty 0 4\nR1(config-line)# transport input ssh\nR1(config-line)# login local\nR1(config-line)# access-class VTY-MGMT in\nR1(config-line)# exec-timeout 10 0"),
        S("Parol tipləri və AAA",
          "• type 0 — açıq mətn (konfiqda görünür). • type 7 — service password-encryption; sadə XOR, onlayn alətlərlə saniyələr içində deşifrə olunur (0822455D0A16 → \"cisco\") — yalnız \"çiyin üstündən baxmağa\" qarşıdır. • type 5 — MD5 hash (köhnə). • type 8 (PBKDF2-SHA256) və type 9 (scrypt) — tövsiyə olunan.\n"
          "• Konfiqurasiya faylı sızsa (TFTP backup, SNMP RW, e-poçt), type 7 parollar dərhal ələ keçmiş sayılır.\n"
          "• AAA: aaa new-model; TACACS+ (Cisco, əmr səviyyəsində avtorizasiya və accounting) və ya RADIUS; yerli hesab yalnız ehtiyat (break-glass). Accounting hər əmri kim, haradan, nə vaxt yazdığını göstərir — SOC üçün qızıl mənbə.",
          table=[["Tip", "Əmr", "Təhlükəsizlik"], ["0", "username x password Parol", "Açıq mətn"], ["7", "service password-encryption", "Deşifrə olunur — zəif"], ["5", "secret (köhnə default)", "MD5 — köhnə"],
                 ["8", "algorithm-type sha256 secret", "PBKDF2 — yaxşı"], ["9", "algorithm-type scrypt secret", "scrypt — ən yaxşı"]],
          note="Lab R1-də show running-config | include username: cisco hesabı type 7 parol ilə privilege 15-dir, show users-də isə həmin hesab Telnet ilə 192.168.30.66-dan daxil olub.", kind="soc"),
    ],
    [
        Q("q1", "VTY xətlərində yalnız SSH-a icazə verən əmr?", ["transport input telnet", "transport input ssh", "ip ssh version 1", "login"], 1, "Telnet qadağan olunur."),
        Q("q2", "username cisco password 7 0822455D0A16 — bu parol nə qədər təhlükəsizdir?", ["Çox güclü hash", "Type 7 — asanlıqla deşifrə olunur (\"cisco\")", "scrypt", "Şifrələnməyib, amma görünmür"], 1, "Type 7 XOR-dur."),
        Q("q3", "Router-də kim hansı əmri yazdığını görmək üçün ən yaxşı mənbə?", ["show clock", "AAA (TACACS+) accounting və archive log config", "show version", "CDP"], 1, "Əmr səviyyəsində audit."),
        Q("q4", "VTY-ə yalnız management şəbəkəsindən girişi necə məhdudlaşdırırsınız?", ["ip access-group in", "line vty → access-class <ACL> in", "transport output", "banner motd"], 1, "access-class VTY xətləri üçündür."),
    ],
    [PT("t18-c", "SSH-ı qur, Telnet-i bağla və fərqi PDU-da gör", "ok", [
        ("cmd", "R1(config)# ip domain-name netlab.local"), ("cmd", "R1(config)# crypto key generate rsa → 2048"), ("cmd", "R1(config)# username admin secret Lab-SSH-2026"),
        ("cmd", "R1(config)# ip ssh version 2"), ("cmd", "R1(config)# line vty 0 4 → transport input ssh → login local"),
        ("cmd", "PC > ssh -l admin 10.99.0.1"), ("cmd", "PC > telnet 10.99.0.1"), ("look", "Telnet rədd edilir, SSH işləyir."),
        ("sim", "Simulation-da Telnet (əvvəlki konfiqurasiyada) və SSH PDU-larını müqayisə edin: Telnet-də parol açıq, SSH-da şifrəli."),
    ], "Yalnız SSH ilə idarəetmə; Telnet bağlı.")],
)

LOGS = L(
    "device-logs", "Şəbəkə cihazı loglarının analizi",
    "SOC şəbəkə cihazı loglarında beş şeyə baxır: kim daxil oldu (LOGIN_SUCCESS/FAILED, AAA), nə dəyişdi (CONFIG_I, CFGLOG), nə qoşuldu/ayrıldı (LINK/LINEPROTO, DTP, port security), routing dəyişdimi (ADJCHG), monitorinq pozuldumu (SNMP AUTHFAIL, log axınının dayanması).",
    [
        S("Normal və şübhəli",
          "Analiz: zaman (NTP düzdürmü? iş saatıdırmı?), mənbə IP (management şəbəkəsidirmi?), istifadəçi (fərdi hesab, yoxsa ortaq/default?), protokol (SSH 22, yoxsa Telnet 23?), ardıcıllıq (uğursuzluqlar → uğur → konfiq dəyişikliyi = klassik kompromis nümunəsi).",
          table=[["", "Normal", "Şübhəli"], ["Login", "netadmin, 10.99.0.21, SSH, iş saatı", "admin/root/cisco cəhdləri, istifadəçi/qonaq VLAN-ından, Telnet, gecə"],
                 ["Konfiq dəyişikliyi", "Change ticket-li, tanınmış admin", "Login-dən dərhal sonra, ticketsiz, default hesabla"], ["Routing", "Sabit qonşular", "Yeni OSPF qonşusu istifadəçi seqmentində"],
                 ["SNMP", "Monitorinq serverindən", "AUTHFAIL naməlum host-dan"], ["Log axını", "Daimi", "Qəfil dayanma, logging host silinməsi"]],
          code="*Dec 15 02:09:41 %SEC_LOGIN-4-LOGIN_FAILED: [user: admin] [Source: 192.168.30.66] [localport: 23]\n*Dec 15 02:09:49 %SEC_LOGIN-4-LOGIN_FAILED: [user: root] [Source: 192.168.30.66] [localport: 23]\n*Dec 15 02:10:03 %SEC_LOGIN-5-LOGIN_SUCCESS: [user: cisco] [Source: 192.168.30.66] [localport: 23]\n"
               "*Dec 15 02:11:27 %SYS-5-CONFIG_I: Configured from console by cisco on vty1 (192.168.30.66)\n*Dec 15 02:13:05 %OSPF-5-ADJCHG: Process 1, Nbr 192.168.30.66 on GigabitEthernet0/0.30 from LOADING to FULL"),
        S("SIEM qaydası nümunələri",
          "• Şəbəkə cihazına N uğursuz login + ardınca uğur (eyni mənbə, 10 dəq).\n• Telnet (localport 23) ilə istənilən uğurlu login.\n• Management şəbəkəsindən kənar mənbədən uğurlu login.\n• Default hesab adları (cisco, admin) ilə uğurlu login.\n"
          "• CONFIG_I ticketsiz və ya iş saatından kənar.\n• Yeni OSPF/BGP qonşusu.\n• Cihazdan 30 dəqiqə log gəlməməsi.",
          note="Bu qaydaların hamısı lab R1-in show logging çıxışında ən azı bir dəfə \"işə düşür\" — laboratoriyada özünüz tapın.", kind="soc"),
    ],
    [
        Q("q1", "Uğursuz loginlər → uğurlu login → dərhal konfiq dəyişikliyi. Bu nə ola bilər?", ["Normal admin işi", "Brute force/default hesab ilə kompromis və dəyişiklik", "NTP problemi", "SNMP polling"], 1, "Klassik ardıcıllıq."),
        Q("q2", "\"Cihazdan 30 dəqiqədir log gəlmir\" niyə alertdir?", ["Disk boşdur", "Hücumçu logging-i söndürə bilər və ya cihaz/link problemi var", "NTP işləyir", "Heç vaxt alert deyil"], 1, "Səssizlik də sübutdur."),
    ],
)

LESSONS = (PLANE, NTP, SYSLOG, SNMP, SSH, LOGS)

FAQ = (
    ("Loglarda tarix 1993-dür. Niyə?", "Cisco cihazı yenidən başlayanda saat default dəyərə qayıdır və NTP qurulmayıbsa elə qalır. Həmin loglar zaman xəttinə qoşulmazdan əvvəl düzəldilməlidir (cihaz uptime-ı və digər mənbələrlə müqayisə)."),
    ("logging trap və logging buffered fərqi?", "trap — Syslog serverə göndərilən səviyyə; buffered — cihazın yaddaşındakı bufer (show logging). Bufer yenidən başlayanda silinir — mərkəzi Syslog vacibdir."),
    ("SNMP v2c-ni tam söndürmək olarmı?", "Monitorinq sistemi v3 dəstəkləyirsə — bəli, v3 authPriv-ə keçin. Olmazsa: yalnız RO, uzun təsadüfi community, ACL və yalnız management şəbəkəsi."),
    ("Telnet-i niyə tamamilə bağlamaq lazımdır, əgər daxili şəbəkədir?", "Daxili şəbəkədə də ARP spoofing, SPAN, ələ keçmiş host ilə trafik dinlənə bilər. Telnet parolu açıq göndərir — bir dəfə dinlənsə, idarəetmə hesabı ələ keçir."),
    ("type 7 parolları necə tapım?", "show running-config | include password 7 və ya konfiq backup-larında \"password 7\" axtarışı. Hamısı type 8/9 secret ilə əvəz olunmalı və konfiq sızıbsa dəyişdirilməlidir."),
    ("PC-dən SSH necə yoxlanılır?", "Windows 10+: ssh admin@10.99.0.1; PuTTY; Packet Tracer: ssh -l admin 10.99.0.1. İlk qoşulmada host açarının barmaq izini təsdiqləyin — sonra dəyişərsə, MITM ola bilər."),
    ("Ən çox edilən səhvlər hansılardır?", "NTP-ni qurmamaq və vaxt zonası qarışıqlığı; logging trap-ı çox aşağı (warnings) qoyub uğurlu login-ləri itirmək; \"public/private\" community-lər; Telnet-in açıq qalması; type 7 parollar; VTY-də access-class-ın olmaması; default hesabların silinməməsi."),
)

CAPTURE = (
    P(1, "0.000", "10.99.0.1", "10.99.0.10", "NTP", 90, "NTP Version 4, client",
      ("UDP", ("Source port: 123", "Destination port: 123")), ("NTP", ("Leap Indicator: no warning", "Version number: NTP Version 4", "Mode: client (3)", "Peer Clock Stratum: 3"))),
    P(2, "0.021", "10.99.0.10", "10.99.0.1", "NTP", 90, "NTP Version 4, server — stratum 2",
      ("UDP", ("Source port: 123", "Destination port: 123")), ("NTP", ("Mode: server (4)", "Peer Clock Stratum: secondary reference (2)", "Reference ID: 192.0.2.123", "Transmit Timestamp: Dec 15, 2026 06:14:09.102 UTC"))),
    P(3, "50.010", "192.168.30.66", "192.168.30.1", "TELNET", 60, "Telnet Data ... login: cisco",
      ("TCP", ("Source port: 50112", "Destination port: 23")), ("TELNET", ("Data: Username: cisco",))),
    P(4, "50.900", "192.168.30.66", "192.168.30.1", "TELNET", 60, "Telnet Data ... Password: cisco",
      ("TCP", ("Source port: 50112", "Destination port: 23")), ("TELNET", ("Data: Password: cisco", "(Telnet şifrələmir — parol açıq görünür)"))),
    P(5, "51.200", "10.99.0.1", "10.99.0.50", "Syslog", 198, "LOCAL7.NOTICE: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: cisco] [Source: 192.168.30.66] [localport: 23]",
      ("UDP", ("Source port: 59013", "Destination port: 514")), ("Syslog", ("Facility: LOCAL7 - reserved for local use (23)", "Level: NOTICE - normal but significant condition (5)",
                                                                       "Message: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: cisco] [Source: 192.168.30.66] [localport: 23]"))),
    P(6, "70.200", "192.168.30.66", "192.168.30.1", "SNMP", 84, "get-request 1.3.6.1.2.1.1.5.0 — community: private",
      ("UDP", ("Source port: 49822", "Destination port: 161")), ("SNMP", ("version: v2c (1)", "community: private", "PDU type: get-request", "Object Name: 1.3.6.1.2.1.1.5.0 (sysName)"))),
    P(7, "70.240", "192.168.30.66", "192.168.30.1", "SNMP", 82, "get-request 1.3.6.1.2.1.1.5.0 — community: public",
      ("UDP", ("Source port: 49823", "Destination port: 161")), ("SNMP", ("version: v2c (1)", "community: public", "PDU type: get-request", "Object Name: 1.3.6.1.2.1.1.5.0 (sysName)"))),
    P(8, "70.241", "192.168.30.1", "192.168.30.66", "SNMP", 88, "get-response 1.3.6.1.2.1.1.5.0 = R1",
      ("UDP", ("Source port: 161", "Destination port: 49823")), ("SNMP", ("community: public", "PDU type: get-response", "Value: STRING: R1"))),
    P(9, "90.000", "10.99.0.21", "10.99.0.1", "SSH", 102, "Client: Encrypted packet (len=48)",
      ("TCP", ("Source port: 51001", "Destination port: 22")), ("SSH", ("Protocol: SSH-2.0", "Encrypted Packet: 6f1c9a…", "(məzmun şifrəlidir)"))),
)

LAB = (
    T("m1", "cli", "R1-də show ntp status: router hansı NTP serverə sinxronlaşıb və stratum neçədir? (IP yazın)", "Clock is synchronized, stratum 3, reference is 10.99.0.10 — daxili NTP server (özü stratum 2).", accept=("10.99.0.10",), hint="Cisco CLI (R1): show ntp status"),
    T("m2", "cli", "show running-config | include logging host: loglar hansı Syslog serverə gedir?", "logging host 10.99.0.50 — mərkəzi Syslog/SIEM kollektoru; logging trap informational (0–6).", accept=("10.99.0.50",), hint="show running-config | include logging"),
    T("m3", "cli", "show logging: %SEC_LOGIN-5-LOGIN_SUCCESS mesajının severity-si və adı?", "5 — Notifications. Ortadakı rəqəm severity-dir.", options=("4 Warnings", "5 Notifications", "6 Informational", "2 Critical"), correct=1, hint="show logging"),
    T("m4", "cli", "show logging: hansı istifadəçi adı ilə hansı porta uğurlu giriş olub? (istifadəçi adını yazın)", "02:10:03 Login Success [user: cisco] [Source: 192.168.30.66] [localport: 23] — default hesab, Telnet, qonaq VLAN-ından; ondan əvvəl admin və root uğursuz.",
      accept=("cisco",), hint="show logging → LOGIN_SUCCESS"),
    T("m5", "cli", "show running-config | section line vty: VTY xətlərində hansı problemlər var?", "transport input telnet ssh (Telnet açıq) və access-class yoxdur — istənilən şəbəkədən, o cümlədən qonaq VLAN-ından idarəetməyə giriş mümkündür.",
      options=("Heç bir problem yoxdur", "Telnet açıqdır və access-class yoxdur", "exec-timeout çox qısadır", "login local yoxdur"), correct=1, hint="show running-config | section line vty"),
    T("m6", "cli", "show running-config | include username: cisco hesabının parolu hansı tipdə saxlanılır?", "password 7 — type 7, asanlıqla deşifrə olunur (0822455D0A16 = \"cisco\"); netadmin isə secret 9 (scrypt).", accept=("7", "type 7"), hint="show running-config | include username"),
    T("m7", "cli", "show users: hücumçunun sessiyası hansı xətdə açıqdır?", "vty 1 — cisco, 192.168.30.66, Telnet sessiyası hələ açıqdır; clear line vty 1 ilə bağlanmalı, sonra hesab silinməlidir.", accept=("vty 1", "vty1", "3 vty 1"), hint="show users"),
    T("m8", "cli", "show snmp community: hansı zəif community mövcuddur?", "public — ACL-siz default community. N3tL4b-RO-2026 isə ACL 1 ilə məhdudlaşdırılıb.", accept=("public",), hint="show snmp community"),
    T("m9", "cli", "Telnet-i bağlamaq üçün line vty 0 4 rejimində hansı əmri yazırsınız? (Yazın və show running-config | section line vty ilə yoxlayın.)", "transport input ssh — yalnız SSH. Ardınca access-class VTY-MGMT in və no username cisco.",
      accept=("transport input ssh",), hint="conf t → line vty 0 4 → ..."),
    T("m10", "cli", "show access-lists: VTY xətlərinə tətbiq edilməli management ACL-in adı?", "Standard IP access list VTY-MGMT — permit 10.99.0.0 0.0.0.255. line vty 0 4 → access-class VTY-MGMT in.", accept=("vty-mgmt",), hint="show access-lists"),
    T("m11", "capture", "Paket 4: Telnet-də parol necə görünür?", "Data: Password: cisco — Telnet heç nəyi şifrələmir.", options=("Şifrəli", "Açıq mətn: cisco", "Hash", "Görünmür"), correct=1, hint="Filtr: telnet"),
    T("m12", "capture", "Paket 6–8: hansı community string ilə sorğuya cavab gəlib?", "private ilə cavab yoxdur (AUTHFAIL), public ilə get-response sysName = R1 — default community işləyir.", accept=("public",), hint="Filtr: snmp"),
    T("m13", "capture", "Paket 5-dəki Syslog mesajının Level-i?", "NOTICE (5). Facility LOCAL7 — Cisco default.", options=("ERROR (3)", "WARNING (4)", "NOTICE (5)", "INFO (6)"), correct=2, hint="Filtr: syslog"),
    T("m14", "capture", "Paket 2: NTP server özü hansı stratumdadır?", "Peer Clock Stratum: secondary reference (2) — ona görə R1 stratum 3 olur.", accept=("2",), hint="Filtr: ntp"),
    T("m15", "evidence", "Bu konfiqurasiya sətrinin parolu nədir? (type 7 deşifrə nümunəsi)", "0822455D0A16 klassik type 7 nümunəsidir və \"cisco\" deməkdir — type 7 şifrələmə deyil, gizlətmədir.", accept=("cisco",),
      evidence="username cisco privilege 15 password 7 0822455D0A16\n\nSOC qeydi: type 7 deşifrə alətləri ictimaidir; bu tapşırıqda nəticə verilmiş nümunədir — real parolları onlayn alətlərə yapışdırmayın."),
    T("m16", "evidence", "Bu loglarda zaman xəttini pozan problem nədir?", "SW3-ün saatı heç vaxt qurulmayıb (Mar 1 1993 — Cisco default), FW isə UTC yazır; R1 AZT (UTC+4). Korrelyasiyadan əvvəl normallaşdırma lazımdır.",
      options=("Loglar silinib", "Cihazların saatları/vaxt zonaları fərqlidir: SW3 sinxronlaşmayıb (1993), FW UTC, R1 AZT", "Syslog portu səhvdir", "Severity səhvdir"), correct=1,
      evidence="FW01   2026-12-14T22:10:05Z  allow tcp 192.168.30.66:50112 -> 192.168.30.1:23\nR1     Dec 15 02:10:03.902 AZT: %SEC_LOGIN-5-LOGIN_SUCCESS [user: cisco] [Source: 192.168.30.66]\nSW3    *Mar  1 00:41:17.031: %SYS-5-CONFIG_I: Configured from console by cisco on vty0 (192.168.30.66)"),
)

SOC = Soc(
    "Gecə switch-lərdə dəyişiklik — amma loglar bir-birinə uyğun gəlmir",
    "Səhər şəbəkə komandası bildirir: SW3-də trunk konfiqurasiyası dəyişib, heç kim etdiyini qəbul etmir. SIEM-də hadisələr səpələnib. Sübutları zaman baxımından normallaşdırıb araşdırın.",
    (
        ("SIEM — xam hadisələr (sintetik)",
         "FW01  2026-12-14T21:58:10Z  allow udp 192.168.30.66:49823 -> 10.99.0.3:161 (SNMP)\nFW01  2026-12-14T21:58:20Z  allow udp 10.99.0.3:61022 -> 192.168.30.66:69 (TFTP, 9.8 KB)\n"
         "SW3   *Mar  1 00:39:02.114: %SNMP-5-... config copy via CISCO-CONFIG-COPY-MIB to 192.168.30.66 (user: private)\nSW3   *Mar  1 00:41:17.031: %SYS-5-CONFIG_I: Configured from console by cisco on vty0 (192.168.30.66)\n"
         "R1    Dec 15 02:10:03.902 AZT: %SEC_LOGIN-5-LOGIN_SUCCESS [user: cisco] [Source: 192.168.30.66] [localport: 23]"),
        ("SW3 vəziyyəti (sintetik)",
         "SW3# show clock → *00:52:10.004 UTC Mon Mar 1 1993\nSW3# show ntp status → %NTP is not enabled.\nSW3# show version | include uptime → SW3 uptime is 52 minutes (son yenidən başlama: elektrik kəsilməsi)\nSW3# show running-config | include snmp\nsnmp-server community public RO\nsnmp-server community private RW"),
        ("Normallaşdırma köməkçisi",
         "SW3 saatı: Mar 1 00:00:00 1993 = son yenidən başlama anı. Yenidən başlama (UPS logu): 2026-12-14T21:19:15Z — SW3-ün \"Mar 1 00:00:00\" anı budur\nR1: AZT = UTC+4\nFW01: UTC"),
    ),
    (
        T("q1", "evidence", "SW3-ün log saatlarının səhv olmasının səbəbi?", "NTP qurulmayıb; yenidən başlamadan sonra saat Cisco default-una (1 Mart 1993) qayıdıb.",
          options=("Vaxt zonası UTC-dir", "NTP qurulmayıb və cihaz yenidən başlayıb — saat 1993-dən sayır", "Syslog itib", "Firewall saatı səhvdir"), correct=1),
        T("q2", "evidence", "SW3-də %SYS-5-CONFIG_I hadisəsinin real UTC vaxtı? (SS:DD formatında)",
          "SW3 saatı yenidən başlama anından (21:19:15Z) sayır: 00:41:17 + 21:19:15 = 22:00:32 UTC. Yoxlama: konfiq kopyalanması 00:39:02 → 21:58:17Z — FW01-dəki SNMP (21:58:10Z) və TFTP (21:58:20Z) ilə üst-üstə düşür.",
          accept=("22:00", "22:00:32", "22:00 utc")),
        T("q3", "evidence", "Hücumçu SW3-ün konfiqurasiyasını necə əldə edib?", "SNMP RW community \"private\" ilə CISCO-CONFIG-COPY-MIB vasitəsilə konfiqi TFTP ilə özünə kopyaladı (FW01: SNMP 21:58:10Z, TFTP 21:58:20Z).",
          options=("Konsol kabeli", "SNMP RW community (private) ilə konfiqi TFTP-yə kopyalayıb", "SSH açarı", "Syslog"), correct=1),
        T("q4", "evidence", "Bütün hadisələrin ortaq mənbəyi və birinci addım?", "192.168.30.66 (GUEST) — SW3 SNMP/TFTP 21:58Z, SW3 CONFIG_I 22:00:32Z, R1 Telnet 22:10:03Z (02:10 AZT). Birinci addım: mənbəni təcrid etmək və management müstəvisini bağlamaq.",
          options=("10.99.0.3 — SW3-ü söndürmək", "192.168.30.66 — host-u təcrid etmək və qonaq VLAN-ından management-ə hər girişi bloklamaq", "10.99.0.50 — Syslog-u söndürmək", "Heç biri"), correct=1),
        T("q5", "evidence", "Uzunmüddətli düzəlişlər?", "Bütün cihazlarda NTP (+autentifikasiya) və vahid vaxt zonası; SNMP public/private silinsin, v3; Telnet bağlı; default hesablar silinsin; management ACL; SIEM-də vaxt normallaşdırması və \"1993 timestamp\" qaydası.",
          options=("Yalnız SW3-ü yenidən başlatmaq",
                   "Bütün cihazlarda ntp server + authenticate və service timestamps ... show-timezone; SNMP v2c public/private-ı silib v3 authPriv; VTY-də transport input ssh + access-class; default cisco hesablarını silib type 9 secret; sızan SW3 konfiqurasiyasındakı bütün sirləri dəyişmək; qonaq VLAN-ından management şəbəkəsinə ACL deny; SIEM-də vaxt zonası normallaşdırması və tarixi 2000-dən əvvəl olan log alerti",
                   "Firewall-u söndürmək", "Yalnız parolları dəyişmək"), correct=1),
    ),
    "Hadisələri vahid UTC zaman xəttinə düzün, hücum yolunu (SNMP RW → TFTP → Telnet/default hesab → konfiq dəyişikliyi) və NTP-nin rolunu izah edin, tədbirləri sadalayın.",
    "Normallaşdırılmış zaman xətti (UTC; SW3 saatı = 21:19:15Z yenidən başlama + göstərilən vaxt): 21:58:10 192.168.30.66 SW3-ə SNMP sorğusu (FW01); 21:58:17 RW community \"private\" ilə CISCO-CONFIG-COPY-MIB (SW3 *Mar 1 00:39:02) → 21:58:20 konfiqurasiya TFTP ilə 192.168.30.66-ya (FW01, 9.8 KB); "
    "22:00:32 SW3-də cisco hesabı ilə VTY sessiyası və konfiq dəyişikliyi (SW3 *Mar 1 00:41:17 — CONFIG_I); 22:10:03 R1-ə Telnet ilə default cisco hesabı (R1 02:10 AZT = 22:10 UTC). SW3-də NTP olmadığı üçün yenidən başlamadan sonra saat 1993-dən sayırdı və SIEM hadisələri ayrı-ayrı göstərirdi; FW01 (UTC) və R1 (AZT) da fərqli zona ilə yazırdı.\n"
    "Tədbirlər: 192.168.30.66-nı təcrid etmək; qonaq VLAN-ından management şəbəkəsinə və cihaz IP-lərinə ACL deny; bütün cihazlarda NTP (autentifikasiya ilə) və timestamps show-timezone; SNMP public/private silinsin, v3 authPriv; Telnet bağlansın, access-class; default hesablar silinsin, type 9 secret; "
    "SW3 konfiqurasiyası sızdığı üçün bütün sirlər (enable, yerli hesablar, SNMP, VPN/RADIUS açarları) dəyişdirilsin; SW3 trunk dəyişikliyi geri qaytarılsın; SIEM-də vaxt normallaşdırması və köhnə tarixli log alerti; eskalasiya.",
    ("SW3 saatı NTP-siz → 1993; normallaşdırma vacibdir", "SNMP RW private → konfiq TFTP ilə sızıb", "Telnet + default cisco hesabı", "NTP, SNMPv3, SSH-only, ACL, sirləri dəyiş"),
)

MODULE = TrackModule(
    key="mgmt-logs", num=18, category="enterprise", title="NTP, SNMP, Syslog & SSH", title_az="NTP, SNMP, Syslog, SSH və log analizi", icon="🛠️",
    summary="İdarəetmə müstəvisi, NTP və stratum, vaxtın SOC üçün əhəmiyyəti, Syslog formatı və severity 0–7, SNMP v2c/v3 və trap-lar, Telnet vs SSH, parol tipləri və AAA, management ACL, "
            "şəbəkə cihazı loglarının analizi və vaxt normallaşdırması ilə insident araşdırması.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=CAPTURE, cli="r1",
    real_tools=(("Cisco CLI", "show ntp status  |  show clock", "Vaxt sinxronizasiyası"), ("Cisco CLI", "show logging  |  show users", "Hadisələr və açıq sessiyalar"),
                ("Cisco CLI", "show running-config | section line vty", "VTY transport və access-class"), ("Cisco CLI", "show snmp community", "SNMP community-lər"),
                ("Wireshark", "ntp  |  syslog  |  snmp  |  telnet  |  ssh", "İdarəetmə trafiki"), ("Windows/Linux", "w32tm /query /status  |  chronyc tracking", "Host-un vaxt sinxronizasiyası")),
    soc=SOC, platform=(("Learning: SIEM", "/learning/topics/siem"),),
)

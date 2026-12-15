"""Module 23: SOC Capstone (new material: the incident response lifecycle (NIST SP 800-61), severity and scoping, investigation
workflow from alert to report, containment choices and their trade-offs, evidence handling, incident report structure and
communication, lessons learned). The lab is one end-to-end synthetic case, "Midnight Ledger", built from a PCAP, proxy, DNS, DHCP,
AD, VPN, firewall, Zeek and Suricata data. All data is synthetic; 198.51.100.0/24 and 203.0.113.0/24 are documentation ranges."""
from __future__ import annotations

from app.training.networking.mods._h import L, Q, S, T
from app.training.networking.model import P
from app.training.networking.track import Soc, TrackModule

IR = L(
    "ir-lifecycle", "İnsident cavabı həyat dövrü",
    "NIST SP 800-61: 1) Hazırlıq, 2) Aşkarlama və analiz, 3) Məhdudlaşdırma (containment), aradan qaldırma (eradication) və bərpa, 4) Insidentdən sonrakı fəaliyyət (lessons learned). Junior SOC analitiki əsasən 2-ci mərhələdə işləyir, amma qərarları digər mərhələlərə təsir edir.",
    [
        S("Mərhələlər və SOC-un rolu",
          "Hər mərhələdə sual fərqlidir: Aşkarlama — \"bu real insidentdir?\"; Analiz — \"nə baş verib, nə qədər genişdir?\"; Containment — \"yayılmanı necə dayandırırıq?\"; Eradication — \"hücumçunun bütün izlərini necə silirik?\"; Bərpa — \"təhlükəsiz necə qayıdırıq?\"; Lessons learned — \"bir daha olmasın deyə nə dəyişirik?\"",
          table=[["Mərhələ", "Junior SOC-un işi", "Nümunə"], ["Hazırlıq", "Playbook-ları bilmək, alətlərə giriş", "Phishing playbook"], ["Aşkarlama", "Alert triage, verdikt", "Beacon alerti → TP"],
                 ["Analiz", "Pivot, zaman xətti, scope", "Hansı host-lar, hesablar?"], ["Containment", "Tövsiyə və icra (icazə ilə)", "Host izolyasiyası, hesab bloku"], ["Eradication/Bərpa", "IOC ovu, monitorinq", "Yenidən infeksiya yoxdur?"], ["Lessons learned", "Faktlar, aşkarlama boşluqları", "Yeni use-case"]]),
        S("Ciddilik (severity) və scope",
          "Ciddilik: təsir (məlumat, sistemlər, biznes) × əhatə (neçə host/hesab) × hücumçunun mövqeyi (giriş, admin, domen). Tipik şkala: SEV4 (aşağı — tək host, zərər yoxdur), SEV3, SEV2 (lateral movement, həssas data riski), SEV1 (kritik — domen admin, ransomware, təsdiqlənmiş exfil). Ciddilik araşdırma irəlilədikcə yenilənir.",
          note="Containment qərarları biznesə təsir edir (maliyyə serverini izolə etmək ödənişləri dayandırır). Analitik tövsiyə edir və sübut verir; qərarı insident rəhbəri və biznes sahibi verir. Sübutu itirməmək üçün host-u söndürmək əvəzinə şəbəkədən izolə etmək (EDR) üstündür.", kind="soc"),
    ],
    [
        Q("q1", "NIST insident həyat dövründə containment hansı mərhələyə daxildir?", ["Hazırlıq", "Containment, Eradication & Recovery", "Lessons learned", "Aşkarlama"], 1, "3-cü mərhələ."),
        Q("q2", "Ələ keçmiş host üçün ilk containment seçimi adətən?", ["Söndürmək", "EDR ilə şəbəkədən izolə (yaddaş və sübut qalır)", "Formatlamaq", "Heç nə"], 1, "Sübut qorunur."),
        Q("q3", "Lateral movement və həssas data riski olan insident — hansı ciddilik daha uyğundur?", ["SEV4", "SEV2 (və ya exfil təsdiqlənsə SEV1)", "Insident deyil", "SEV5"], 1, "Əhatə və təsir böyükdür."),
    ],
)

WORKFLOW = L(
    "workflow", "Alertdən hesabata: araşdırma iş axını",
    "Capstone-da istifadə edəcəyiniz ardıcıllıq: alert → triage → ilk host → istifadəçi → giriş vektoru → C2 → yayılma → hədəf/data → zaman xətti → IOC → containment tövsiyəsi → hesabat. Hər addımda \"hansı sübut bunu göstərir?\" sualı.",
    [
        S("Yoxlama siyahısı",
          "1) Alert(lər)i oxu, verdikt ver.\n2) IP → host (DHCP, hadisə anı) → istifadəçi (AD 4624).\n3) Giriş vektoru: e-poçt (SMTP/mail gateway), veb (proxy), VPN, xaricdən açıq xidmət?\n4) İcra: hansı fayl/proses (EDR)?\n5) C2: domen/IP, protokol, interval (DNS, Zeek ssl/conn, PCAP).\n"
          "6) Yayılma: SMB/RDP/WinRM daxili əlaqələr, istifadə olunan hesablar.\n7) Hədəf: hansı serverlər, hansı data; exfil varmı (bayt, mənbə, təyinat)?\n8) Scope: eyni IOC başqa host-larda?\n9) UTC zaman xətti.\n10) IOC-lar (defang).\n11) Containment və tövsiyələr.\n12) Hesabat.",
          "Araşdırma — dedektiv hekayəsi kimi: hər iddia bir sübuta (log sətrinə, paket nömrəsinə) istinad etməlidir."),
        S("Sübut və qeydlər",
          "Araşdırma zamanı qeyd dəftəri (case notes) aparın: vaxt (UTC), nə yoxladınız, sorğu, nəticə, sübutun yeri (fayl, paket №, log ID). Bu həm hesabatı asanlaşdırır, həm də başqa analitikin işi davam etdirməsinə imkan verir (növbə dəyişikliyi). Sübut faylları hash-lənir, orijinallar dəyişdirilmir.",
          note="Bu platformada bütün data sintetikdir və heç bir fayl icra olunmur. Real işdə şübhəli faylları yalnız izolə edilmiş sandbox-da və icazə ilə analiz edin.", kind="warn"),
    ],
    [
        Q("q1", "IP-dən istifadəçiyə keçid üçün düzgün sübut zənciri?", ["TI → firewall", "DHCP (hadisə anı) → host → AD 4624", "NetFlow → NTP", "Proxy kateqoriyası"], 1, "Modul 21."),
        Q("q2", "Case notes niyə vacibdir?", ["Formallıq", "Təkrarlanan və yoxlanıla bilən araşdırma, növbə ötürülməsi və hesabat üçün", "SIEM tələb edir", "Lazım deyil"], 1, "Sübuta istinad."),
    ],
)

REPORT = L(
    "report", "İnsident hesabatı və kommunikasiya",
    "Hesabat iki oxucu üçündür: rəhbərlik (nə oldu, təsir nədir, nə edirik — 5 cümlə) və texniki komanda (zaman xətti, sübutlar, IOC-lar, tövsiyələr). Spekulyasiya yox — \"təsdiqlənib\", \"ehtimal olunur\", \"məlum deyil\" ayrılır.",
    [
        S("Hesabat strukturu",
          "Başlıq və ID, ciddilik, status → Executive summary → Əhatə (host-lar, hesablar, data) → Zaman xətti (UTC) → Texniki təhlil (giriş vektoru, icra, C2, yayılma, exfil) → IOC-lar (defang) → Görülən tədbirlər → Tövsiyələr (qısa/uzun müddətli) → Aşkarlama boşluqları → Əlavələr (sorğular, sübut hash-ləri).",
          code="EXECUTIVE SUMMARY (nümunə)\n15 dekabr 2026, 00:58–03:40 (AZT) arasında mühasibat şöbəsinin bir iş stansiyası fişinq e-poçtu ilə yoluxdurulub. Hücumçu maliyyə fayl serverinə keçib və təxminən 2.1 GB sənədi xarici bulud xidmətinə göndərib.\n"
               "Təsirə məruz qalan: 2 kompüter, 2 hesab, maliyyə qovluqları. Hər iki kompüter 04:05-də şəbəkədən təcrid edilib, hesablar bloklanıb. Hüquq komandası məlumatlandırılıb. Növbəti 24 saatda: tam IOC ovu, parol sıfırlamaları, MFA siyasətinin gücləndirilməsi."),
        S("Kommunikasiya",
          "• Eskalasiya: playbook-a görə (SEV2+ — insident rəhbəri, SEV1 — rəhbərlik, hüquq, PR).\n• Məxfilik: insident məlumatları \"need to know\" — ələ keçmiş e-poçt kanalı ilə insidenti müzakirə etməyin (hücumçu oxuya bilər).\n"
          "• Dəqiq dil: \"Exfiltration təsdiqlənib (proxy + firewall, 2.1 GB)\" vs \"Exfiltration ehtimalı var\".\n• Lessons learned görüşü: günahkar axtarmaq yox, proses və nəzarətləri yaxşılaşdırmaq (blameless).",
          note="Hesabatda istifadəçinin parolu, tam şəxsi məlumatlar və ya məxfi sənəd məzmunu yazılmır — yalnız lazım olan identifikatorlar.", kind="soc"),
    ],
    [
        Q("q1", "Executive summary-də nə olmalıdır?", ["Bütün log sətirləri", "Qısa: nə oldu, nə vaxt, təsir, görülən və planlaşdırılan tədbirlər", "Yalnız IOC-lar", "Parollar"], 1, "Rəhbərlik üçün 5 cümlə."),
        Q("q2", "\"Exfiltration ehtimalı var\" və \"təsdiqlənib\" fərqi niyə vacibdir?", ["Fərq yoxdur", "Hüquqi və biznes qərarları (bildiriş öhdəlikləri) sübut səviyyəsindən asılıdır", "Yalnız stil", "SIEM tələbi"], 1, "Dəqiq dil."),
        Q("q3", "Ələ keçmiş e-poçt sistemi ilə insidenti müzakirə etmək niyə risklidir?", ["Yavaşdır", "Hücumçu yazışmanı oxuya və reaksiyanı bilə bilər", "Spam filtri", "Risk yoxdur"], 1, "Out-of-band kommunikasiya."),
    ],
)

CONTAIN = L(
    "containment", "Containment, eradication və bərpa",
    "Containment yayılmanı dayandırır, eradication hücumçunun bütün izlərini (persistence, hesablar, alətlər) silir, bərpa sistemləri təhlükəsiz şəkildə işə qaytarır. Ən çox edilən səhv — tələsik, natamam containment: bir host-u izolə edib digər yoluxmuş host-u və ələ keçmiş admin hesabını unutmaq.",
    [
        S("Containment seçimləri",
          "Qısamüddətli: host izolyasiyası (EDR), hesab bloku/sessiyaların ləğvi, IOC bloklanması (DNS sinkhole, firewall, proxy), seqment ACL. Uzunmüddətli: sistemləri təmiz imicdən qurmaq, parol/krbtgt sıfırlanması, MFA. Koordinasiya: hücumçu aktivdirsə, bütün addımlar eyni anda — əks halda hücumçu xəbər tutub izləri silə və ya başqa yolla qayıda bilər.",
          table=[["Addım", "Üstünlük", "Risk/qiymət"], ["EDR izolyasiyası", "Sübut qalır, uzaqdan geri qaytarılır", "İstifadəçi işləyə bilmir"], ["Söndürmə", "Dərhal dayanır", "Yaddaş sübutu itir"],
                 ["Hesab bloku", "Hücumçunun girişi kəsilir", "Servis hesabıdırsa — biznes prosesi dayanır"], ["DNS sinkhole", "Bütün host-lar üçün C2 kəsilir, yoluxmuşlar görünür", "Hücumçu IP-yə birbaşa keçə bilər"], ["krbtgt sıfırlanması (2 dəfə)", "Golden ticket-ləri ləğv edir", "Planlama tələb edir"]]),
        S("Eradication və bərpa",
          "Eradication: persistence (planlaşdırılmış tapşırıqlar, xidmətlər, Run açarları), yaradılmış hesablar, quraşdırılmış alətlər (rclone, RMM), dəyişdirilmiş GPO-lar. Ehtiyat: tək bir persistence-i buraxmaq — yenidən infeksiya. Bərpa: təmiz imic, yamaqlar, gücləndirilmiş konfiqurasiya, artırılmış monitorinq (ən azı 2–4 həftə eyni IOC və davranış üzrə).",
          note="SOC-un bərpadan sonrakı rolu: yeni aşkarlama qaydalarını işə salmaq və eyni IOC-ların/davranışın qayıtmadığını izləmək. \"Sakitlik\" — monitorinq olmadan sübut deyil.", kind="soc"),
    ],
    [
        Q("q1", "Hücumçu aktivdirsə, containment addımları necə icra olunmalıdır?", ["Bir-bir, həftə ərzində", "Koordinasiyalı, eyni anda", "Yalnız e-poçtla xəbərdarlıq", "Heç biri"], 1, "Hücumçuya reaksiya vaxtı verməmək."),
        Q("q2", "DNS sinkhole-un əlavə faydası?", ["Heç bir", "Yoluxmuş digər host-lar sinkhole-a müraciət edəndə görünür", "Faylları silir", "Parolları dəyişir"], 1, "Scope genişlənməsi."),
        Q("q3", "Domain Admin hesabı ələ keçibsə, krbtgt niyə iki dəfə sıfırlanır?", ["Ənənədir", "Köhnə və cari açar hər ikisi etibarlıdır — iki sıfırlama mövcud saxta biletləri (golden ticket) ləğv edir", "Lisenziya", "Lazım deyil"], 1, "İki versiya saxlanılır."),
    ],
)

LESSONS = (IR, WORKFLOW, CONTAIN, REPORT)

FAQ = (
    ("Capstone-u necə həll edim?", "Tapşırıqları sıra ilə edin — hər biri əvvəlkinin nəticəsinə əsaslanır. Capture-də filtr ipuclarından, evidence-də log sətirlərindən istifadə edin, vaxtları UTC-yə çevirin və qeyd dəftəri aparın."),
    ("Hansı modulları təkrarlamaq lazımdır?", "Xüsusən 10 (DNS), 11 (HTTP/TLS), 13 (e-poçt), 14 (SMB), 20 (Wireshark), 21 (loglar), 22 (Zeek/Suricata). Capstone onların hamısından istifadə edir."),
    ("Real SOC-da insidenti kim \"bağlayır\"?", "Insident rəhbəri (IR lead) — eradication və bərpa təsdiqləndikdən, hesabat və lessons learned tamamlandıqdan sonra. Analitik öz araşdırma hissəsini sənədləşdirir."),
    ("Containment-i analitik özü edə bilərmi?", "Playbook icazə verirsə (məs. EDR izolyasiyası, hesab bloku) — bəli, sənədləşdirməklə. Biznes kritik sistemlər üçün adətən təsdiq lazımdır."),
    ("Hesabatı hansı dildə və formatda yazım?", "Təşkilatın şablonu ilə; texniki terminlər (IOC, C2, exfiltration) adətən ingiliscə saxlanılır. Vaxtlar UTC, IOC-lar defang, iddialar sübuta istinadla."),
    ("Növbəti addım nədir?", "Security Onion və ya oxşar laboratoriyanı öz kompüterinizdə qurub sintetik/təlim PCAP-ları ilə məşq; SIEM sorğu dilləri (SPL, KQL); MITRE ATT&CK; Blue Team sertifikatları (məs. CompTIA CySA+, BTL1) — bu platformanın SOC labları ilə birlikdə."),
)

U = "192.168.10.48"
C2 = "203.0.113.140"

CAPTURE = (
    P(1, "0.000", "198.51.100.25", "192.168.20.25", "SMTP", 412, "MAIL FROM:<billing@ledger-portal.example>  RCPT TO:<z.kerimova@corp.example>",
      ("TCP", ("Source port: 49210", "Destination port: 25", "Flags: 0x018 (PSH, ACK)")),
      ("SMTP", ("Command: MAIL FROM:<billing@ledger-portal.example>", "Command: RCPT TO:<z.kerimova@corp.example>", "Subject: Overdue statement #INV-88412 — action required",
                "Authentication-Results: spf=fail; dkim=none; dmarc=fail", "Body link: http://ledger-portal.example/view/statement_88412.iso"))),
    P(2, "3120.400", U, "192.168.10.53", "DNS", 84, "Standard query 0x2b10 A ledger-portal.example",
      ("UDP", ("Source port: 52011", "Destination port: 53")), ("DNS", ("Query: ledger-portal.example type A",))),
    P(3, "3120.421", "192.168.10.53", U, "DNS", 100, "Standard query response 0x2b10 A ledger-portal.example A 203.0.113.140",
      ("UDP", ("Source port: 53", "Destination port: 52011")), ("DNS", ("Query: ledger-portal.example type A", "Answer: ledger-portal.example A 203.0.113.140 (TTL 120)"))),
    P(4, "3120.500", U, C2, "HTTP", 402, "GET /view/statement_88412.iso HTTP/1.1",
      ("TCP", ("Source port: 50701", "Destination port: 80", "Flags: 0x018 (PSH, ACK)", "Stream index: 3")),
      ("HTTP", ("Request Method: GET", "Request URI: /view/statement_88412.iso", "Host: ledger-portal.example", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/131.0"))),
    P(5, "3121.900", C2, U, "HTTP", 1514, "HTTP/1.1 200 OK (application/x-iso9660-image)",
      ("TCP", ("Source port: 80", "Destination port: 50701", "Flags: 0x018 (PSH, ACK)", "Stream index: 3")),
      ("HTTP", ("Status Code: 200", "Content-Type: application/x-iso9660-image", "Content-Length: 2097152", "Content-Disposition: attachment; filename=\"statement_88412.iso\"",
                "File SHA-256 (export, sintetik): c0ffee12d4a7b9e1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9"))),
    P(6, "3245.010", U, C2, "TLS", 517, "Client Hello (SNI=api.ledger-portal.example)",
      ("TCP", ("Source port: 50720", "Destination port: 443", "Flags: 0x018 (PSH, ACK)", "Stream index: 4")),
      ("TLS", ("Handshake Type: Client Hello (1)", "Server Name: api.ledger-portal.example", "JA3: 72a589da586844d7f0818ce684948eea"))),
    P(7, "3365.011", U, C2, "TLS", 517, "Client Hello (SNI=api.ledger-portal.example)",
      ("TCP", ("Source port: 50731", "Destination port: 443", "Flags: 0x018 (PSH, ACK)", "Stream index: 5")),
      ("TLS", ("Handshake Type: Client Hello (1)", "Server Name: api.ledger-portal.example", "JA3: 72a589da586844d7f0818ce684948eea"))),
    P(8, "3485.012", U, C2, "TLS", 517, "Client Hello (SNI=api.ledger-portal.example)",
      ("TCP", ("Source port: 50744", "Destination port: 443", "Flags: 0x018 (PSH, ACK)", "Stream index: 6")),
      ("TLS", ("Handshake Type: Client Hello (1)", "Server Name: api.ledger-portal.example", "JA3: 72a589da586844d7f0818ce684948eea"))),
    P(9, "4010.300", U, "192.168.20.10", "LDAP", 310, "searchRequest \"DC=corp,DC=example\" (objectClass=group) (cn=Domain Admins)",
      ("TCP", ("Source port: 50810", "Destination port: 389", "Flags: 0x018 (PSH, ACK)")), ("LDAP", ("Operation: searchRequest", "Filter: (&(objectClass=group)(cn=Domain Admins))", "Bind user: CORP\\z.kerimova"))),
    P(10, "4380.120", U, "192.168.10.20", "TCP", 66, "50902 → 3389 [SYN]", ("TCP", ("Source port: 50902", "Destination port: 3389", "Flags: 0x002 (SYN)"))),
    P(11, "4380.121", "192.168.10.20", U, "TCP", 66, "3389 → 50902 [SYN, ACK]", ("TCP", ("Source port: 3389", "Destination port: 50902", "Flags: 0x012 (SYN, ACK)"))),
    P(12, "4381.700", U, "192.168.10.20", "RDP", 120, "RDP Negotiation Request, cookie: mstshash=svc_backup",
      ("TCP", ("Source port: 50902", "Destination port: 3389", "Flags: 0x018 (PSH, ACK)")), ("RDP", ("Cookie: mstshash=svc_backup", "Requested protocols: TLS | CredSSP"))),
    P(13, "6220.000", "192.168.10.20", "198.51.100.240", "TLS", 1514, "Application Data (SNI=files-share.example)",
      ("TCP", ("Source port: 61022", "Destination port: 443", "Flags: 0x018 (PSH, ACK)", "Stream index: 9")),
      ("TLS", ("Content Type: Application Data (23)", "Server Name: files-share.example", "Stream bytes out (Zeek): 2254857830"))),
    P(14, "6225.500", U, C2, "TLS", 517, "Client Hello (SNI=api.ledger-portal.example)",
      ("TCP", ("Source port: 51010", "Destination port: 443", "Flags: 0x018 (PSH, ACK)", "Stream index: 10")),
      ("TLS", ("Handshake Type: Client Hello (1)", "Server Name: api.ledger-portal.example", "JA3: 72a589da586844d7f0818ce684948eea"))),
)

LOGS = ("Capture başlanğıcı (frame 1): 2026-12-14T20:06:40Z (00:06:40 AZT, 15 dekabr). Time sütunu — başlanğıcdan saniyə.")

LAB = (
    T("c1", "capture", "Addım 1 — Giriş vektoru. Paket 1: fişinq e-poçtu kimə göndərilib? (e-poçt ünvanı)", "RCPT TO: z.kerimova@corp.example; SPF fail, DMARC fail, link .iso faylına.", accept=("z.kerimova@corp.example",), hint="Filtr: smtp"),
    T("c2", "capture", "Paket 1: e-poçtun saxta olduğunu göstərən autentifikasiya nəticəsi?", "spf=fail; dkim=none; dmarc=fail — göndərən domen bu serverdən göndərməyə icazə verməyib.",
      options=("spf=pass, dkim=pass", "spf=fail, dkim=none, dmarc=fail", "TLS yoxdur", "Mövzu uzundur"), correct=1, hint="Filtr: smtp"),
    T("c3", "capture", "Addım 2 — Yükləmə. Hansı host-dan (IP) və hansı fayl yüklənib? (IP yazın)", "192.168.10.48 — GET /view/statement_88412.iso (2 MB ISO). ISO içində LNK/EXE gizlətmək Mark-of-the-Web-dən yayınmaq üçün istifadə olunur.",
      accept=(U,), hint='Filtr: http.request.method == "GET"'),
    T("c4", "evidence", "DHCP və AD loglarına görə 192.168.10.48 hadisə anında hansı host və istifadəçidir? (istifadəçi adı)", "PC-ACC-05, z.kerimova (4624 LogonType 2, 23:41 AZT-dən).", accept=("z.kerimova",),
      evidence="DHCP: 10,12/14/26,22:58:10,Assign,192.168.10.48,PC-ACC-05.corp.example,001A2B3C4D48,\nAD:   4624 2026-12-14 23:41:02 AZT Workstation=PC-ACC-05 TargetUserName=z.kerimova LogonType=2\n"
               "AD:   4624 2026-12-15 01:19:44 AZT Workstation=FS-FIN-01 TargetUserName=svc_backup LogonType=10 IpAddress=192.168.10.48"),
    T("c5", "capture", "Addım 3 — C2. Yükləmədən sonra hansı SNI-yə müntəzəm TLS əlaqələri var?", "api.ledger-portal.example (203.0.113.140) — eyni JA3, eyni ölçü.", accept=("api.ledger-portal.example",), hint="Filtr: tls.handshake.extensions_server_name"),
    T("c6", "capture", "C2 beacon intervalı neçə saniyədir?", "3245 → 3365 → 3485 — 120 s (2 dəqiqə).", accept=("120", "120 s", "2 dəqiqə"), hint='Filtr: tls.handshake.extensions_server_name == "api.ledger-portal.example"'),
    T("c7", "capture", "Addım 4 — Kəşfiyyat. Paket 9: hücumçu AD-də nəyi axtarıb?", "LDAP (cn=Domain Admins) qrupu — admin hesablarını tapmaq; z.kerimova-nın adı ilə.",
      options=("DNS qeydləri", "Domain Admins qrupunun üzvləri", "Printerlər", "DHCP lease-lər"), correct=1, hint="Filtr: ldap"),
    T("c8", "capture", "Addım 5 — Yayılma. Paket 10–12: hücumçu hansı hesabla hansı server-ə RDP edib? (hesab adı)", "mstshash=svc_backup → 192.168.10.20 (FS-FIN-01); AD 4624 LogonType 10 təsdiqləyir.", accept=("svc_backup",), hint="Filtr: tcp.port == 3389 || rdp"),
    T("c9", "evidence", "svc_backup hesabının parolu necə ələ keçirilmiş ola bilər? (ən güclü sübut)", "PC-ACC-05-də skript faylında açıq mətn parol (EDR) — paylaşılan şəbəkə qovluğunda unudulmuş backup skripti.",
      options=("Brute force (VPN)", "\\\\FS-FIN-01\\IT$\\scripts\\backup.ps1 faylında açıq mətn parol — PC-ACC-05 01:12-də oxuyub", "Kerberoasting təsdiqlənib", "Telnet"), correct=1,
      evidence="EDR PC-ACC-05 2026-12-15 01:12:33 AZT  process=powershell.exe  file_read=\\\\FS-FIN-01\\IT$\\scripts\\backup.ps1\n"
               "backup.ps1 (sətr 7, redaktə olunub): $cred = New-Object PSCredential('CORP\\svc_backup', (ConvertTo-SecureString '<REDACTED>' -AsPlainText -Force))\n"
               "AD: svc_backup — Domain Admins üzvü, parol 2021-dən dəyişməyib, MFA yoxdur"),
    T("c10", "capture", "Addım 6 — Exfil. Paket 13: FS-FIN-01-dən hara və nə qədər məlumat çıxıb? (domen)", "files-share.example (198.51.100.240), ~2.25 GB (Zeek bytes out 2 254 857 830).", accept=("files-share.example",), hint="Filtr: frame.len > 1000 && tls"),
    T("c11", "evidence", "Capture başlanğıcı 2026-12-14T20:06:40Z-dir. RDP (paket 10, t=4380.12 s) UTC-də nə vaxtdır? (SS:DD)", "20:06:40 + 4380 s (1 saat 13 dəq) = 21:19:40Z ≈ 01:19:40 AZT — AD 4624 (01:19:44 AZT) ilə uyğun.",
      accept=("21:19", "21:19:40", "21:19z", "21:20"), evidence=LOGS),
    T("c12", "evidence", "Scope: eyni IOC-lar üzrə ov nəticəsinə görə başqa hansı host yoluxub? (host adı)", "PC-ACC-02 — eyni e-poçtu alıb, ISO-nu 03:02-də yükləyib, api.ledger-portal.example-ə beacon başlayıb. PC-ACC-07 e-poçtu alıb, amma açmayıb.", accept=("pc-acc-02",),
      evidence="Mail gateway: INV-88412 mövzulu e-poçt 3 alıcıya: z.kerimova, n.mammadli, f.aliyeva\nDHCP/AD: n.mammadli → PC-ACC-02 (192.168.10.46), f.aliyeva → PC-ACC-07 (192.168.10.51)\n"
               "Proxy: 192.168.10.46  2026-12-15 03:02:10 AZT GET http://ledger-portal.example/view/statement_88412.iso 200\nZeek ssl.log: 192.168.10.46 → api.ledger-portal.example 03:04:10, 03:06:10, 03:08:10 (JA3 72a589da…)\nProxy/Zeek: 192.168.10.51 — ledger-portal.example-ə heç bir sorğu yoxdur"),
    T("c13", "evidence", "Bu insidentə hansı ciddilik verilməlidir?", "SEV1 — domain admin hesabı (svc_backup) ələ keçib və maliyyə datasının exfil-i (~2.25 GB) təsdiqlənib.",
      options=("SEV4 — tək fişinq e-poçtu", "SEV3 — bir host yoluxub", "SEV2 — lateral movement", "SEV1 — Domain Admin hesabı ələ keçib və exfil təsdiqlənib"), correct=3),
    T("c14", "evidence", "Containment üçün ən düzgün ilk paket hansıdır?", "Hər üç komponenti eyni anda: yoluxmuş host-lar, ələ keçmiş hesablar (xüsusən DA), C2 — ayrı-ayrı etsəniz, hücumçu digər yoldan davam edər.",
      options=("Yalnız PC-ACC-05-i söndürmək",
               "PC-ACC-05, PC-ACC-02 və FS-FIN-01-i EDR ilə izolə etmək; svc_backup, z.kerimova, n.mammadli hesablarını bloklamaq/sıfırlamaq; ledger-portal.example, 203.0.113.140 və files-share.example-i bloklamaq — eyni anda, koordinasiyalı",
               "Yalnız e-poçtu silmək", "Bütün şəbəkəni söndürmək"), correct=1),
    T("c15", "evidence", "IOC siyahısında olmamalı olan hansıdır?", "192.168.10.53 — daxili DNS serveri; o, sadəcə sorğuları cavablayıb. IOC deyil, sübut mənbəyidir.",
      options=("ledger-portal[.]example", "203.0.113[.]140", "JA3 72a589da586844d7f0818ce684948eea", "192.168.10.53 (daxili DNS server)"), correct=3),
    T("c16", "evidence", "Lessons learned: hansı nəzarət boşluğu hücum zəncirini ən çox uzadıb?", "Domain Admin hüquqlu servis hesabının parolu paylaşılan qovluqdakı skriptdə açıq mətndə idi və MFA/rotation yox idi — bu, tək host-dan domen səviyyəsinə keçidi mümkün etdi.",
      options=("Wi-Fi şifrəsi", "Domain Admin servis hesabının açıq mətn parolu paylaşılan skriptdə, rotation və MFA olmadan", "NTP", "Printer"), correct=1),
)

SOC = Soc(
    "Midnight Ledger — insident hesabatı",
    "Laboratoriyada araşdırdığınız \"Midnight Ledger\" insidenti üçün yekun hesabatın əsas hissələrini hazırlayın. Aşağıdakı xülasə sübutları bir yerə toplayır; hesabatda hər iddia sübuta əsaslanmalıdır.",
    (
        ("Sübutların xülasəsi (sintetik)",
         "00:06 AZT  Fişinq e-poçtu (SPF/DMARC fail) 3 mühasibə: z.kerimova, n.mammadli, f.aliyeva\n00:58 AZT  PC-ACC-05 (z.kerimova) statement_88412.iso yükləyir; 01:00 C2 beacon api.ledger-portal.example (203.0.113.140), 120 s\n"
         "01:12 AZT  PC-ACC-05 \\\\FS-FIN-01\\IT$\\scripts\\backup.ps1 oxuyur (svc_backup parolu açıq mətndə)\n01:13 AZT  LDAP: Domain Admins sorğusu\n01:19 AZT  RDP PC-ACC-05 → FS-FIN-01, svc_backup (Domain Admin)\n"
         "01:50–03:40 AZT  FS-FIN-01 → files-share.example, ~2.25 GB (D:\\Finance\\2026)\n03:02 AZT  PC-ACC-02 (n.mammadli) ISO-nu yükləyir, beacon başlayır\n04:05 AZT  (containment) 3 host izolə, 3 hesab bloklanıb, domenlər/IP bloklanıb"),
        ("Əlavə kontekst",
         "D:\\Finance\\2026 — müştəri faktura məlumatları (şəxsi məlumatlar daxil).\nsvc_backup — 2021-dən parol dəyişməyib, Domain Admins üzvü (backup proqramı üçün bu hüquq lazım deyil).\nMail gateway-də ISO əlavələri/linkləri bloklanmır; proxy \"Newly Registered Domain\" kateqoriyasını bloklamır."),
    ),
    (
        T("q1", "evidence", "Executive summary üçün ən uyğun mətn hansıdır?", "Qısa, sübuta əsaslanan, təsir və tədbirləri göstərən variant.",
          options=("Hücum oldu, hər şey bərpa edildi.",
                   "15.12.2026 00:06–03:40 AZT arasında fişinq e-poçtu ilə 2 mühasibat kompüteri yoluxdurulub. Hücumçu paylaşılan qovluqdakı skriptdən Domain Admin hüquqlu servis hesabının parolunu əldə edərək maliyyə fayl serverinə daxil olub və ~2.25 GB müştəri faktura datasını xarici bulud xidmətinə göndərib (təsdiqlənib). 04:05-də 3 sistem təcrid edilib, 3 hesab bloklanıb. Hüquq komandası şəxsi məlumatların sızması ilə bağlı məlumatlandırılmalıdır.",
                   "JA3 72a589da586844d7f0818ce684948eea aşkarlandı.", "Bəlkə hücum olub, dəqiq bilmirik."), correct=1),
        T("q2", "evidence", "Kök səbəb (root cause) zənciri?", "Fişinq (ISO bloklanmır) → istifadəçi icrası → açıq mətn DA parolu (skriptdə) → RDP → exfil (fayl paylaşımı bloklanmır).",
          options=("Yalnız istifadəçi xətası",
                   "Fişinq e-poçtunun (ISO link) bloklanmaması → istifadəçinin ISO-nu açması → paylaşılan skriptdə Domain Admin servis hesabının açıq mətn parolu → RDP ilə maliyyə serverinə keçid → icazəsiz fayl paylaşım xidmətinə exfil",
                   "Firewall xətası", "DNS server"), correct=1),
        T("q3", "evidence", "Hansı ATT&CK texnikası svc_backup parolunun əldə edilməsini təsvir edir?", "T1552.001 — Unsecured Credentials: Credentials In Files.",
          options=("T1110 Brute Force", "T1552.001 Unsecured Credentials: Credentials In Files", "T1566 Phishing", "T1567 Exfiltration Over Web Service"), correct=1),
        T("q4", "evidence", "Exfil başlanğıcının UTC vaxtı? (SS:DD)", "01:50 AZT − 4 saat = 21:50Z (14 dekabr).", accept=("21:50", "21:50z")),
        T("q5", "evidence", "Ən vacib uzunmüddətli tövsiyələr?", "Servis hesablarının hüquqlarını azaltmaq və gMSA, skriptlərdə sirr olmaması (vault), ISO/IMG/LNK əlavələrini bloklamaq, NRD və icazəsiz fayl paylaşımını bloklamaq, DA hesabları üçün tiering və MFA, aşkarlama use-case-ləri (LDAP DA sorğusu, iş stansiyasından serverə RDP, böyük upload).",
          options=("Yalnız istifadəçilərə təlim",
                   "svc_backup-u Domain Admins-dən çıxarıb gMSA ilə əvəz etmək və bütün skriptlərdən sirrləri vault-a köçürmək; mail gateway-də ISO/IMG/LNK bloklamaq; proxy-də Newly Registered Domain və icazəsiz fayl paylaşımını bloklamaq; admin tiering və MFA; iş stansiyasından serverə RDP, DA qrupu LDAP sorğusu və böyük upload üçün aşkarlama qaydaları; fişinq təlimi",
                   "Antivirusu dəyişmək", "Firewall-u yeniləmək"), correct=1),
    ),
    "Yekun hesabatı yazın: executive summary, zaman xətti (UTC), texniki təhlil, IOC-lar, görülən tədbirlər, tövsiyələr və aşkarlama boşluqları.",
    "EXECUTIVE SUMMARY: 15.12.2026 00:06–03:40 AZT (14.12 20:06Z – 23:40Z) fişinq kampaniyası ilə 2 mühasibat kompüteri (PC-ACC-05, PC-ACC-02) yoluxdurulub. Hücumçu paylaşılan qovluqdakı skriptdən Domain Admin hüquqlu svc_backup hesabının parolunu əldə edib, maliyyə fayl serverinə (FS-FIN-01) RDP ilə daxil olub və ~2.25 GB müştəri faktura datasını files-share.example xidmətinə göndərib (proxy/Zeek ilə təsdiqlənib). "
    "04:05 AZT-də 3 sistem təcrid edilib, 3 hesab bloklanıb, IOC-lar bloklanıb. Ciddilik: SEV1. Şəxsi məlumatlar səbəbilə hüquq komandası məlumatlandırılmalıdır.\n"
    "ZAMAN XƏTTİ (UTC): 20:06Z e-poçt (SPF/DMARC fail) → 20:58Z PC-ACC-05 ISO yükləyir → 21:00Z C2 beacon (api.ledger-portal.example, 203.0.113.140, 120 s, JA3 72a589da…) → 21:12Z backup.ps1 oxunur → 21:13Z LDAP Domain Admins → 21:19Z RDP svc_backup → FS-FIN-01 → 21:50Z–23:40Z exfil ~2.25 GB → 23:02Z PC-ACC-02 yoluxur → 00:05Z containment.\n"
    "IOC-lar: ledger-portal[.]example, api.ledger-portal[.]example, 203.0.113[.]140, files-share[.]example / 198.51.100[.]240, statement_88412.iso SHA-256 c0ffee12…, JA3 72a589da…, e-poçt mövzusu INV-88412.\n"
    "ATT&CK: T1566.002, T1204.002, T1071.001, T1552.001, T1087.002, T1021.001, T1567.002.\n"
    "Tövsiyələr: svc_backup-u DA-dan çıxarıb gMSA, skriptlərdən sirrlər vault-a; bütün DA parollarının və krbtgt-nin (iki dəfə) sıfırlanması; ISO/IMG/LNK bloklanması; NRD və icazəsiz fayl paylaşımının bloklanması; admin tiering, MFA; aşkarlama qaydaları (LDAP DA sorğusu, iş stansiyası → server RDP, böyük upload, yeni domenə beacon). Aşkarlama boşluğu: beacon alerti 21:05Z-də yaranıb, amma 3 saat sonra işlənib — gecə növbəsi və alert prioritetləşdirilməsi yenidən baxılmalıdır.",
    ("SEV1: DA hesabı + təsdiqlənmiş exfil", "Fişinq ISO → C2 → açıq mətn DA parolu → RDP → exfil", "Zaman xətti UTC, hər iddia sübutla", "IOC-lar defang, ATT&CK ID-ləri", "gMSA, vault, ISO blok, tiering, MFA, aşkarlama qaydaları"),
)

MODULE = TrackModule(
    key="capstone", num=23, category="soc", title="SOC Capstone", title_az="SOC Capstone", icon="🏁",
    summary="NIST insident cavabı həyat dövrü, ciddilik və scope, alertdən hesabata iş axını, containment qərarları, sübut və case notes, hesabat strukturu və kommunikasiya — "
            "\"Midnight Ledger\" insidentinin PCAP, DNS, proxy, DHCP, AD, EDR və Zeek datası ilə tam araşdırılması və yekun hesabat.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=CAPTURE, cli="",
    real_tools=(("Wireshark", "smtp  |  http.request  |  tls.handshake.extensions_server_name", "Giriş vektoru və C2"), ("SIEM", "DHCP → AD 4624 → proxy → Zeek", "Pivot və scope"),
                ("EDR", "Host izolyasiyası, proses ağacı", "Containment və icra sübutu"), ("MITRE ATT&CK Navigator", "Texnikaların xəritəsi", "Hesabat və boşluqlar")),
    soc=SOC, platform=(("Learning: SIEM", "/learning/topics/siem"),),
)

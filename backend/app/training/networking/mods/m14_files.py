"""Module 14: File Transfer & SMB (artifact topic 8: FTP control/data connections, active/passive, client and protocol commands, users and
permissions, FTP/FTPS/SFTP, FTP vs e-mail attachment, lab 8, real life, FAQ, plain-text FTP and unauthorized access, troubleshooting,
"see it yourself", break/fix, SOC view, incident and quiz; plus the v1 FTP module, its tasks and packets, and new material on TFTP,
SMB shares, admin shares, SMB signing and SMB-based ransomware and lateral movement). All names, passwords and logs are synthetic."""
from __future__ import annotations

from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.model import P
from app.training.networking.track import Soc, TrackModule

BASICS = L(
    "basics", "FTP nədir: control və data bağlantıları",
    "FTP client ilə server arasında fayl yükləmək (upload), endirmək (download), siyahılamaq və silmək üçündür. İki TCP bağlantısı açır: Control (21 — əmrlər və login) və Data (fayl; active-da 20, passive-da təsadüfi port).",
    [
        S("Bu nədir və nə üçün yaradılıb?",
          "FTP (File Transfer Protocol) — köhnə, lakin hələ də rast gəlinən fayl ötürmə protokoludur (RFC 959). FTP Server faylları saxlayır və istifadəçi icazələrini idarə edir.\n"
          "Nə üçün? Böyük faylları email qoşmasının ölçü limitləri olmadan ötürmək, mərkəzi fayl anbarı, sayt fayllarının hostinqə yüklənməsi, router/switch firmware və konfiqurasiya ehtiyat nüsxələri.\n"
          "Olmasaydı? Faylları fləş kartla daşımaq, böyük faylları hissələrə bölüb email ilə göndərmək lazım olardı.",
          "FTP anbar və iki telefon xəttidir: anbara zəng edirsiniz — idarəetmə xətti (port 21): \"Mən Əliyəm, parolum…\", \"3 nömrəli qutunu ver\". Qutunun özü ayrı yük maşını ilə gəlir — məlumat bağlantısı. Problem: telefon danışığı şifrəsizdir — xətti dinləyən hər kəs adınızı, parolunuzu və qutunun içini görür.",
          "ftp ftp.netlab.local → USER aysel → PASS ... → 230 Login successful."),
        S("İki bağlantı və cavab kodları",
          "Digər modullarla əlaqə: FTP TCP üzərində işləyir (8-ci modul), şəbəkələr arası router-lə gedir (7), server adını DNS ilə tapmaq olar (10), NAT/firewall arxasında active rejim problem yaradır (12).",
          table=[["Bağlantı", "Port", "Nə daşıyır?"], ["Control connection", "Server TCP 21", "Əmrlər və cavablar: USER, PASS, LIST, RETR, STOR, QUIT"],
                 ["Data connection", "Active: server TCP 20 → client; Passive: serverin təsadüfi yüksək portu", "Faylın özü və qovluq siyahısı"],
                 ["Kod 220", "", "Server hazırdır"], ["Kod 331", "", "İstifadəçi adı qəbul edildi, parol lazımdır"], ["Kod 230", "", "Giriş uğurlu"],
                 ["Kod 150 / 226", "", "Data bağlantısı açılır / ötürmə bitdi"], ["Kod 530", "", "Giriş uğursuz (Login incorrect)"], ["Kod 550", "", "Fayl yoxdur və ya icazə yoxdur (Permission denied)"]]),
    ],
    [
        Q("q1", "FTP idarə kanalı hansı portdadır?", ["20", "21", "22", "23"], 1, "İdarə kanalı TCP 21. (V1 sualı.)"),
        Q("q2", "530 cavab kodu nə deməkdir?", ["Giriş uğurlu", "Giriş uğursuz", "Fayl ötürüldü", "Server hazırdır"], 1, "530 Login incorrect. (V1 sualı.)"),
        Q("q3", "FTP-də fayl hansı bağlantı ilə ötürülür?", ["Control (21)", "Ayrıca data bağlantısı", "UDP 69", "ICMP"], 1, "Əmrlər 21-də, faylın özü ayrıca data bağlantısında gedir."),
    ],
    [PT("t8-a", "FTP serverə qoşul və control kanalını gör", "lim", [
        ("do", "Server (FTP-Server, 192.168.1.6), switch və PC1 (192.168.1.10) qurun."),
        ("look", "FTP-Server → Services → FTP: Service On, default istifadəçi cisco / cisco."),
        ("sim", "Simulation → filter FTP, TCP."),
        ("cmd", "PC1 > Command Prompt: ftp 192.168.1.6"),
        ("do", "Username cisco, Password cisco yazın."),
        ("look", "FTP zərfinə klik → Layer 4: Dst Port 21. Command Prompt-da ftp> prompt-u görünür."),
    ], "Control bağlantısı quruldu.", "PT FTP-ni göstərir, amma data kanalını sadələşdirir — ayrıca port 20 / passive port bağlantısı həmişə görünmür.")],
)

MODES = L(
    "active-passive", "Active və Passive mode",
    "Active — server data bağlantısını özü client-ə açır (20 → client), NAT/firewall-da problem yaradır. Passive — client serverə ikinci bağlantını özü açır; müasir standartdır.",
    [
        S("Fərq",
          "• Active (PORT): client PORT 192,168,1,10,19,137 ilə \"mən 5001 portunda gözləyirəm\" deyir (19×256+137 = 5001). Server data bağlantısını öz port 20-dən client-ə açır. Client NAT/firewall arxasındadırsa, xaricdən gələn bu bağlantı bloklanır.\n"
          "• Passive (PASV): client PASV soruşur; server 227 Entering Passive Mode (192,168,1,6,195,80) ilə \"mən 50000 portunda gözləyirəm\" deyir (195×256+80 = 50000). Client data bağlantısını özü açır — NAT-dostudur. Serverin firewall-unda passive port aralığı (məs. 50000–50100) açılmalıdır.",
          "Active — kuryerin sizin evə gəlməsidir (qapıçı onu buraxmaya bilər); Passive — sizin anbara gedib qutunu özünüz götürməyinizdir.",
          "227 Entering Passive Mode (192,168,20,21,195,80) → port 195×256+80 = 50000"),
        S("Tipik simptom: login olur, dir donub qalır",
          "Control (21) açıqdır, data portu isə firewall/NAT-da bloklanır. Active-da client-in firewall-u serverin 20-dən gələn bağlantını bloklayır; passive-də serverin firewall-unda passive port aralığı açılmayıb. FTPS-də isə firewall şifrəli PORT/PASV əmrlərini oxuya bilmədiyi üçün portu dinamik aça bilmir. Həll — passive rejim + port aralığı; uzunmüddətli həll — SFTP (tək port 22).",
          note="SOC: firewall logunda 21-ə ALLOW, ardınca yüksək porta DENY — adətən FTP data kanalı problemidir, hücum deyil.", kind="soc"),
    ],
    [
        Q("q1", "Passive mode-da data bağlantısını kim açır?", ["Client — serverin bildirdiyi yüksək porta", "Server — öz 20 portundan", "Router", "DNS server"], 0, "PASV cavabında server port elan edir, client ona qoşulur."),
        Q("q2", "227 Entering Passive Mode (10,0,0,5,195,81) — data portu neçədir?", ["19581", "50001", "195", "81"], 1, "195×256 + 81 = 50001."),
        Q("q3", "Ev routeri arxasındakı client üçün hansı rejim daha az problem yaradır?", ["Active", "Passive", "Fərq etmir", "Heç biri"], 1, "Client bağlantını özü çıxışa açır — NAT icazə verir."),
    ],
    [PT("t8-b", "Active/Passive fərqini izlə", "no", [
        ("site", "Bu modulun capture-ında PASV cavabını (227) tapın və data portunu hesablayın."),
        ("site", "Öz lab kompüterinizdə FileZilla → Edit → Settings → FTP → Transfer Mode: Active və Passive seçimlərini tapın."),
        ("check", "Sual: ev routeri arxasındakı client üçün hansı rejim daha az problem yaradır? (Cavab: Passive.)"),
    ], "Data bağlantısının istiqamətinin firewall/NAT üçün niyə vacib olduğunu anladınız.", "PT FTP client-ində active/passive seçimi yoxdur.")],
)

COMMANDS = L(
    "commands", "FTP əmrləri: client və protokol",
    "Client əmrləri put, get, dir, delete, rename, quit protokolda STOR, RETR, LIST, DELE, RNFR/RNTO, QUIT olur. Binary rejim şəkil/arxiv üçün, ASCII mətn üçün.",
    [
        S("Uyğunluq cədvəli",
          "Loglarda və Wireshark-da protokol əmrlərini görürsünüz, ona görə client əmrini protokol əmri ilə əlaqələndirmək lazımdır.",
          table=[["Client əmri (PT / Windows ftp)", "Protokol əmri", "Nə edir?"], ["ftp 192.168.1.6", "TCP 21 bağlantısı", "Serverə qoşulur"], ["(username, password)", "USER, PASS", "Login — açıq mətndə"],
                 ["dir / ls", "LIST / NLST", "Faylların siyahısı (data bağlantısı ilə)"], ["get fayl", "RETR fayl", "Download — serverdən client-ə"], ["put fayl", "STOR fayl", "Upload — client-dən serverə"],
                 ["delete fayl", "DELE fayl", "Serverdə faylı silir"], ["rename köhnə yeni", "RNFR + RNTO", "Adını dəyişir"], ["cd qovluq", "CWD", "Qovluğa keçir"],
                 ["binary / ascii", "TYPE I / TYPE A", "Ötürmə rejimi"], ["quit", "QUIT", "Sessiyanı bağlayır (221 Goodbye)"]]),
        S("Binary və ASCII",
          "ASCII rejimində sətir sonu simvolları (Windows CRLF ↔ Unix LF) çevrilir — mətn faylları üçün. Binary rejimdə fayl bayt-bayt olduğu kimi ötürülür. Şəkil, ZIP, exe faylı ASCII-də ötürülsə zədələnir. Müasir client-lər default binary istifadə edir.",
          "put → STOR · get → RETR · dir → LIST · delete → DELE · login → USER / PASS",
          code="ftp> put sampleFile.txt\n200 PORT command successful.\n150 Opening data connection.\n226 Transfer complete.\nftp> dir\n-rw-r--r--  1 ftp ftp  9 Dec 14 10:21 sampleFile.txt"),
    ],
    [
        Q("q1", "put report.pdf əmri nə edir?", ["Faylı serverdən endirir", "Faylı client-dən serverə yükləyir (STOR)", "Faylı silir", "Adını dəyişir"], 1, "put = upload (STOR), get = download (RETR)."),
        Q("q2", "Logda RETR /finance/budget.xlsx nə deməkdir?", ["Fayl yüklənib (upload)", "Fayl endirilib (download)", "Fayl silinib", "Ad dəyişib"], 1, "RETR — serverdən client-ə."),
        Q("q3", "ZIP faylını ASCII rejimində ötürsəniz nə olar?", ["Daha sürətli gedir", "Fayl zədələnə bilər", "Şifrələnir", "Heç nə"], 1, "Sətir sonu çevrilməsi binary faylı pozur."),
    ],
    [PT("t8-c", "Upload, download və siyahı", "ok", [
        ("do", "PC1 → Desktop → Text Editor → test.txt faylı yaradın və saxlayın."),
        ("cmd", "ftp> dir"), ("cmd", "ftp> put test.txt"), ("cmd", "ftp> get sampleFile.txt"), ("cmd", "ftp> quit"),
        ("look", "put sonrası \"Transfer complete\", dir-də test.txt görünür. FTP-Server → Services → FTP → fayl siyahısında da var."),
    ], "Fayl serverə yükləndi və serverdən endirildi.")],
)

PERMS = L(
    "permissions", "İstifadəçilər və icazələr (R/W/D/N/L)",
    "Hər FTP istifadəçisinin hüquqları var: Read, Write, Delete, reName, List. Ən az imtiyaz: qonaq yalnız R+L, yükləyən W, admin hamısı. Anonymous FTP və default hesablar riskdir.",
    [
        S("Hüquqlar və ən az imtiyaz",
          "• Read — oxuma/download (RETR)\n• Write — yazma/upload (STOR)\n• Delete — silmə (DELE)\n• reName — ad dəyişmə (RNFR/RNTO)\n• List — siyahı (LIST)\n"
          "Anonymous FTP — anonymous istifadəçisi ilə parolsuz (və ya email ilə) yalnız oxuma; bu gün nadir və riskli sayılır. Anonim yazma icazəsi verilsə, server qanunsuz faylların paylaşma nöqtəsinə çevrilə bilər.\n"
          "chroot — istifadəçini öz qovluğuna məhdudlaşdırmaq (başqa qovluqlara çıxa bilməsin).",
          "İcazələr bina açar kartıdır: qonağın kartı yalnız foyeni və kitabxananı açır, işçininki ofisi, admininki hər yeri.",
          "guest: R+L → get ✅, put → 550 Permission denied"),
        S("Default hesablar",
          "PT FTP serverində default cisco/cisco istifadəçisi bütün icazələrlə mövcuddur — real ssenaridə bu, default credentials riskidir: onu silin və ya parolunu dəyişin. Real cihazlarda da (kamera, NAS, printer) istehsalçı default hesabları internet skanerlərinin ilk yoxladığı şeydir.",
          note="Ən az imtiyaz prinsipi yalnız təhlükəsizlik deyil, həm də zərəri məhdudlaşdırmaqdır: guest hesabı ələ keçirilsə belə, yalnız oxuya bilər — web shell yükləyə və ya faylları silə bilməz.", kind="warn"),
    ],
    [
        Q("q1", "Guest-ə yalnız faylları görmək və endirmək imkanı vermək üçün hansı icazələr kifayətdir?", ["Write və Delete", "Read və List", "Rename və Write", "Hamısı"], 1, "Ən az imtiyaz: Read + List."),
        Q("q2", "student login olur, dir və get işləyir, put 550 verir. Səbəb?", ["Şəbəkə problemi", "Write icazəsi yoxdur", "Parol səhvdir", "Server sönüb"], 1, "STOR üçün Write lazımdır."),
        Q("q3", "Default cisco/cisco hesabı ilə nə etmək lazımdır?", ["Saxlamaq", "Silmək və ya parolunu dəyişmək", "Anonymous etmək", "Bütün icazələri vermək"], 1, "Default credentials ilk yoxlanılan şeydir."),
    ],
    [PT("t8-d", "Yalnız oxuma hüquqlu istifadəçi yarat və test et", "ok", [
        ("do", "FTP-Server → Services → FTP: Username guest, Password guest123, yalnız Read və List ✓ → Add."),
        ("cmd", "PC2 > Command Prompt: ftp 192.168.1.6"), ("do", "guest / guest123 ilə daxil olun."),
        ("cmd", "ftp> get sampleFile.txt"), ("cmd", "ftp> put test.txt"),
        ("look", "get işləyir, put isə xəta verir (PT-də \"Permission denied\" və ya oxşar mesaj)."),
    ], "İcazələr düzgün işləyir: guest oxuya bilər, yaza bilməz.")],
)

SECURE = L(
    "secure-transfer", "FTP, FTPS, SFTP və TFTP",
    "FTP açıq mətndir (parol görünür!). FTPS — FTP + TLS (21 + AUTH TLS və ya 990). SFTP — SSH üzərindən, tək port 22, tamamilə fərqli protokol. TFTP — UDP 69, autentifikasiyasız, yalnız idarəetmə şəbəkəsində.",
    [
        S("Müqayisə",
          "İstehsalatda yalnız SFTP/FTPS; FTP yalnız izolyasiyalı laboratoriyada.",
          table=[["", "FTP", "FTPS (FTP over TLS)", "SFTP (SSH File Transfer)", "TFTP"], ["Əsas", "FTP", "FTP + TLS", "SSH (FTP ilə əlaqəsi yoxdur)", "Sadə UDP protokolu"],
                 ["Port", "21 (+20 / passive)", "Explicit: 21 + AUTH TLS; Implicit: 990", "22 — tək bağlantı", "UDP 69"], ["Şifrələmə", "Yoxdur", "Var (TLS sertifikat)", "Var (SSH açarları)", "Yoxdur"],
                 ["Autentifikasiya", "Parol", "Parol, client sertifikatı", "Parol, SSH açarı", "Yoxdur"], ["Firewall", "Çətin (iki bağlantı)", "Daha çətin", "Asan — bir port", "Asan, amma təhlükəli"],
                 ["Harada?", "Köhnə sistemlər, lab", "FTP infrastrukturu saxlanmalıdırsa", "Ən çox tövsiyə olunan", "Router/switch config və IOS (idarəetmə VLAN-ı)"]]),
        S("Parolun açıq getməsi",
          "Adi FTP heç nəyi şifrələmir: istifadəçi adı, parol və fayl şəbəkədə açıq görünür. Eyni şəbəkədə trafiki görə bilən şəxs (paylaşılan Wi-Fi, ARP spoofing ilə MITM — 5-ci modul, güzgü portu) parolu oxuya bilər. Çox vaxt həmin parol başqa sistemlərdə də istifadə olunur.",
          "FTP parolu açıqcanın arxasına yazmaq kimidir.",
          "Wireshark-da \"PASS Summer2026\" sətri bütün parolu göstərir.",
          code="Router# copy running-config tftp:\nAddress or name of remote host []? 10.99.0.50\nDestination filename [r1-confg]? r1-2026-12-14.cfg\n!!\n1830 bytes copied in 0.42 secs",
          note="Packet Tracer-də SFTP və FTPS yoxdur — yalnız açıq FTP. Şifrəli alternativlə müqayisə üçün PT-də router-də SSH qurub PDU-nun oxunmadığını görə bilərsiniz (18-ci modul).", kind="pt"),
    ],
    [
        Q("q1", "Hansı fayl ötürmə üsulu parolu şifrələyir?", ["FTP", "TFTP", "SFTP", "HTTP"], 2, "SFTP SSH üzərindən işləyir. (V1 sualı.)"),
        Q("q2", "SFTP ilə FTPS eyni şeydirmi?", ["Bəli", "Xeyr — FTPS FTP+TLS (21/990), SFTP SSH alt sistemidir (22)", "Hər ikisi UDP-dir", "Hər ikisi port 21-dir"], 1, "Adları oxşar olsa da bir-biri ilə uyğun deyil."),
        Q("q3", "TFTP-nin əsas riski nədir?", ["Çox yavaşdır", "Autentifikasiya və şifrələmə yoxdur", "TCP istifadə edir", "Yalnız IPv6-da işləyir"], 1, "TFTP yalnız etibarlı idarəetmə şəbəkəsində istifadə olunmalıdır."),
    ],
    [PT("t8-e", "FTP parolunu PDU-da açıq mətn kimi gör", "lim", [
        ("sim", "Simulation → filter FTP. PC1-dən ftp 192.168.1.6, cisco / cisco."),
        ("sim", "PASS əmri olan FTP zərfinə klik → Inbound PDU Details (server tərəfində)."),
        ("look", "FTP bölməsində parol (cisco) açıq görünür."),
    ], "Bu səbəbdən FTP yalnız laboratoriyada istifadə olunmalı, real sistemlərdə SFTP/FTPS seçilməlidir.", "PT-də SFTP və FTPS yoxdur.")],
)

VS_MAIL = L(
    "ftp-vs-email", "FTP və email qoşması: hansını nə vaxt?",
    "Email qoşması — kiçik fayllar (adətən ≤25 MB), birbaşa alıcıya, SMTP ilə, base64 kodlaşdırma. FTP/SFTP — böyük fayllar, mərkəzi anbar, istifadəçi hüquqları, binary.",
    [
        S("Müqayisə",
          "Müəllimə 2 MB-lıq hesabat → email qoşması. Laboratoriya serverinə 5 GB disk şəkli və ya veb saytın faylları → SFTP. Bu gün çox vaxt bulud paylaşımı (OneDrive, Drive, S3) — HTTPS + versiyalama + paylaşım linkləri.",
          table=[["", "Email qoşması", "FTP"], ["Ölçü", "Adətən 20–25 MB limit", "Praktiki limitsiz"], ["Model", "Push — alıcıya göndərilir", "Mərkəzi anbar — istifadəçilər götürür/qoyur"],
                 ["İcazə", "Alıcı nə gəlsə alır", "İstifadəçi əsaslı R/W/D/N/L"], ["Kodlaşdırma", "Base64 (ölçü ~33% artır)", "Binary — olduğu kimi"], ["Təhlükəsizlik", "TLS ilə transport", "FTP-də yoxdur (SFTP/FTPS ilə var)"]],
          note="SOC: data exfiltration həm email (böyük qoşmalar xarici ünvana), həm də fayl ötürmə (gecə böyük upload xarici FTP/bulud serverinə) kanalı ilə gedə bilər. DLP və proxy/firewall həcm anomaliyaları hər ikisini izləyir.", kind="soc"),
    ],
    [
        Q("q1", "5 GB-lıq faylı tərəfdaşa ötürmək üçün ən uyğun təhlükəsiz üsul hansıdır?", ["Email qoşması", "Açıq FTP", "SFTP və ya təsdiqlənmiş bulud paylaşımı", "TFTP"], 2, "Email limiti kiçikdir, FTP şifrəsizdir."),
        Q("q2", "Email qoşması niyə ölçücə böyüyür?", ["Şifrələnir", "Base64 kodlaşdırma ~33% artırır", "Sıxılır", "İkiqat göndərilir"], 1, "SMTP mətn protokoludur, binary base64 ilə kodlanır."),
    ],
    [PT("t8-f", "Eyni faylı iki üsulla ötür", "ok", [
        ("do", "PC1-də Text Editor ilə hesabat.txt yaradın."), ("cmd", "ftp> put hesabat.txt"),
        ("do", "13-cü modulun laboratoriyası varsa: Email-də Compose — PT email client-i adətən qoşmanı dəstəkləmir, mətni məktubun içinə yapışdırın."),
        ("look", "FTP-də fayl serverdə qovluqda qalır və hüququ olanlar yükləyə bilər; email isə yalnız alıcıya gedir."),
    ], "FTP — paylaşılan fayl anbarı, email — şəxsi mesajlaşma.")],
)

LAB8 = L(
    "lab8", "Laboratoriya 8: FTP Server, istifadəçilər, icazələr, upload və download",
    "1 Server-PT (FTP), 1 2960, 2 PC. Default cisco silinir; student (bütün hüquqlar) və guest (R+L) yaradılır. student faylı yükləyir, adını dəyişir, endirir, silir; guest-in put/delete-i rədd edilir; Simulation-da PASS açıq görünür.",
    [
        S("1–7. Cihazlar, kabellər və IP planı",
          "Copper Straight-Through: PC1 Fa0 → SW1 Fa0/1, PC2 Fa0 → Fa0/2, FTP-Server Fa0 → Fa0/3.",
          table=[["Cihaz", "IP", "Mask", "Gateway"], ["FTP-Server", "192.168.1.6", "255.255.255.0", "192.168.1.1"], ["PC1", "192.168.1.10", "255.255.255.0", "192.168.1.1"], ["PC2", "192.168.1.11", "255.255.255.0", "192.168.1.1"]]),
        S("8a–8b. Server və upload faylı",
          "FTP-Server → Services → FTP: Service On. Default cisco/cisco-nu siyahıda seçib Remove (və ya parolunu dəyişin).\n"
          "• student / Stud#2026 — Write, Read, Delete, Rename, List ✓ → Add.\n• guest / guest2026 — yalnız Read və List ✓ → Add.\n"
          "PC1 → Desktop → Text Editor → \"Salam FTP\" → File → Save → sampleFile.txt.",
          note="PT-də mövcud istifadəçinin icazəsini birbaşa redaktə etmək bəzi versiyalarda mümkün deyil — silib yenidən əlavə etmək ən etibarlı yoldur. Mesaj mətnləri və \"Permission denied\" cavabı versiyaya görə bir qədər fərqli ola bilər.", kind="pt"),
        S("8c. PC1 — tam sessiya (student)",
          "ftp 192.168.1.6 → TCP 21 control bağlantısı; student/Stud#2026 → USER/PASS (şəbəkədə şifrəsiz), 230 Logged in; dir → LIST; put → STOR, Transfer complete; rename → RNFR/RNTO (N hüququ); get → RETR; delete → DELE (D hüququ); quit → 221.",
          code="ping 192.168.1.6\nftp 192.168.1.6\nstudent\nStud#2026\ndir\nput sampleFile.txt\ndir\nrename sampleFile.txt hesabat.txt\nget hesabat.txt\ndelete hesabat.txt\nquit"),
        S("8d. PC2 — icazələrin yoxlanması (guest)",
          "dir və get işləməlidir (List, Read). put test.txt və delete uğursuz olmalıdır — Write və Delete icazəsi yoxdur. PC2-də test.txt əvvəlcədən Text Editor ilə yaradılmalıdır; sampleFile.txt silinibsə, PC1-dən yenidən yükləyin.",
          code="ftp 192.168.1.6\nguest\nguest2026\ndir\nget sampleFile.txt\nput test.txt          → rədd edilir\ndelete sampleFile.txt → rədd edilir\nquit"),
        S("9. Simulation və PDU",
          "Edit Filters → TCP, FTP. PC1-dən ftp 192.168.1.6 → TCP SYN (Dst Port 21) → FTP PDU-ları. PASS olan PDU-ya klikləyin → Layer 7-də parol açıq mətndə. Bu, FTP-nin niyə təhlükəli olduğunun ən yaxşı sübutudur.",
          table=[["Sıra", "Type", "Nə yoxlayırıq?"], ["1", "TCP (PC1 → Server)", "SYN, DEST PORT 21 — control"], ["2", "FTP (Server → PC1)", "Salamlama (220)"], ["3", "FTP (PC1) — USER", "İstifadəçi adı"],
                 ["4", "FTP (PC1) — PASS", "Parol açıq mətndə (PASS Stud#2026)"], ["5", "FTP (PC1) — STOR / put", "Upload əmri"], ["6", "FTP (Server) — cavab", "226 / Transfer complete"]]),
    ],
    [
        Q("q1", "guest ilə put test.txt niyə rədd edilir?", ["Fayl yoxdur", "Write icazəsi yoxdur", "Server sönüb", "Port 21 bağlıdır"], 1, "Ən az imtiyaz prinsipi işləyir."),
        Q("q2", "Simulation-da hansı PDU FTP-nin təhlükəli olduğunu ən aydın göstərir?", ["TCP SYN", "220 salamlama", "PASS əmri — parol açıq görünür", "QUIT"], 2, "Layer 7-də parol oxunur."),
        Q("q3", "rename əmri üçün hansı icazə lazımdır?", ["Read", "Rename (N)", "List", "Heç biri"], 1, "RNFR/RNTO — reName hüququ."),
    ],
    [PT("t8-lab", "Laboratoriya 8-i tam qur", "ok", [
        ("do", "FTP-Server, SW1, PC1, PC2; Straight-Through kabellər; IP planı."),
        ("do", "FTP On; cisco-nu silin; student (WRDNL) və guest (RL) yaradın."),
        ("do", "PC1-də Text Editor ilə sampleFile.txt yaradın."),
        ("cmd", "PC1: ftp 192.168.1.6 → student → dir, put, rename, get, delete, quit"),
        ("cmd", "PC2: ftp 192.168.1.6 → guest → dir, get, put (rədd), delete (rədd)"),
        ("sim", "Simulation (TCP, FTP) → PASS PDU-su → Layer 7."),
    ], "student bütün əməliyyatları edir; guest yalnız siyahılayır və endirir; Simulation-da USER/PASS açıq mətndə görünür.")],
)

TROUBLE = L(
    "troubleshooting", "Troubleshooting, Break/Fix və Incident",
    "Hansı əməliyyat işləyir, hansı işləmir — protokol əmri ilə adlandırın (LIST, RETR, STOR). 530 — autentifikasiya, 550 — icazə/fayl, timeout — şəbəkə/xidmət/firewall, dir donur — data kanalı.",
    [
        S("Problem 1: ftp 192.168.1.6 — bağlantı alınmır",
          "Simptom: \"Connection timed out\" və ya \"Connection refused\".\nSəbəblər: FTP Service Off; IP/subnet səhv; kabel/port down; (real) firewall 21-i bloklayır.\n"
          "Yoxlama: ping 192.168.1.6; Server → Services → FTP; Simulation-da SYN-ə RST (xidmət yoxdur) və ya cavabsız (firewall/əlaqə).\nTest: \"220\" salamlama və Username sorğusu."),
        S("Problem 2: Login olur, put alınmır",
          "Səbəblər: Write icazəsi yoxdur; fayl client-də yoxdur (ad/registr səhvi: SampleFile.txt ≠ sampleFile.txt); (real) disk dolu.\n"
          "Yoxlama: Server → FTP → istifadəçinin icazələri; ftp-dən çıxıb PC-də dir ilə yerli faylları yoxlayın.\nTest: put → \"Transfer complete\", dir faylı göstərir."),
        S("Problem 3: Ofisdən xarici FTP-yə login olur, siyahı gəlmir (real)",
          "Səbəblər: Active rejim + client NAT/firewall arxasında; və ya server passive portlarını açmayıb; FTPS-də firewall dinamik portu aça bilmir.\n"
          "Yoxlama: client rejimi (Passive?), server firewall qaydaları, Wireshark-da 227-dən sonra SYN-ə cavab gəlirmi.\nHəll: Passive + port aralığı; uzunmüddətli — SFTP."),
        S("Mini Break/Fix #8: \"Login olur, faylları görür, amma yükləyə bilmir\"",
          "Laboratoriya 8 qurulub, amma FTP istifadəçiləri \"miras\" siyahıdadır: student — Read ☑, List ☑, Write ☐, Delete ☐, Rename ☐; guest — Read ☑, List ☑.\n"
          "Simptom: PC1 → student login ✅; dir ✅; get ✅; put sampleFile.txt → xəta.\n"
          "Araşdırma: 1) Bağlantı və login işləyir → şəbəkə və autentifikasiya qaydasındadır. 2) Hansı əməliyyatlar işləyir, hansı işləmir? Onları LIST, RETR, STOR ilə adlandırın. 3) Server bu istifadəçiyə hansı icazələri verir? 4) Lazım olan minimum icazəni verin.",
          code="ftp 192.168.1.6\ndir\nget sampleFile.txt\nput sampleFile.txt\nquit",
          note="Bu tapşırığın cavabını modulun laboratoriyasında özünüz təyin edəcəksiniz.", kind="pt"),
        S("Emergency Incident #8: \"530 Login incorrect — istifadəçi səhvi, yoxsa hücum?\"",
          "SOC Tier 1, 02:14: SIEM xəbərdarlığı — FTP serverdə qısa vaxtda çoxlu uğursuz giriş. Gündüz istifadəçi ftpuser də daxil ola bilmədiyindən şikayət edib. Hər iki hadisəni ayırd etməlisiniz: fərqi mənbə IP, vaxt, cəhd sayı və istifadəçi adları müəyyən edir.",
          note="Auth logu və təsnifat sualları modulun laboratoriyasındadır.", kind="tip"),
    ],
    [
        Q("q1", "LIST ✅, RETR ✅, STOR ❌ — problem nədədir?", ["Şəbəkədə", "Yazma icazəsində", "DNS-də", "Data kanalında"], 1, "Yalnız yazma əməliyyatı rədd edilir."),
        Q("q2", "SYN-ə RST cavabı nəyi göstərir?", ["Firewall bloklayır", "Serverdə 21-də dinləyən xidmət yoxdur", "Parol səhvdir", "Fayl yoxdur"], 1, "RST — port bağlıdır, xidmət işləmir."),
        Q("q3", "Brute force araşdırmasında ən vacib sual hansıdır?", ["Neçə dəfə cəhd edilib", "Uğurlu giriş (230) olubmu", "Fayl ölçüsü", "Port nömrəsi"], 1, "Uğurlu giriş varsa, hesab ələ keçirilib. (V1 sualı.)"),
    ],
    [PT("t8-fix", "Break/Fix: Write icazəsi olmayan student", "ok", [
        ("do", "Laboratoriya 8-i qurun, student-ə yalnız Read və List verin."),
        ("cmd", "PC1: ftp 192.168.1.6 → student → dir, get sampleFile.txt, put sampleFile.txt"),
        ("look", "put rədd edilir; dir və get işləyir."),
        ("do", "Lazım olan minimum icazəni verin (silib yenidən əlavə etmək), yenidən qoşulun."),
        ("check", "put → Transfer complete; guest ilə put yenə rədd edilir — bu düzgündür."),
    ], "put sampleFile.txt uğurludur, dir-də fayl görünür.")],
)

SMB = L(
    "smb", "SMB: Windows fayl paylaşımı (\\\\server\\share)",
    "SMB (TCP 445) Windows şəbəkəsində fayl/printer paylaşımı və uzaq idarəetmənin əsasıdır. SMBv1 köhnə və təhlükəlidir; admin share-lər (C$, ADMIN$) lateral movement üçün, açıq paylaşımlar ransomware şifrələməsi üçün istifadə olunur.",
    [
        S("SMB nədir?",
          "SMB (Server Message Block) — Windows-da \\\\fs01\\finance kimi şəbəkə qovluqlarının (share) protokoludur. Port TCP 445 (köhnə NetBIOS üzərində 139). Linux-da Samba eyni protokolu işlədir.\n"
          "Versiyalar: SMBv1 (köhnə, EternalBlue/WannaCry 2017 — söndürülməlidir), SMB 2.x, SMB 3.x (şifrələmə və imzalama dəstəyi).\n"
          "Autentifikasiya: domen mühitində Kerberos, əks halda NTLM. SMB signing paketləri imzalayır — NTLM relay hücumlarına qarşı vacibdir.\n"
          "İcazələr iki qatdır: Share permissions və NTFS permissions — effektiv icazə ikisindən daha məhdud olanıdır.",
          "SMB ofisin ortaq arxiv otağıdır: hər şöbənin öz şkafı (share) var; şkafın qapısında bir kilid (share icazəsi), qovluqların özündə başqa kilid (NTFS icazəsi).",
          code="C:\\> net use Z: \\\\fs01\\finance /user:NETLAB\\aysel\nThe command completed successfully.\n\nC:\\> net share\nShare name   Resource          Remark\nC$           C:\\               Default share\nADMIN$       C:\\Windows        Remote Admin\nIPC$                           Remote IPC\nfinance      D:\\Shares\\Finance Maliyyə şöbəsi"),
        S("SMB və SOC",
          "• Ransomware: ələ keçirilmiş bir PC istifadəçinin yazma hüququ olan bütün şəbəkə paylaşımlarını şifrələyə bilər — fayl serverində qısa müddətdə minlərlə fayl adı dəyişir (.locked), bir neçə dəqiqədə gigabaytlarla yazma.\n"
          "• Lateral movement: admin hüquqlu oğurlanmış hesabla \\\\host\\ADMIN$ və C$-ə qoşulub fayl kopyalamaq və uzaqdan xidmət yaratmaq (PsExec tipli üsullar). Bir iş stansiyasından onlarla hosta 445 bağlantısı — qırmızı bayraq.\n"
          "• Exfiltration və kəşfiyyat: \"Everyone: Full Control\" paylaşımları, çoxlu paylaşımların siyahılanması.\n"
          "• SMB 445 heç vaxt internetə açılmamalıdır.\n"
          "Windows logları: 4624 (logon, LogonType 3 — şəbəkə), 5140 (share-ə giriş), 5145 (share-də fayla giriş yoxlaması, audit aktivdirsə), 7045 (yeni xidmət yaradıldı).",
          table=[["Normal", "Şübhəli"], ["İstifadəçi öz şöbəsinin share-inə gündə bir neçə dəfə", "Bir PC-dən 40 fərqli hosta 445 (lateral/scan)"],
                 ["İT admin jump server-dən ADMIN$-a", "Adi iş stansiyasından ADMIN$/C$-a, gecə"], ["Fayl dəyişiklikləri iş tempinə uyğun", "Dəqiqədə minlərlə rename → .locked, README_RESTORE.txt"],
                 ["SMB 3.x, signing aktiv", "SMBv1 trafiki; xaricə 445"]],
          note="SOC: ransomware şübhəsində ilk addım şifrələyən hostu şəbəkədən təcrid etməkdir (EDR containment və ya switch portu) — fayl serverini söndürmək deyil. Sonra hansı hesabla yazdığını (5145/4624) tapıb həmin hesabı bloklayın.", kind="soc"),
    ],
    [
        Q("q1", "SMB hansı portdan istifadə edir?", ["TCP 21", "TCP 445", "UDP 69", "TCP 3389"], 1, "SMB — TCP 445 (köhnə NetBIOS — 139)."),
        Q("q2", "Hansı SMB versiyası söndürülməlidir?", ["SMB 3.1.1", "SMB 2.1", "SMBv1", "Heç biri"], 2, "SMBv1 köhnədir və EternalBlue kimi kritik zəifliklərlə tanınır."),
        Q("q3", "Adi iş stansiyasından gecə 30 hosta \\\\host\\ADMIN$ bağlantısı nəyi göstərə bilər?", ["Yedəkləmə", "Lateral movement", "Printer problemi", "DNS"], 1, "Admin share-lərdən kütləvi istifadə yanal hərəkət əlamətidir."),
        Q("q4", "Fayl serverində dəqiqədə minlərlə fayl .locked uzantısına dəyişir. İlk addım?", ["Fayl serverini söndürmək", "Yazan hostu təcrid etmək və hesabı bloklamaq", "Faylları silmək", "Gözləmək"], 1, "Mənbəni dayandırmaq — şifrələmə davam etməsin."),
    ],
)

SOCVIEW = L(
    "soc-view", "SOC baxışı: açıq mətn FTP, brute force, exfiltration və web shell",
    "FTP SOC üçün iki risk daşıyır: açıq mətnli etimadnamələr və məlumatın çıxarılması / zərərli faylın yüklənməsi. Əsas mənbələr: FTP auth və transfer logları (xferlog), firewall/NetFlow, IDS.",
    [
        S("Plain-text FTP",
          "USER, PASS və faylların məzmunu şifrəsiz gedir. Trafiki görə bilən istənilən şəxs (paylaşılan Wi-Fi, MITM, güzgü portu) parolu oxuya bilər.\n"
          "Əlamətlər: TCP 21 trafiki (xüsusən internet sərhədindən); IDS \"FTP login in cleartext\"; qeyri-adi IP-lərdən uğurlu login.\n"
          "Müdafiə: SFTP/FTPS, FTP-ni internetdən bağlamaq, VPN, unikal güclü parollar, ən az imtiyaz.\n"
          "IR: FTP ilə istifadə olunan hesabların parollarını dərhal dəyişmək (açıq getdikləri üçün ələ keçirilmiş sayılır); həmin parolların digər sistemlərdə istifadəsini yoxlamaq; həssas faylları kimlərin endirdiyini araşdırmaq; şifrəli protokola keçid."),
        S("İcazəsiz giriş: brute force, default credentials, anonymous",
          "Hücumçu internetdə açıq 21 portlarını skan edir; anonymous, default istifadəçiləri və populyar parolları yoxlayır. Uğurlu girişdən sonra: həssas faylları endirmək, veb qovluğa web shell yükləmək (.php/.aspx), serveri qanunsuz paylaşım üçün istifadə etmək.\n"
          "Əlamətlər: bir IP-dən qısa müddətdə çoxlu 530; silsilədən sonra 230; qeyri-adi vaxtda böyük RETR; gözlənilməz fayl adları (.php, .exe) STOR.\n"
          "Müdafiə: default hesabları silmək, anonymous Off, fail2ban tipli bloklama, IP allowlist, chroot, FTP kökü veb qovluğu ilə eyni olmamalı.\n"
          "IR: IP-ləri bloklamaq → uğurlu login varsa hesabı söndürmək, parol dəyişmək → xferlog-dan endirilən/yüklənən faylları siyahılamaq, yüklənmiş faylları karantinə alıb hash-lərini yoxlamaq → sızma varsa həssaslığı qiymətləndirmək.",
          "Qapının kilidini yüz dəfə müxtəlif açarla yoxlayan adam.",
          "Gecə 02:00-da 203.0.113.66-dan 48 uğursuz giriş, sonra bir uğurlu giriş."),
        S("SOC-da FTP logları",
          "SOC analitikinin ilk yoxlaması: 1) 550 xətaları daxili, tanış istifadəçidən və iş saatındadırsa → icazə konfiqurasiyası. 2) Xarici IP, qeyri-iş saatı, şübhəli fayl adları → insident. 3) Uğurlu login olubsa: hansı fayllar endirilib/yüklənib, ölçüləri, hash-ləri. 4) Hesab: parol açıq mətndə getdiyi üçün ələ keçirilmiş sayılmalıdır.",
          table=[["", "Normal", "Şübhəli və ya xətalı"], ["Login", "Tanış istifadəçilər, daxili IP-lər", "Çoxlu 530, anonymous cəhdləri, xarici IP-lər"],
                 ["Transfer həcmi", "Gündəlik iş üçün kiçik/orta", "Qeyri-iş saatında böyük həcmli RETR (exfiltration)"], ["Fayl tipləri", "Sənədlər, hesabatlar", ".php, .aspx, .exe, .ps1 upload (web shell, zərərli proqram)"],
                 ["İcazə xətaları", "Ara-sıra (konfiqurasiya)", "Çoxlu 550 müxtəlif qovluqlara — icazə sərhədlərinin yoxlanması"], ["Protokol", "SFTP (22)", "Şifrəsiz FTP (21), xüsusən internetə açıq"]],
          code="Thu Dec 10 10:21:05 2026 [pid 812] [student] OK LOGIN: Client \"192.168.1.10\"\nThu Dec 10 10:21:19 2026 [pid 812] [student] FAIL UPLOAD: Client \"192.168.1.10\", \"/sampleFile.txt\", 550 Permission denied\n"
               "Thu Dec 10 02:03:11 2026 [pid 990] [guest] OK LOGIN: Client \"203.0.113.90\"\nThu Dec 10 02:03:40 2026 [pid 990] [guest] FAIL UPLOAD: Client \"203.0.113.90\", \"/shell.php\", 550 Permission denied\n"
               "Thu Dec 10 02:04:02 2026 [pid 990] [guest] OK DOWNLOAD: Client \"203.0.113.90\", \"/hr/salaries_2026.xlsx\", 2450112 bytes\n[IDS] 2026-12-10 02:03:11 POLICY FTP cleartext login user=guest src=203.0.113.90 dst=192.168.1.6:21",
          note="Nümunə log tədris üçün hazırlanıb. \"Permission denied\" həm normal işin, həm də hücumun izi ola bilər — fərqi kim, haradan, nə vaxt və hansı faylı sualları müəyyən edir.", kind="soc"),
    ],
    [
        Q("q1", "Gecə xarici IP-dən guest login, /shell.php upload cəhdi (550) və /hr/salaries_2026.xlsx download. Təsnifat?", ["Konfiqurasiya səhvi", "İnsident: web shell cəhdi və həssas faylın sızması", "Normal", "Yedəkləmə"], 1,
          "Upload rədd edilsə də, həssas fayl endirilib."),
        Q("q2", "FTP ilə istifadə olunan hesabın parolu niyə ələ keçirilmiş sayılmalıdır?", ["FTP parolu saxlamır", "Parol şəbəkədə açıq mətnlə gedib", "Server köhnədir", "Hash zəifdir"], 1, "Trafiki görən hər kəs oxuya bilərdi."),
        Q("q3", "Bir IP-dən 1 dəqiqədə 23 fərqli istifadəçi adı ilə 412 cəhd — bu nədir?", ["İstifadəçi səhvi", "Avtomatlaşdırılmış brute force / istifadəçi adı təxmini", "Normal yük", "DNS problemi"], 1, "Sürət və adların müxtəlifliyi alət əlamətidir."),
    ],
)

LESSONS = (BASICS, MODES, COMMANDS, PERMS, SECURE, VS_MAIL, LAB8, TROUBLE, SMB, SOCVIEW)

FAQ = (
    ("Niyə FTP-də iki bağlantı var? Bir bağlantı kifayət etməzdimi?", "Dizayn 1970-lərə aiddir: əmrlər və məlumat ayrıldıqda client fayl ötürülərkən də əmr göndərə bilir (məs. ABOR — dayandır). Amma bu, firewall/NAT üçün böyük çətinlik yaradır. SFTP bütün işi bir SSH bağlantısında görür."),
    ("FTP-yə qoşula bilirəm, login olur, amma dir və ya get donub qalır. Niyə?", "Klassik data connection problemi: control (21) açıqdır, data portu firewall/NAT-da bloklanır. Həll — passive rejim + serverdə port aralığını açmaq."),
    ("SFTP ilə FTPS eyni şeydirmi?", "Xeyr. FTPS — FTP-nin TLS ilə şifrələnmiş variantıdır (21/990, iki bağlantı). SFTP — tamamilə fərqli protokol, SSH-ın alt sistemidir (port 22, bir bağlantı)."),
    ("binary və ascii rejimlərinin fərqi nədir?", "ASCII-də sətir sonu simvolları çevrilir — mətn faylları üçün. Binary-də fayl bayt-bayt ötürülür. Şəkil, ZIP, exe ASCII-də ötürülsə zədələnir."),
    ("Router konfiqurasiyasını serverə necə ehtiyat nüsxə edirəm?", "Cisco-da copy running-config ftp: (ip ftp username / ip ftp password əvvəlcədən) və ya sadə variant copy running-config tftp: (autentifikasiyasız — yalnız idarəetmə şəbəkəsində). PT-də TFTP server xidməti də var."),
    ("Anonymous FTP təhlükəlidirmi?", "Yalnız oxuma və ictimai fayllar üçündürsə — məhdud risk. Anonim yazma icazəsi server-i qanunsuz paylaşım nöqtəsinə çevirə bilər; daxili faylların təsadüfən açıq qalması məlumat sızmasıdır. Müasir praktikada HTTPS ilə ictimai yükləmə tövsiyə olunur."),
    ("Şəbəkə qovluğu (\\\\server\\share) ilə FTP arasında fərq nədir?", "SMB (445) Windows-da qovluğu sanki yerli disk kimi açır, fayl kilidləmə, icazələr (share + NTFS) və domen autentifikasiyası (Kerberos/NTLM) ilə. FTP isə ayrıca client ilə fayl köçürmə protokoludur. Daxili şəbəkədə adətən SMB, xarici tərəfdaşlarla SFTP istifadə olunur."),
    ("Ən çox edilən səhvlər hansılardır?", "FTP Service-i On etməmək; istifadəçi adı/parolda registr səhvi; Write icazəsi vermədən put gözləmək; fayl adının registri; default cisco hesabını saxlamaq; FTP-ni təhlükəsiz hesab etmək; SFTP ilə FTPS-i qarışdırmaq."),
)

CAPTURE = (
    P(1, "0.000", "192.168.20.21", "192.168.10.25", "FTP", 86, "Response: 220 (vsFTPd 3.0.5)", ("TCP", ("Source port: 21", "Destination port: 50740")), ("FTP", ("Response code: 220",))),
    P(2, "1.204", "192.168.10.25", "192.168.20.21", "FTP", 77, "Request: USER aysel", ("TCP", ("Source port: 50740", "Destination port: 21")), ("FTP", ("Request command: USER", "Request arg: aysel"))),
    P(3, "1.205", "192.168.20.21", "192.168.10.25", "FTP", 100, "Response: 331 Please specify the password.", ("FTP", ("Response code: 331",))),
    P(4, "3.870", "192.168.10.25", "192.168.20.21", "FTP", 82, "Request: PASS Lab-Only-2026", ("FTP", ("Request command: PASS", "Request arg: Lab-Only-2026"))),
    P(5, "3.902", "192.168.20.21", "192.168.10.25", "FTP", 89, "Response: 230 Login successful.", ("FTP", ("Response code: 230",))),
    P(6, "4.500", "192.168.10.25", "192.168.20.21", "FTP", 60, "Request: PASV", ("FTP", ("Request command: PASV",))),
    P(7, "4.502", "192.168.20.21", "192.168.10.25", "FTP", 104, "Response: 227 Entering Passive Mode (192,168,20,21,195,80)",
      ("FTP", ("Response code: 227", "Passive IP address: 192.168.20.21", "Passive port: 50000"))),
    P(8, "5.110", "192.168.10.25", "192.168.20.21", "FTP", 80, "Request: STOR report.txt", ("FTP", ("Request command: STOR", "Request arg: report.txt"))),
    P(9, "5.113", "192.168.10.25", "192.168.20.21", "FTP-DATA", 1514, "FTP Data: 1460 bytes (PASV) (STOR report.txt)",
      ("TCP", ("Source port: 50744", "Destination port: 50000")), ("FTP-DATA", ("Setup: PASV", "Command: STOR report.txt", "Data: Rüblük hesabat — yalnız lab"))),
    P(10, "5.130", "192.168.20.21", "192.168.10.25", "FTP", 90, "Response: 226 Transfer complete.", ("FTP", ("Response code: 226",))),
    P(11, "60.004", "192.168.10.44", "192.168.30.10", "SMB2", 306, "Negotiate Protocol Request",
      ("TCP", ("Source port: 51210", "Destination port: 445")), ("SMB2", ("Command: Negotiate Protocol (0)", "Dialects: 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1"))),
    P(12, "60.010", "192.168.10.44", "192.168.30.10", "SMB2", 420, "Session Setup Request, NTLMSSP_AUTH, User: NETLAB\\aysel",
      ("TCP", ("Source port: 51210", "Destination port: 445")), ("SMB2", ("Command: Session Setup (1)", "NTLMSSP: NTLMSSP_AUTH", "Domain: NETLAB", "User: aysel"))),
    P(13, "60.020", "192.168.10.44", "192.168.30.10", "SMB2", 180, "Tree Connect Request Tree: \\\\fs01\\finance",
      ("SMB2", ("Command: Tree Connect (3)", "Tree: \\\\fs01\\finance"))),
    P(14, "60.400", "192.168.10.44", "192.168.30.10", "SMB2", 240, "Create Request File: budget-2027.xlsx", ("SMB2", ("Command: Create (5)", "Filename: budget-2027.xlsx"))),
    P(15, "60.402", "192.168.10.44", "192.168.30.10", "SMB2", 252, "SetInfo Request FILE_INFO/SMB2_FILE_RENAME_INFO NewName: budget-2027.xlsx.locked",
      ("SMB2", ("Command: SetInfo (17)", "InfoLevel: SMB2_FILE_RENAME_INFO", "NewName: budget-2027.xlsx.locked", "(eyni sessiyada 60–75 s arası 3 412 oxşar rename)"))),
)

LAB = (
    T("f1", "capture", "Capture-da FTP-yə hansı istifadəçi adı ilə daxil olunur?", "Paket 2: USER aysel.", accept=("aysel",), hint="Filtr: ftp"),
    T("f2", "capture", "Bu capture-da hansı məlumat açıq görünür?", "FTP şifrələnmir: USER və PASS əmrləri açıq mətnlə görünür. Ona görə SFTP/FTPS istifadə olunmalıdır.",
      options=("Heç nə, hamısı şifrəlidir", "İstifadəçi adı və parol", "Yalnız IP ünvanları", "Yalnız fayl ölçüsü"), correct=1),
    T("f3", "capture", "Paket 7-dəki PASV cavabına görə data bağlantısı serverin hansı portuna açılır?", "227 (192,168,20,21,195,80) → 195×256 + 80 = 50000. Paket 9 da məhz bu porta gedir.", accept=("50000",), hint="Paket 7 → FTP"),
    T("f4", "capture", "Hansı əmr faylı serverə yükləyir və fayl adı nədir?", "Paket 8: STOR report.txt — upload. RETR olsaydı, download olardı.",
      options=("RETR report.txt — download", "STOR report.txt — upload", "LIST — siyahı", "DELE report.txt — silmə"), correct=1, hint="Paket 8"),
    T("f5", "capture", "SMB sessiyasında (paket 12) hansı domen istifadəçisi autentifikasiya olur?", "NTLMSSP_AUTH: Domain NETLAB, User aysel.", accept=("netlab\\aysel", "aysel"), hint="Filtr: smb2"),
    T("f6", "capture", "Paket 13–15: 192.168.10.44 hansı paylaşımda nə edir?", "\\\\fs01\\finance-də faylları .locked uzantısına rename edir — 15 saniyədə 3 412 dəfə: ransomware şifrələməsi əlaməti.",
      options=("Faylları oxuyur — normal iş", "\\\\fs01\\finance-də faylları kütləvi .locked-a rename edir — ransomware əlaməti", "Printerə çap edir", "Yedəkləmə edir"), correct=1, hint="Paket 15 → SMB2"),
    T("f7", "terminal", "nmap 192.168.20.21 — ftp serverində şifrəli fayl ötürmə üçün hansı port açıqdır?", "Açıq portlar 21 (FTP) və 22 (SSH/SFTP). Şifrəli ötürmə — 22 (SFTP); 21-i bağlamaq tövsiyə olunur.",
      accept=("22",), hint="Terminal: nmap 192.168.20.21 (yalnız lab şəbəkəsi)"),
    T("f8", "evidence", "\"FTP-yə gecə yarısı çoxlu uğursuz giriş.\" Hücum hansı IP-dən gəlir?", "Bütün cəhdlər 203.0.113.66-dan gəlir.", accept=("203.0.113.66",),
      evidence="vsftpd.log\n02:13:01 FAIL LOGIN: Client \"203.0.113.66\", user \"admin\"\n02:13:02 FAIL LOGIN: Client \"203.0.113.66\", user \"admin\"\n...  (46 oxşar sətir, user: admin, ftp, aysel)\n"
               "02:15:40 FAIL LOGIN: Client \"203.0.113.66\", user \"aysel\"\n02:15:44 OK LOGIN: Client \"203.0.113.66\", user \"aysel\"\n02:15:52 OK DOWNLOAD: Client \"203.0.113.66\", \"/finance/budget-2027.xlsx\""),
    T("f9", "evidence", "Eyni loga görə nəticə hansıdır?", "48 uğursuz cəhddən sonra OK LOGIN və fayl yükləməsi: true positive, eskalasiya. Parol dəyişdirilir, IP bloklanır, faylın həssaslığı qiymətləndirilir.",
      options=("Hücum uğursuz olub, heç nə etmək lazım deyil", "Hücum uğurlu olub: aysel hesabı ələ keçirilib və fayl yüklənib — incident", "Bu, normal istifadəçi fəaliyyətidir", "Yalnız IP-ni bloklamaq kifayətdir"), correct=1,
      evidence="vsftpd.log (eyni)\n02:13–02:15 203.0.113.66 — 48 FAIL LOGIN (admin, ftp, aysel)\n02:15:44 OK LOGIN user \"aysel\"\n02:15:52 OK DOWNLOAD \"/finance/budget-2027.xlsx\""),
    T("f10", "evidence", "Break/Fix #8: student-ə upload üçün hansı icazə verilməlidir? (ingiliscə)", "LIST ✅, RETR ✅, STOR ❌ → yazma icazəsi; server siyahısında Write ☐. put → STOR Write tələb edir.",
      accept=("write", "w"),
      evidence="FTP-Server → Services → FTP\nUsername  Password   Write Read Delete Rename List\nstudent   Stud#2026   ☐    ☑    ☐      ☐     ☑\nguest     guest2026   ☐    ☑    ☐      ☐     ☑\n\n"
               "PC1: ftp> dir → OK;  ftp> get sampleFile.txt → OK;  ftp> put sampleFile.txt → Error: Permission denied"),
    T("f11", "evidence", "Incident #8: gecəki hadisə üçün hansı IP bloklanmalıdır?", "Gündüzkü — daxili IP, 2 səhv + uğur, iş saatı: istifadəçi səhvi. Gecəki — xarici IP, 1 dəqiqədə 412 cəhd, 23 fərqli ad: brute force. Uğurlu giriş yoxdur.",
      accept=("198.51.100.77",),
      evidence="10-Dec 11:20:03 192.168.1.10 USER ftpuser -> 331 ; PASS ****** -> 530 Login incorrect\n10-Dec 11:20:31 192.168.1.10 USER ftpuser -> 331 ; PASS ****** -> 530 Login incorrect\n"
               "10-Dec 11:22:10 192.168.1.10 USER ftpuser -> 331 ; PASS ****** -> 230 Logged in\n11-Dec 02:13:01 198.51.100.77 USER admin -> 530 Login incorrect\n11-Dec 02:13:02 198.51.100.77 USER root  -> 530 Login incorrect\n"
               "11-Dec 02:13:03 198.51.100.77 USER ftp   -> 530 Login incorrect\n... (02:13–02:14 arası 1 IP-dən 412 cəhd, 23 fərqli istifadəçi adı)"),
    T("f12", "evidence", "Bu xferlog sətirlərindən hansı web shell cəhdidir?", "guest-in xarici IP-dən /shell.php yükləməyə cəhdi — web shell; 550 ilə rədd edilib, amma ardınca HR faylı endirilib.",
      options=("student /sampleFile.txt FAIL UPLOAD 550", "guest /shell.php FAIL UPLOAD 550 (203.0.113.90, 02:03)", "guest OK LOGIN", "student OK LOGIN"), correct=1,
      evidence="10:21:05 [student] OK LOGIN: Client \"192.168.1.10\"\n10:21:19 [student] FAIL UPLOAD: Client \"192.168.1.10\", \"/sampleFile.txt\", 550 Permission denied\n"
               "02:03:11 [guest] OK LOGIN: Client \"203.0.113.90\"\n02:03:40 [guest] FAIL UPLOAD: Client \"203.0.113.90\", \"/shell.php\", 550 Permission denied\n02:04:02 [guest] OK DOWNLOAD: Client \"203.0.113.90\", \"/hr/salaries_2026.xlsx\", 2450112 bytes"),
    T("f13", "evidence", "Windows Security logu: 4624 + 5140 hadisələrinə görə hansı host lateral movement edir?", "10.20.5.44 (PC-FIN-12) bir hesabla 3 dəqiqədə 6 fərqli serverin ADMIN$ paylaşımına qoşulub, ardınca 7045 (yeni xidmət) — lateral movement.",
      accept=("10.20.5.44", "pc-fin-12"),
      evidence="02:41:10 4624 LogonType=3 Account=NETLAB\\svc-backup Source=10.20.5.44 → FS01\n02:41:11 5140 Share=\\\\*\\ADMIN$ Account=svc-backup Source=10.20.5.44 → FS01\n"
               "02:41:40 5140 Share=\\\\*\\ADMIN$ Source=10.20.5.44 → APP02\n02:42:05 5140 Share=\\\\*\\ADMIN$ Source=10.20.5.44 → DB01\n(02:42–02:44: HR01, PRINT01, WEB03 — eyni)\n"
               "02:44:12 7045 Service=\"updsvc\" ImagePath=C:\\Windows\\updsvc.exe → DB01\n09:10:02 5140 Share=\\\\*\\finance Account=NETLAB\\aysel Source=10.20.5.31 → FS01\n\nAsset: 10.20.5.44 = PC-FIN-12 (iş stansiyası); 10.20.1.15 = JUMP01 (İT admin)"),
)

SOC = Soc(
    "Fayl serverində şifrələnən fayllar",
    "09:05-də helpdesk-ə maliyyə şöbəsindən zəng: \"Z: diskindəki faylların adı dəyişib, açılmır, hər qovluqda README_RESTORE.txt var\". Fayl serveri FS01, paylaşım \\\\fs01\\finance. "
    "SMB, Windows və EDR sübutlarına baxın: şifrələməni hansı host və hesab edir, necə başlayıb və ilk addımlar nədir?",
    (
        ("FS01 — fayl audit (5145) xülasəsi (sintetik)",
         "08:52:10–09:06:40  Account=NETLAB\\r.aliyev  Source=10.20.5.12  Share=\\\\*\\finance  WRITE+RENAME  8 911 fayl → *.locked\n"
         "08:53:02  Create  \\\\fs01\\finance\\README_RESTORE.txt  (hər qovluqda)\n09:00:00–09:06  Account=NETLAB\\aysel  Source=10.20.5.31  READ 14 fayl (normal iş)"),
        ("NetFlow (sintetik)",
         "08:50–09:07  10.20.5.12 → 192.168.30.10:445  14.2 GB yazma\n08:51:30  10.20.5.12 → 10.20.0.0/16:445  87 hosta SYN (scan)\n08:31:12  10.20.5.12 → 198.51.100.200:443  1.1 MB (ilk bağlantı)"),
        ("EDR — PC-FIN-12 (10.20.5.12) (sintetik)",
         "08:29:40 OUTLOOK.EXE → Faktura_KS-118.zip açıldı\n08:30:05 explorer.exe → Faktura_KS-118.js (wscript.exe)\n08:31:12 wscript.exe → powershell.exe -enc ... → 198.51.100.200:443\n"
         "08:50:58 svch0st.exe (C:\\Users\\r.aliyev\\AppData\\Local\\Temp) — fayl şifrələmə davranışı aşkarlandı (alert: detect-only)"),
        ("Asset (sintetik)", "10.20.5.12 = PC-FIN-12, istifadəçi r.aliyev (maliyyə)\n192.168.30.10 = FS01 (fayl serveri), son yedək: 13-Dec 23:00, offline nüsxə mövcuddur"),
    ),
    (
        T("q1", "evidence", "Şifrələməni hansı host edir?", "Bütün WRITE+RENAME 10.20.5.12-dən (PC-FIN-12) gəlir — 14.2 GB yazma 445-ə.", accept=("10.20.5.12", "pc-fin-12")),
        T("q2", "evidence", "Hansı hesabın adı ilə?", "5145: Account=NETLAB\\r.aliyev — istifadəçinin öz hüquqları ilə paylaşıma yazılır.", accept=("r.aliyev", "netlab\\r.aliyev")),
        T("q3", "evidence", "İlkin giriş vektoru nədir?", "EDR: Outlook-da Faktura_KS-118.zip → .js (wscript) → PowerShell → C2 (198.51.100.200) → svch0st.exe şifrələmə.",
          options=("RDP brute force", "Phishing məktubundakı ZIP içində JS faylı → PowerShell → zərərli yükləmə", "USB flash", "SMBv1 exploit"), correct=1),
        T("q4", "evidence", "Ən birinci (təcili) addım hansıdır?", "Şifrələyən mənbəni dayandırmaq: PC-FIN-12-ni şəbəkədən təcrid etmək (EDR containment/switch port) — fayl serverini söndürmək deyil.",
          options=("FS01-i söndürmək", "PC-FIN-12-ni dərhal şəbəkədən təcrid etmək və r.aliyev hesabını bloklamaq", "README faylını oxuyub ödəniş etmək", "Bütün istifadəçilərə email yazmaq"), correct=1),
        T("q5", "evidence", "Sonrakı düzgün addımlar?", "Təcrid və hesab bloku; C2 IP bloku; scan edilən 87 hostu yoxlamaq; eyni məktubu digər qutulardan silmək; offline yedəkdən bərpa planı; EDR-i block rejiminə; eskalasiya.",
          options=("Yalnız faylları yedəkdən bərpa etmək", "198.51.100.200-ü bloklamaq; 87 hosta 445 scan-ını və digər hostlarda svch0st.exe-ni axtarmaq; eyni phishing məktubunu bütün qutulardan silmək; sübutları (yaddaş, disk) qorumaq; offline yedəkdən (13-Dec 23:00) bərpa planlamaq; EDR siyasətini block-a keçirmək; IR komandası və rəhbərliyə eskalasiya",
                   "Fidyə ödəmək", "Antivirus skan edib işi bağlamaq"), correct=1),
    ),
    "Zaman xəttini (məktub → icra → C2 → scan → şifrələmə), şifrələyən host və hesabı, sübutları necə əlaqələndirdiyinizi, təsiri və 4–5 ilk addımı yazın.",
    "08:29 r.aliyev (PC-FIN-12, 10.20.5.12) Outlook-da Faktura_KS-118.zip qoşmasını açdı; 08:30 içindəki .js wscript ilə icra olundu, 08:31 PowerShell 198.51.100.200:443-ə qoşuldu (C2/yükləmə). 08:51 host 87 hosta 445 scan etdi, 08:51–09:06 svch0st.exe r.aliyev-in hüquqları ilə \\\\fs01\\finance-də 8 911 faylı .locked-a çevirdi (14.2 GB SMB yazma) və hər qovluğa README_RESTORE.txt qoydu. "
    "aysel-in 09:00 fəaliyyəti yalnız oxumadır — normal iş. EDR davranışı aşkarladı, amma detect-only rejimində olduğu üçün dayandırmadı.\n"
    "Təsir: maliyyə paylaşımı şifrələnib; scan digər hostlara yayılma cəhdini göstərir; C2 bağlantısı məlumat çıxarılması ehtimalını da açıq saxlayır.\n"
    "Addımlar: 1) PC-FIN-12-ni dərhal təcrid etmək, r.aliyev hesabını bloklamaq və sessiyalarını ləğv etmək; 2) 198.51.100.200-ü firewall/proxy-də bloklamaq, IOC-ləri (hash, fayl adları, domen) SIEM/EDR-də bütün hostlarda axtarmaq, 87 scan olunan hostu yoxlamaq; "
    "3) eyni phishing məktubunu bütün qutulardan silmək; 4) yaddaş və disk sübutlarını qorumaq, fidyə ödəmədən offline yedəkdən (13-Dec 23:00) bərpa planlamaq; 5) EDR-i block rejiminə keçirmək, maliyyə paylaşımlarında yazma hüquqlarını yenidən nəzərdən keçirmək, IR komandası, rəhbərlik və hüquq şöbəsinə eskalasiya.",
    ("Şifrələyən: PC-FIN-12 (10.20.5.12), hesab r.aliyev", "Vektor: phishing ZIP → JS → PowerShell → C2", "Birinci addım: hostu təcrid et, hesabı blokla", "C2 blok, IOC axtarışı, offline yedəkdən bərpa, EDR block, eskalasiya"),
)

MODULE = TrackModule(
    key="ftp", num=14, category="services", title="File Transfer & SMB", title_az="Fayl ötürmə və SMB", icon="📁",
    summary="FTP control/data bağlantıları, active və passive, client və protokol əmrləri, R/W/D/N/L icazələri, FTP/FTPS/SFTP/TFTP, FTP və email, Laboratoriya 8, troubleshooting və break/fix, "
            "SMB paylaşımları, admin share-lər, ransomware və lateral movement, açıq mətn FTP, brute force, web shell və SOC-da fayl ötürmə logları.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=CAPTURE,
    real_tools=(("Wireshark", "ftp  |  ftp-data", "FTP əmrləri və data kanalı — yalnız öz labınızda"), ("Wireshark", "ftp.response.code == 530", "Uğursuz girişlər"),
                ("Wireshark", "smb2", "SMB2 sessiyaları, paylaşımlar və fayl əməliyyatları"), ("Windows CMD", "net use  |  net share", "Qoşulmuş və paylaşılan qovluqlar"),
                ("Nmap", "nmap -p 21,22,445 192.168.56.10", "Öz lab VM-inizdə FTP/SSH/SMB portları (yalnız icazəli hostlar)")),
    soc=SOC, platform=(("Ssenari SCN-01 — Brute Force", "/learning/scenarios/SCN-01"), ("Ssenari SCN-08 — Unusual Data Transfer", "/learning/scenarios/SCN-08")),
)

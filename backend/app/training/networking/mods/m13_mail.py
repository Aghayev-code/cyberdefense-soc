"""Module 13: E-mail (artifact topic 7: address parts and MUA/MSA/MTA/MDA, SMTP, POP3 vs IMAP, webmail vs messengers, mail flow and MX,
spam/phishing and SPF/DKIM/DMARC, lab 7, real life, FAQ, phishing, spoofing and account takeover, troubleshooting, "see it yourself",
break/fix, SOC view, incident and quiz; plus the v1 mail module, its tasks and SMTP packets, and new material on header analysis,
safe handling of URLs and attachments, and BEC). All names, addresses, passwords and logs are synthetic lab values."""
from __future__ import annotations

from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.model import P
from app.training.networking.track import Soc, TrackModule

BASICS = L(
    "basics", "Mail server nədir: ünvan və əsas terminlər",
    "Mail server məktubları qəbul edir, saxlayır və başqa serverlərə ötürür. Göndərmə — SMTP, oxuma — POP3/IMAP. ali@netlab.local → mailbox + @ + domen; domenin poçtu hansı serverə gedir — MX qeydi deyir.",
    [
        S("Bu nədir və nə üçün yaradılıb?",
          "Mail Server — elektron məktubları qəbul edən, saxlayan və başqa serverlərə ötürən xidmətdir. Bir neçə protokolla işləyir: göndərmə üçün SMTP, oxumaq üçün POP3 və ya IMAP.\n"
          "Nə üçün? Alıcı onlayn olmasa belə məktubun çatdırılması üçün: məktub serverdə gözləyir, alıcı istədiyi vaxt götürür (asinxron ünsiyyət).\n"
          "Hansı problemi həll edir? Müxtəlif təşkilatların (gmail.com, uni.edu.az) istifadəçiləri arasında standart, universal yazışma; DNS-dəki MX qeydi vasitəsilə \"bu domenin poçtu hansı serverə gedir?\" sualını həll edir.\n"
          "Olmasaydı? Hər iki tərəf eyni vaxtda onlayn olmalı, hər şirkət öz qapalı mesaj sistemini işlətməli olardı; rəsmi yazışma (müqavilə, bildiriş) çətinləşərdi.",
          "Mail sistemi poçt şöbəsidir: SMTP — məktubu qutuya atmaq və şöbələr arasında maşınla daşımaq (yalnız göndərmə və ötürmə). MX qeydi — \"bu ünvanın məktubları hansı şöbəyə gedir?\" cədvəli. POP3 — şöbədən məktubları götürüb evə aparmaq. IMAP — məktublar şöbədəki şəxsi seyfdə qalır, istənilən filialdan baxırsınız.",
          "Telefonda və noutbukda eyni qovluqları görürsünüzsə, IMAP işləyir."),
        S("E-poçt ünvanı və terminlər",
          "ali@netlab.local → ali — mailbox (istifadəçi adı), @ — ayırıcı, netlab.local — domen (MX qeydi bu domen üçün axtarılır).",
          table=[["Termin", "İzah"], ["MUA (Mail User Agent)", "Email client: Outlook, Thunderbird, Gmail tətbiqi, PT-də PC → Desktop → Email"],
                 ["MSA (Mail Submission Agent)", "Client-dən məktubu qəbul edən hissə (port 587, autentifikasiya ilə)"],
                 ["MTA (Mail Transfer Agent)", "Məktubu serverdən serverə ötürən hissə (Postfix, Exchange; port 25)"],
                 ["MDA (Mail Delivery Agent)", "Məktubu istifadəçinin mailbox-una yerləşdirən hissə"], ["Mailbox", "Serverdə istifadəçinin məktublarının saxlandığı yer"],
                 ["Envelope (zərf)", "SMTP MAIL FROM / RCPT TO — real göndərmə/çatdırma ünvanları"],
                 ["Header (başlıq)", "Məktubun içindəki From:, To:, Subject:, Date:, Received: sətirləri — istifadəçinin gördüyü; From: asanlıqla saxtalaşdırılır!"]],
          note="Digər modullarla əlaqə: mail sistemi DNS-ə (10-cu modul — MX, A, TXT/SPF) möhkəm bağlıdır; client server ünvanını DNS ilə tapır, serverlər bir-birinin MX-ini DNS-də axtarır. Trafik TCP üzərindədir (8-ci modul), şəbəkələr arası router-lə (7-ci modul) gedir.", kind="tip"),
    ],
    [
        Q("q1", "Domenin mail serverini hansı DNS qeydi göstərir?", ["A", "MX", "PTR", "CNAME"], 1, "MX (Mail Exchanger). (V1 sualı.)"),
        Q("q2", "Məktubu serverdən serverə ötürən komponent hansıdır?", ["MUA", "MTA", "MDA", "DNS"], 1, "MTA (Postfix, Exchange) SMTP 25 ilə ötürür."),
        Q("q3", "Envelope (MAIL FROM) ilə header (From:) arasında fərq nədir?", ["Eynidir", "Envelope SMTP-nin real göndərmə ünvanıdır, header isə istifadəçinin gördüyü mətndir və asan saxtalaşdırılır",
                                                                         "Header şifrəlidir", "Envelope yalnız POP3-də var"], 1, "Phishing çox vaxt bu fərqdən istifadə edir."),
    ],
    [PT("t7-a", "Mail serverdə iki istifadəçi yarat", "ok", [
        ("do", "1 Server (192.168.1.5), 2 PC (PC-Ali 192.168.1.10, PC-Leyla 192.168.1.20), 1 2960 qoyun və qoşun. PC-lərin DNS-i 192.168.1.5."),
        ("do", "Server → Services → EMAIL: SMTP Service On, POP3 Service On, Domain Name netlab.local → Set."),
        ("do", "User ali, Password ali123 → +; User leyla, Password leyla123 → +."),
        ("do", "Server → Services → DNS → On → mail.netlab.local A 192.168.1.5 → Add."),
    ], "Serverdə netlab.local domeni və iki mailbox var.")],
)

SMTP = L(
    "smtp", "SMTP — göndərmə və serverlər arası ötürmə",
    "SMTP məktubu göndərmək üçündür: client → server (587, TLS + AUTH) və server → server (25). Əmrlər: EHLO, MAIL FROM, RCPT TO, DATA, QUIT; cavablar 220, 250, 354, 550.",
    [
        S("Portlar və əmrlər",
          "SMTP (Simple Mail Transfer Protocol) — TCP 25 (server↔server), 587 (client→server, STARTTLS + AUTH), 465 (SMTPS, birbaşa TLS). Mətn əmrləri: HELO/EHLO, MAIL FROM, RCPT TO, DATA, . (bitmə), QUIT. "
          "Cavab kodları: 220 hazıram, 250 OK, 354 məlumatı göndər, 550 mailbox yoxdur, 554 rədd edildi. SMTP yalnız push edir — məktubu \"çəkib\" oxumaq üçün deyil.",
          "SMTP poçtalyondur: məktubu aparır və təhvil verir, amma sizin qutunuzu açıb oxumur.",
          code="S: 220 mail.netlab.local ESMTP ready\nC: EHLO pc-aysel.netlab.local\nS: 250-mail.netlab.local Hello\nC: MAIL FROM:<aysel@netlab.local>\nS: 250 OK\nC: RCPT TO:<rauf@netlab.local>\nS: 250 OK\n"
               "C: DATA\nS: 354 End data with <CR><LF>.<CR><LF>\nC: From: Aysel <aysel@netlab.local>\nC: Subject: Növbə qrafiki\nC: ...\nC: .\nS: 250 OK queued as 4F2A1\nC: QUIT\nS: 221 Bye"),
        S("Niyə SMTP-də saxtakarlıq mümkündür?",
          "1982-ci ilin SMTP-si göndərəni yoxlamır: MAIL FROM və header-dəki From: istənilən mətn ola bilər. Ona görə sonradan SPF, DKIM və DMARC əlavə olundu.\n"
          "Open relay — autentifikasiyasız hər kəsin məktubunu istənilən domenə ötürən səhv konfiqurasiyalı server; spam mənbəyinə çevrilir və tez blacklist-ə düşür.\n"
          "Ev provayderləri çox vaxt çıxan TCP 25-i bloklayır (spam botlarına qarşı) — client-lər 587 istifadə edir.",
          note="SOC: istifadəçi kompüterindən birbaşa xarici serverlərə TCP 25 — normal deyil. Bu, spam botu və ya zərərli proqram əlamətidir; yalnız mail serverlər 25-də danışmalıdır.", kind="soc"),
    ],
    [
        Q("q1", "Məktub göndərmək üçün hansı protokol istifadə olunur?", ["POP3", "IMAP", "SMTP", "FTP"], 2, "SMTP göndərir, POP3/IMAP qəbul edir. (V1 sualı.)"),
        Q("q2", "Client-in autentifikasiya ilə göndərməsi (submission) üçün tövsiyə olunan port?", ["25", "110", "587", "143"], 2, "587 + STARTTLS + AUTH; 25 serverlər arası üçündür."),
        Q("q3", "SMTP cavabı \"550\" nə deməkdir?", ["OK", "Məlumatı göndər", "Mailbox yoxdur / rədd edildi", "Server hazırdır"], 2, "550 — daimi xəta, məs. alıcı yoxdur."),
    ],
    [PT("t7-b", "Ali-dən Leyla-ya məktub göndər və SMTP-ni tut", "ok", [
        ("do", "PC-Ali → Desktop → Email → Your Name Ali, Email ali@netlab.local, Incoming/Outgoing Mail Server mail.netlab.local, User ali, Password ali123 → Save."),
        ("sim", "Simulation → Edit Filters → SMTP, TCP, DNS."),
        ("do", "Email → Compose: To leyla@netlab.local, Subject Salam, mətn → Send."),
        ("sim", "SMTP zərfinə klik → Layer 4: TCP, Dst Port 25; Layer 7: SMTP."),
    ], "\"Send Success\" görünür. SMTP yalnız göndərmə üçündür — Leyla hələ məktubu almayıb.")],
)

POPIMAP = L(
    "pop3-imap", "POP3 və IMAP — oxuma",
    "POP3 (110/995) məktubları yükləyir və adətən serverdən silir. IMAP (143/993) məktubları serverdə saxlayır, qovluqları və oxundu statusunu bütün cihazlarda sinxronlaşdırır.",
    [
        S("Müqayisə",
          "Bir neçə cihazdan (telefon + laptop) istifadə edirsinizsə — IMAP. Yalnız bir kompüterdə oflayn arxiv saxlamaq istəyirsinizsə — POP3 (\"serverdə nüsxə saxla\" seçimi ilə). Müasir xidmətlər IMAP tövsiyə edir.",
          table=[["", "POP3", "IMAP"], ["Port", "TCP 110; şifrəli POP3S 995", "TCP 143; şifrəli IMAPS 993"], ["Məntiq", "Yüklə → (adətən) serverdən sil", "Məktublar serverdə qalır, sinxronizasiya"],
                 ["Bir neçə cihaz", "Pis — telefonda yüklənən laptopda görünmür", "Əla — hər yerdə eyni görünüş"], ["Qovluqlar, flag-lar", "Yoxdur (yalnız Inbox)", "Var (Inbox, Sent, Archive, oxundu/ulduz)"],
                 ["Server yaddaşı", "Az", "Çox"], ["Əmrlər", "USER, PASS, STAT, LIST, RETR, DELE, QUIT", "LOGIN, SELECT, FETCH, STORE, SEARCH, LOGOUT (teq-li)"]]),
        S("Açıq mətn riski",
          "POP3 110 və IMAP 143 şifrəsizdir: USER/PASS və ya LOGIN əmri parolu açıq mətnlə göndərir — şəbəkəni dinləyən hər kəs görür. Real həyatda yalnız 995/993 (və ya STARTTLS) istifadə olunmalıdır.",
          code="C: USER rauf\nS: +OK\nC: PASS Lab-Pop3-2026\nS: +OK Logged in.\nC: STAT\nS: +OK 1 1830\nC: RETR 1\nS: +OK 1830 octets ...",
          note="Packet Tracer-də yalnız POP3 var — IMAP dəstəklənmir. Bu modulun capture-ında POP3 login-in açıq mətnlə necə göründüyünə baxın.", kind="warn"),
    ],
    [
        Q("q1", "Məktubları bütün cihazlarda serverdə saxlayan protokol?", ["POP3", "IMAP", "SMTP", "DNS"], 1, "IMAP serverdə saxlayır və sinxronlaşdırır. (V1 sualı.)"),
        Q("q2", "IMAP-ın şifrəli portu hansıdır?", ["993", "995", "465", "143"], 0, "IMAPS 993; POP3S 995; SMTPS 465."),
        Q("q3", "POP3 110 ilə login olanda parol necə ötürülür?", ["Hash olunur", "Açıq mətnlə", "TLS ilə", "Ümumiyyətlə ötürülmür"], 1, "Şifrəsiz POP3-də PASS əmri açıq mətndir."),
    ],
    [PT("t7-c", "POP3 ilə məktubu al", "lim", [
        ("do", "PC-Leyla → Email → leyla@netlab.local, serverlər mail.netlab.local, leyla / leyla123 → Save."),
        ("sim", "Simulation → filter POP3, TCP."),
        ("do", "Email → Receive."),
        ("sim", "POP3 zərfinə klik → Layer 4: Dst Port 110; Layer 7: POP3."),
    ], "Ali-nin \"Salam\" məktubu Leyla-nın Inbox-unda görünür. SMTP göndərdi, POP3 oxudu — iki fərqli protokol.",
        "PT-də yalnız POP3 var — IMAP dəstəklənmir.")],
)

SERVICES = L(
    "webmail-vs-messenger", "Gmail, korporativ poçt və WhatsApp — fərq",
    "Gmail və korporativ poçt standart protokollarla (SMTP + IMAP/POP3, MX) işləyən federativ sistemdir. WhatsApp/Telegram isə qapalı protokollu messencerlərdir — email deyil.",
    [
        S("Hansı nəyi istifadə edir?",
          "• Gmail / Outlook.com: veb-interfeysdə HTTPS ilə işləyirsiniz. Telefon tətbiqi provayderin öz API-si, xarici client-lər isə IMAP/SMTP (OAuth ilə) istifadə edir. Gmail başqa domenə məktubu yenə SMTP (25) ilə ötürür.\n"
          "• Universitet/şirkət poçtu: adətən Microsoft 365 / Google Workspace və ya öz Exchange serveri; domenin MX-i həmin xidmətə yönəlir. SSO və MFA ilə.\n"
          "• WhatsApp/Telegram: email deyil — mərkəzləşdirilmiş, qapalı mesajlaşma; bir şirkətin serverləri, öz protokolu, real-time, end-to-end şifrələmə (WhatsApp-da default). Email isə federativdir: istənilən təşkilat öz serverini qurub digərləri ilə standart protokollarla danışa bilir.",
          "Email şəhərlərarası poçt sistemidir — hər şəhərin öz poçtu var, amma hamı eyni qaydalarla məktub mübadiləsi edir. Messencer isə bir şirkətin öz kuryer xidmətidir.",
          "Outlook-da universitet poçtunu qura bilərsinizmi? → Bəli (IMAP/SMTP). Outlook-da WhatsApp mesajlarını oxuya bilərsinizmi? → Xeyr."),
        S("Email şifrələnirmi?",
          "Transport səviyyəsində — adətən bəli: client↔server TLS (587/993/995/HTTPS), server↔server isə \"opportunistic\" STARTTLS (mümkündürsə). Amma serverdə məktub açıq saxlanılır; end-to-end şifrələmə üçün S/MIME və ya PGP lazımdır. Packet Tracer-də isə hər şey açıq mətndir.",
          note="SOC: korporativ mühitdə SOC məktubların məzmununa email gateway və mailbox audit vasitəsilə baxa bilir (siyasət çərçivəsində). Şəxsi messencerlər isə bu nəzarətdən kənardadır — \"shadow IT\" və məlumat sızması riski.", kind="soc"),
    ],
    [
        Q("q1", "Gmail istifadəçisi universitet ünvanına məktub göndərəndə serverlər arası hansı protokol işləyir?", ["HTTPS", "SMTP (25)", "IMAP", "WhatsApp protokolu"], 1, "Serverlər arası ötürmə həmişə SMTP-dir."),
        Q("q2", "Email-in \"federativ\" olması nə deməkdir?", ["Yalnız bir şirkətin serverləri var", "Hər təşkilat öz serverini qurub digərləri ilə standart protokollarla danışa bilir", "Hər şey şifrəlidir", "Yalnız dövlət istifadə edir"], 1, "Ortaq standartlar: SMTP, MX, IMAP."),
    ],
    [PT("t7-d", "Email-in standart olduğunu gör", "no", [
        ("do", "PT-də üçüncü PC əlavə edin və onu Ali-nin hesabı ilə qurun (eyni ali / ali123)."),
        ("look", "POP3 ilə ilk PC məktubu yükləyib sildisə, ikinci PC həmin məktubu görməyə bilər — POP3 davranışı."),
        ("site", "Real həyat: telefonunuzun poçt tətbiqində hesab əlavə edərkən \"IMAP\" və server ünvanlarını (imap..., smtp...) görün — bu, standart protokolların sübutudur."),
    ], "Email açıq standartlarla işləyir; messencerlər isə qapalı protokoldur.",
        "PT-də Gmail, Microsoft 365 və WhatsApp yoxdur; fərqi öz serverinizin bir neçə client ilə eyni protokolla işləməsi ilə görürsünüz.")],
)

FLOW = L(
    "mail-flow", "Məktubun yolu: DNS → MX → SMTP → mailbox → POP3/IMAP",
    "Ali Send basır → MUA serverini DNS-də tapır → SMTP 587 ilə göndərir → server alıcı domenin MX-ini soruşur → SMTP 25 ilə ötürür → alıcı server SPF/DKIM/DMARC və spam yoxlamaları → mailbox → Leyla POP3/IMAP ilə oxuyur.",
    [
        S("Addım-addım",
          "1) Ali MUA-da məktub yazır, Send basır.\n"
          "2) MUA öz serverinin adını DNS-də tapır (mail.netlab.local → A qeydi).\n"
          "3) MUA serverə SMTP (587/25) ilə qoşulur, autentifikasiya edir, məktubu göndərir.\n"
          "4) Alıcı başqa domendədirsə, server DNS-də alıcı domenin MX qeydini soruşur (example.com MX 10 mx1.example.com).\n"
          "5) Server alıcının serverinə SMTP 25 ilə ötürür (mümkündürsə TLS ilə).\n"
          "6) Alıcı server SPF, DKIM, DMARC yoxlamaları və spam filtrlərindən keçirir, mailbox-a yazır.\n"
          "7) Leyla MUA-sı POP3/IMAP ilə serverə qoşulur, login edir və məktubu oxuyur.\n"
          "MX qeydi səhvdirsə və ya yoxdursa, məktub çatmır və göndərənə \"bounce\" (NDR) qayıdır.",
          "MX şəhərin baş poçt şöbəsinin ünvanıdır.",
          "nslookup -type=mx netlab.local → mail.netlab.local (prioritet 10)"),
        S("MX prioriteti və Received zənciri",
          "Bir domenin bir neçə MX qeydi ola bilər: aşağı rəqəm = yüksək prioritet. Əsas server cavab vermirsə, göndərən növbəti MX-ə cəhd edir.\n"
          "Hər server məktubdan keçəndə header-in yuxarısına bir Received: sətri əlavə edir. Ona görə Received zəncirini aşağıdan yuxarıya oxuyanda məktubun real yolunu görürsünüz — ən aşağıdakı ilk serverdir.",
          code="example.com  MX 10 mx1.example.com\nexample.com  MX 20 mx2.example.com\n\nReceived: from mx1.example.com (203.0.113.25) by mail.netlab.local; 14 Dec 2026 09:02:11\nReceived: from pc-ali (192.168.1.10) by mx1.example.com; 14 Dec 2026 09:02:10"),
    ],
    [
        Q("q1", "Göndərən server alıcı domenin mail serverini necə tapır?", ["ARP sorğusu ilə", "DNS-də MX qeydini soruşmaqla", "DHCP-dən", "Broadcast ilə"], 1, "MX qeydi domenin poçtunu qəbul edən serverin adını və prioritetini göstərir."),
        Q("q2", "MX 10 mx1 və MX 20 mx2 — hansına əvvəl cəhd olunur?", ["mx2", "mx1", "Təsadüfi", "Hər ikisinə eyni vaxtda"], 1, "Aşağı rəqəm daha yüksək prioritetdir."),
        Q("q3", "Received: zəncirində məktubun ilk keçdiyi server harada olur?", ["Ən yuxarıda", "Ən aşağıda", "Ortada", "Göstərilmir"], 1, "Hər server öz sətrini yuxarıya əlavə edir."),
    ],
    [PT("t7-e", "Bütün mərhələləri bir Simulation-da izlə", "ok", [
        ("sim", "Simulation → Edit Filters → DNS, TCP, SMTP, POP3."),
        ("do", "Ali yeni məktub göndərsin (Send), sonra Leyla Receive etsin."),
        ("sim", "Play (▶) basın və Event List-i izləyin."),
        ("look", "Ardıcıllıq: DNS → TCP → SMTP (Ali → Server) → ... → DNS → TCP → POP3 (Leyla ↔ Server)."),
    ], "Bir məktubun həyat yolundakı bütün protokolları gördünüz.")],
)

AUTH = L(
    "spf-dkim-dmarc", "Spam, phishing və SPF, DKIM, DMARC",
    "SPF — \"bu domendən kim göndərə bilər?\" (icazəli IP-lər). DKIM — məktubun rəqəmsal imzası. DMARC — SPF/DKIM uğursuz olanda nə etməli (none/quarantine/reject) və From: domeni ilə uyğunluq (alignment).",
    [
        S("Üç mexanizm",
          "• Spam — istənilməyən kütləvi məktub. Phishing — saxta məktubla parol/məlumat aldatmaq və ya zərərli proqram yükləmək.\n"
          "• SPF (Sender Policy Framework) — DNS TXT qeydi: \"bu domen adından yalnız bu IP-lər məktub göndərə bilər\" (v=spf1 ip4:203.0.113.25 -all).\n"
          "• DKIM (DomainKeys Identified Mail) — göndərən server məktubu rəqəmsal imzalayır; açıq açar DNS-dədir (selector._domainkey); alıcı imzanı yoxlayır (məzmun yolda dəyişməyib).\n"
          "• DMARC — domen sahibinin siyasəti: SPF/DKIM uğursuz olarsa nə etməli (p=none | quarantine | reject) və hesabatları hara göndərməli (rua). From: domeninin SPF/DKIM domenləri ilə uyğunluğunu (alignment) tələb edir.",
          "SPF bina sakinlərinin siyahısıdır, DKIM məktubdakı möhür, DMARC isə qapıçıya verilən göstəriş: \"siyahıda və möhürsüz gələni içəri buraxma\".",
          "From: \"Bank Dəstək\" <support@bank-az-secure.com> — görünən ad bankındır, domen isə başqadır. SPF/DKIM/DMARC fail — güclü siqnal.",
          code="netlab.local.          TXT  \"v=spf1 ip4:203.0.113.25 include:_spf.mailsvc.example -all\"\nsel1._domainkey.netlab.local  TXT  \"v=DKIM1; k=rsa; p=MIIBIjANBgkq...\"\n_dmarc.netlab.local    TXT  \"v=DMARC1; p=reject; rua=mailto:dmarc@netlab.local\""),
        S("Header-də nəticələri oxumaq",
          "Alıcı server yoxlamaların nəticəsini Authentication-Results header-inə yazır. Gmail-də: ⋮ → Show original; Outlook-da: Message source / Internet headers.",
          code="Authentication-Results: mx.netlab.local;\n  spf=fail (sender IP 198.51.100.77 not permitted) smtp.mailfrom=bank-az.example;\n  dkim=none;\n  dmarc=fail (p=reject) header.from=bank-az.example",
          table=[["Nəticə", "Mənası"], ["spf=pass", "Göndərən IP domenin SPF siyahısındadır"], ["spf=fail / softfail", "IP icazəli deyil (-all → fail, ~all → softfail)"],
                 ["dkim=pass", "İmza düzgündür, məzmun dəyişməyib"], ["dkim=none / fail", "İmza yoxdur və ya pozulub"], ["dmarc=fail", "From: domeni ilə SPF/DKIM uyğunlaşmır — siyasət tətbiq olunur"]],
          note="DMARC p=none yalnız monitorinqdir — saxta məktublar yenə çatır. Yeni domen üçün p=none ilə başlayıb hesabatlara baxmaq, sonra mərhələli quarantine → reject-ə keçmək düzgün yanaşmadır.", kind="warn"),
    ],
    [
        Q("q1", "Header-də spf=fail nəyi göstərir?", ["Məktub şifrəlidir", "Göndərən server domen adından göndərməyə icazəli deyil", "Məktub böyükdür", "Alıcı yoxdur"], 1,
          "SPF yoxlaması uğursuzdur: göndərən IP domenin icazəli serverləri siyahısında deyil. (V1 sualı.)"),
        Q("q2", "\"Bu domen adından yalnız bu IP-lər məktub göndərə bilər\" qaydası hansı mexanizmdir?", ["SPF", "DKIM", "POP3", "MX"], 0, "SPF DNS TXT qeydidir; DKIM imza, DMARC siyasət və hesabatdır."),
        Q("q3", "DMARC siyasəti p=none olan domen adından saxta məktub göndərilsə nə olur?", ["Rədd edilir", "Spam-a düşür", "Adətən çatdırılır — p=none yalnız monitorinqdir", "Göndərən bloklanır"], 2, "Qoruma üçün quarantine və ya reject lazımdır."),
        Q("q4", "DKIM nəyi təmin edir?", ["Məktubun şifrələnməsini", "Məktubun göndərən domen tərəfindən imzalandığını və yolda dəyişmədiyini", "Alıcının kimliyini", "Spam-ın silinməsini"], 1, "DKIM bütövlük və domen imzası verir, məxfilik vermir."),
    ],
    [PT("t7-f", "Saxta göndərən adını laboratoriyada göstər", "no", [
        ("do", "Öz laboratoriyanızda PC-Ali-nin Email parametrlərində Your Name sahəsini \"Bank Dəstək\" edin (hesab yenə ali)."),
        ("do", "Leyla-ya məktub göndərin və Leyla tərəfdə Receive edin."),
        ("look", "Leyla Inbox-da göndərən adı kimi \"Bank Dəstək\" görür — server bunu yoxlamadı."),
        ("site", "Real həyatda: Gmail-də məktubu açın → ⋮ → Show original → SPF, DKIM, DMARC sətirlərinə baxın."),
    ], "Görünən adın asanlıqla saxtalaşdırıla biləcəyini və SPF/DKIM/DMARC-ın niyə lazım olduğunu gördünüz.",
        "PT-də SPF, DKIM, DMARC yoxlaması yoxdur — PT mail serveri göndərənin həqiqiliyini yoxlamır. Bu, phishing-in niyə mümkün olduğunu göstərən təhlükəsiz laboratoriya nümunəsidir.")],
)

LAB7 = L(
    "lab7", "Laboratoriya 7: Email Server (SMTP + POP3), DNS və iki istifadəçi",
    "1 Server-PT (EMAIL + DNS), 1 2960 və 2 PC. Server: DNS A qeydi mail.netlab.local, EMAIL SMTP/POP3 On, domen netlab.local, istifadəçilər ali və leyla. Simulation-da DNS → SMTP (25) → POP3 (110).",
    [
        S("1–7. Cihazlar, kabellər və IP planı",
          "Hamısı Copper Straight-Through: PC-Ali Fa0 → SW1 Fa0/1, PC-Leyla Fa0 → Fa0/2, Server0 Fa0 → Fa0/3. Bir LAN olduğu üçün gateway vacib deyil, amma vərdiş üçün yazırıq.",
          table=[["Cihaz", "IP", "Mask", "Gateway", "DNS"], ["Server0", "192.168.1.5", "255.255.255.0", "192.168.1.1", "192.168.1.5"],
                 ["PC-Ali", "192.168.1.10", "255.255.255.0", "192.168.1.1", "192.168.1.5"], ["PC-Leyla", "192.168.1.20", "255.255.255.0", "192.168.1.1", "192.168.1.5"]]),
        S("8. Server və client konfiqurasiyası",
          "8a. Server0 → Services → DNS: On; mail.netlab.local A 192.168.1.5 → Add. (İstəyə görə netlab.local MX mail.netlab.local — PT versiyasında MX tipi varsa.)\n"
          "8b. Server0 → Services → EMAIL: SMTP On, POP3 On; Domain Name netlab.local → Set; User Setup: ali/ali123 → +, leyla/leyla123 → +.\n"
          "8c. PC-Ali → Desktop → Email → Configure Mail: Your Name Ali, Email ali@netlab.local, Incoming və Outgoing mail.netlab.local (və ya 192.168.1.5), User Name ali, Password ali123 → Save. PC-Leyla-da eyni qayda ilə.\n"
          "9. Göndərmə və qəbul: PC-Ali → Compose: To leyla@netlab.local, Subject Salam → Send (\"Send Success\"). PC-Leyla → Receive → məktub Inbox-da. Leyla Reply edir; Ali Receive ilə cavabı alır.",
          note="ali123 kimi parollar yalnız izolyasiyalı laboratoriya üçündür. Real mail serverində güclü parol, MFA və şifrəli protokollar (587+STARTTLS, 993, 995) məcburidir. PT-də User Name sahəsinə tam ünvan deyil, ali yazılır.", kind="warn"),
        S("10. Yoxlama və Simulation",
          "Simulation Mode: Edit Filters → SMTP, POP3, DNS. PC-Ali-dən göndərin → əvvəl DNS sorğusu, sonra SMTP PDU-su (Dst Port 25). PC-Leyla Receive basanda POP3 PDU-su (Dst Port 110).",
          code="ipconfig /all               → IP 192.168.1.10, DNS 192.168.1.5\nping 192.168.1.5            → serverə L3 əlçatanlıq\nnslookup mail.netlab.local  → 192.168.1.5",
          table=[["Sıra", "Type", "Nə yoxlayırıq?"], ["1", "DNS (PC-Ali)", "mail.netlab.local sorğusu"], ["2", "TCP (PC-Ali → Server0)", "SYN, DEST PORT 25"],
                 ["3", "SMTP (PC-Ali)", "Layer 7: göndərən/alıcı və məktub"], ["4", "TCP (PC-Leyla → Server0)", "SYN, DEST PORT 110"],
                 ["5", "POP3 (PC-Leyla)", "Layer 7: istifadəçi adı və parol — açıq"], ["6", "POP3 (Server0 → PC-Leyla)", "Məktubun məzmunu"]]),
        S("PDU-da nəyə baxmalı?",
          "SMTP — PC-Ali: IP 192.168.1.10 → 192.168.1.5; MAC Ali → Server0 (eyni LAN, router yoxdur); TCP DEST PORT 25; məlumat seqmentlərində PSH+ACK; Layer 7-də göndərən və alıcı.\n"
          "POP3 — PC-Leyla: TCP DEST PORT 110; Layer 7-də istifadəçi adı və parol (leyla / leyla123) — şifrəsiz. TLS yoxdur: PT-də POP3S (995) yoxdur.",
          note="PT Email xidməti yalnız SMTP və POP3-ü dəstəkləyir; IMAP, SPF/DKIM/DMARC, TLS (587/465/993/995) simulyasiya olunmur. Domenlər arası ötürmə bəzi versiyalarda DNS-də uyğun qeydlər olduqda işləyir, amma davranış versiyadan asılıdır.", kind="pt"),
    ],
    [
        Q("q1", "PT-də Leyla Receive basanda hansı port istifadə olunur?", ["25", "110", "143", "53"], 1, "POP3 — TCP 110."),
        Q("q2", "Simulation-da göndərmədən əvvəl hansı protokol görünür?", ["ARP həmişə", "DNS — mail.netlab.local adı IP-yə çevrilir", "DHCP", "ICMP"], 1, "Client server adını əvvəl DNS ilə həll edir."),
        Q("q3", "PT Email xidməti hansı protokolları dəstəkləyir?", ["SMTP və IMAP", "SMTP və POP3", "Yalnız IMAP", "SMTP, POP3, IMAP və TLS"], 1, "PT-də yalnız SMTP və POP3 var."),
    ],
    [PT("t7-lab", "Laboratoriya 7-ni tam qur", "ok", [
        ("do", "Server0, SW1, PC-Ali, PC-Leyla; Straight-Through kabellər; IP planı cədvəl üzrə."),
        ("do", "Server0: DNS On + mail.netlab.local A 192.168.1.5; EMAIL: SMTP On, POP3 On, Domain netlab.local → Set; ali/ali123, leyla/leyla123."),
        ("do", "Hər iki PC-də Email → Configure Mail; serverlər mail.netlab.local."),
        ("cmd", "PC-Ali > Command Prompt: nslookup mail.netlab.local"),
        ("sim", "Simulation → DNS, SMTP, POP3 → Ali Send, Leyla Receive."),
        ("check", "SMTP PDU-su Dst Port 25, POP3 PDU-su Dst Port 110; POP3-də parol açıq görünür."),
    ], "Ali → Leyla məktubu \"Send Success\" ilə göndərilir, Leyla Receive ilə alır; Simulation-da DNS → SMTP (25) → POP3 (110) ardıcıllığı görünür.")],
)

TROUBLE = L(
    "troubleshooting", "Troubleshooting, Break/Fix və Incident",
    "Simptomu istiqamətinə görə bölün: göndərmə (SMTP, Outgoing server) və ya qəbul (POP3/IMAP, Incoming server). Server loglarında qeyd varsa client serverə çatıb; qeyd yoxdursa problem şəbəkə/ayar tərəfindədir.",
    [
        S("Problem 1: \"Send\" xəta verir (Send Failed / Server not found)",
          "Səbəblər: Outgoing Mail Server adı DNS-də tapılmır (A qeydi yoxdur və ya PC-də DNS server yazılmayıb); Server0-da SMTP söndürülüb; IP əlaqəsi yoxdur.\n"
          "Yoxlama: ping 192.168.1.5, nslookup mail.netlab.local, Server0 → EMAIL (SMTP On), Simulation-da DNS cavabı gəlirmi.\n"
          "Həll və test: DNS A qeydi və ya serverin IP-si; PC-də DNS = 192.168.1.5; SMTP On → \"Send Success\"."),
        S("Problem 2: Göndərilir, amma alıcı Receive edəndə heç nə gəlmir",
          "Səbəblər: alıcının username/parolu serverdəki ilə uyğun deyil; istifadəçi yaradılmayıb; domen adı səhvdir (netlab.lokal); POP3 söndürülüb; alıcı Receive basmayıb (POP3 avtomatik yoxlamır).\n"
          "Yoxlama: Server0 → EMAIL → User Setup, Domain Name; PC-Leyla → Configure Mail; Simulation-da POP3 cavabı.\n"
          "Həll: istifadəçini əlavə edin, parolu eyniləşdirin, domeni düzəldin (Set), POP3 On."),
        S("Problem 3: Şirkət məktubları xarici alıcılarda spam-a düşür (real)",
          "Səbəblər: SPF qeydi yoxdur və ya yeni göndərmə servisi (CRM, marketinq platforması) SPF-ə əlavə edilməyib; DKIM yoxdur; DMARC alignment pozulur; IP blacklist-dədir; PTR yoxdur.\n"
          "Yoxlama: alınmış məktubun Authentication-Results header-i; nslookup -type=txt domen (SPF), nslookup -type=txt _dmarc.domen; DMARC hesabatları.\n"
          "Həll: SPF-ə bütün legit göndəriciləri əlavə edin, DKIM-i aktiv edin, DMARC-ı p=none-dan mərhələli quarantine/reject-ə keçirin; PTR qurun. Test: spf=pass dkim=pass dmarc=pass."),
        S("Mini Break/Fix #7: \"Ali göndərir, Leyla heç nə ala bilmir\"",
          "Laboratoriya 7 tam qurulub. PC-Leyla → Configure Mail: Your Name Leyla, Email leyla@netlab.local, Incoming Mail Server 192.168.1.15, Outgoing Mail Server mail.netlab.local, leyla / leyla123.\n"
          "Simptom: Ali → Leyla \"Send Success\". Leyla Receive basır — məktub gəlmir, xəta görünür. Leyla Ali-yə göndərə bilir.\n"
          "Araşdırma: 1) Leyla göndərə bilir, qəbul edə bilmir → hansı protokol və hansı ayar sahəsi yalnız qəbula aiddir? 2) Simulation (filtr: ARP, TCP, POP3): Receive zamanı PC-Leyla hansı IP ilə danışmağa çalışır? 3) Həmin IP topologiyada mövcuddurmu?",
          code="ping 192.168.1.5\nping 192.168.1.15\nnslookup mail.netlab.local\narp -a",
          note="Bu tapşırığın cavabını modulun laboratoriyasında özünüz təyin edəcəksiniz.", kind="pt"),
        S("Emergency Incident #7: \"Outbox boşdur, amma Leylaya məktub gəlmir\"",
          "Helpdesk, 13:10: Ali deyir: \"Send basdım, amma Leyla heç nə almayıb\". Leyla Receive basanda \"Receive Mail Success. 0 new mail\".\n"
          "Ayırd etmə: SMTP = göndərmə (client → server, server → server); POP3/IMAP = qəbul (server → client). Leyla login ola bilirsə, qəbul tərəfi işləyir — baxılası yer göndərmədir.",
          note="Mail log və diaqnoz sualı modulun laboratoriyasındadır.", kind="tip"),
    ],
    [
        Q("q1", "Leyla göndərə bilir, qəbul edə bilmir. Hansı ayar sahəsinə baxmaq lazımdır?", ["Outgoing Mail Server", "Incoming Mail Server (POP3)", "Your Name", "DNS server"], 1, "Qəbul POP3 və Incoming sahəsi ilə işləyir."),
        Q("q2", "Mail server logunda istifadəçidən heç bir login qeydi yoxdur. Bu nəyi göstərir?", ["Parol səhvdir", "Client serverə ümumiyyətlə çatmır — şəbəkə/ayar problemi", "Hesab bloklanıb", "Brute force"], 1,
          "\"auth failed\" qeydi varsa, client serverə çatıb; qeyd yoxdursa, çatmayıb."),
        Q("q3", "Leyla login olur, \"0 new mail\"; Ali-nin göndərməsi tcp/25-də RST alır. Kök səbəb?", ["POP3 söndürülüb", "SMTP xidməti söndürülüb", "MX yoxdur", "Leyla-nın parolu səhvdir"], 1, "RST — 25-də dinləyən xidmət yoxdur."),
    ],
    [PT("t7-fix", "Break/Fix: səhv Incoming Mail Server", "ok", [
        ("do", "Laboratoriya 7-ni qurun; PC-Leyla-da Incoming Mail Server 192.168.1.15 yazın."),
        ("do", "Ali Leyla-ya göndərsin; Leyla Receive etsin."),
        ("sim", "Simulation (ARP, TCP, POP3): Receive zamanı ARP sorğusunun kimi axtardığına baxın."),
        ("do", "Səhv sahəni düzəldib Save edin, Receive təkrarlayın."),
    ], "Leyla Receive → Event List-də TCP (110) və POP3; məktub Inbox-da görünür.")],
)

HEADERS = L(
    "header-analysis", "Email header analizi və şübhəli məktubla təhlükəsiz iş",
    "SOC analitiki şübhəli məktubda From/Reply-To/Return-Path uyğunluğuna, Received zəncirinə, Authentication-Results-a, link və qoşmalara baxır. Linki açmır, qoşmanı işə salmır — hash, defang və sandbox istifadə edir.",
    [
        S("Header-də nəyə baxmalı? (yoxlama siyahısı)",
          "1) From: display name vs real ünvan — \"Bank Security\" <security@bank-az.example>.\n"
          "2) Reply-To və Return-Path — From domenindən fərqlidirsə, cavablar hücumçuya gedəcək.\n"
          "3) Authentication-Results — spf/dkim/dmarc nəticələri.\n"
          "4) Received zənciri (aşağıdan yuxarı) — ilk server və IP; daxili domendən gəldiyini iddia edən məktub xarici IP-dən gəlibmi?\n"
          "5) Message-ID və Date — göndərən sistemin adı, vaxt zonası uyğunluğu.\n"
          "6) Mövzu və mətn — təciliyyət, qorxu, səlahiyyət, ödəniş tələbi.\n"
          "7) Linklər — görünən mətn ilə real URL fərqlidirmi? Oxşar domen (netIab.local — kiçik l əvəzinə böyük I)?\n"
          "8) Qoşmalar — .zip/.iso/.html/.docm, ikiqat uzantı (faktura.pdf.exe).",
          "Header analizi poçt zərfindəki möhürləri oxumaqdır: məktubun hansı şöbələrdən keçdiyini və ünvanın düz yazılıb-yazılmadığını göstərir.",
          code="Return-Path: <bounce@mailer-77.example>\nReceived: from mailer-77.example (198.51.100.77) by mx.netlab.local; Mon, 14 Dec 2026 08:41:02 +0000\nFrom: \"IT Support\" <it-support@netlab.local>\n"
               "Reply-To: helpdesk-reset@outlook-verify.example\nSubject: Parolunuzun müddəti 2 saata bitir\nAuthentication-Results: mx.netlab.local; spf=fail smtp.mailfrom=mailer-77.example; dkim=none; dmarc=fail header.from=netlab.local"),
        S("Təhlükəsiz iş qaydaları",
          "• Linki brauzerdə açmayın; defang edin: hxxps://bank-az-verify[.]example/login — kopyalanıb təsadüfən açılmasın.\n"
          "• Qoşmanı açmayın; hash-ini (SHA-256) hesablayın və TI-də, təşkilatın sandbox-unda yoxlayın.\n"
          "• Məktubu .eml kimi orijinal header-lərlə saxlayın (sübut).\n"
          "• IOC-ləri qeyd edin: göndərən IP, domenlər, URL-lər, hash-lər, mövzu.\n"
          "• Eyni kampaniyanı bütün mailbox-larda axtarın (message trace) və silin (purge).\n"
          "• Kim klikləyib/parol daxil edib — proxy, DNS və IdP loglarından.",
          code="PS> Get-FileHash .\\Faktura_2026.zip -Algorithm SHA256\nAlgorithm  Hash                                                              Path\nSHA256     9F2C...E71A                                                       Faktura_2026.zip",
          note="SOC: bu platformada bütün nümunələr sintetikdir. Real işdə şübhəli fayl yalnız təşkilatın təsdiqlənmiş, izolyasiyalı sandbox-unda analiz edilir; şəxsi kompüterdə açılmır və ictimai servisə yüklənmədən əvvəl məxfilik siyasəti yoxlanılır.", kind="soc"),
    ],
    [
        Q("q1", "From: it-support@netlab.local, Received zəncirində ilk server 198.51.100.77, dmarc=fail. Nəticə?", ["Daxili IT məktubudur", "Saxta (spoofed) daxili göndərən — xarici serverdən gəlib", "DNS problemi", "Spam deyil"], 1,
          "Daxili domen adından xarici IP-dən gələn, DMARC fail olan məktub spoofing-dir."),
        Q("q2", "Reply-To başqa domenə yönəlibsə nə baş verir?", ["Heç nə", "İstifadəçinin cavabı hücumçuya gedir", "Məktub silinir", "SPF pass olur"], 1, "BEC-də tez-tez istifadə olunan üsul."),
        Q("q3", "Şübhəli qoşma ilə ilk düzgün addım hansıdır?", ["Açıb baxmaq", "Hash-ini hesablayıb TI/sandbox-da yoxlamaq", "Həmkarlara göndərmək", "Silmək və unutmaq"], 1, "Qoşma heç vaxt adi iş stansiyasında açılmır."),
    ],
)

SOCVIEW = L(
    "soc-view", "SOC baxışı: phishing, BEC, spoofing və hesabın ələ keçirilməsi",
    "Email hücumların №1 giriş nöqtəsidir. SOC email gateway, mail server auth logları, IdP, proxy/DNS və mailbox audit loglarını korrelyasiya edir.",
    [
        S("Phishing (fişinq)",
          "Necə işləyir? Etibarlı mənbə kimi görünən məktub — \"IT: parolunuzun müddəti bitir\", \"Bank: hesabınız bloklanıb\", saxta faktura. İçində saxta login səhifəsinə link, zərərli qoşma (makrolu Office, ISO/ZIP içində icra faylı) və ya QR kod (quishing). "
          "Növləri: kütləvi phishing, spear phishing (fərdiləşdirilmiş), whaling (rəhbərlik), BEC (Business Email Compromise — \"direktor\"dan təcili pul köçürmə). Psixoloji təzyiq: təciliyyət, qorxu, səlahiyyət.\n"
          "Zəiflik: insan amili; SPF/DKIM/DMARC-ın olmaması və ya p=none; MFA-nın olmaması; oxşar domenlərin qeydiyyatı.\n"
          "SOC nəyə baxır: gateway logları (göndərən IP, SPF/DKIM/DMARC, link/qoşma hash-ləri), istifadəçi bildirişləri, proxy/DNS (kim linkə klikləyib — yeni qeydiyyatdan keçmiş domenə sorğular), IdP (klikdən sonra qeyri-adi yerdən login, MFA push spam), mailbox audit (yeni forwarding qaydası), EDR (Office prosesinin PowerShell başlatması).\n"
          "Müdafiə: DMARC p=reject, email gateway (sandbox, URL rewriting), phishing-ə davamlı MFA (FIDO2/passkey), \"[EXTERNAL]\" etiketi, təlim və icazəli simulyasiyalar, \"Report Phishing\" düyməsi, makroların default bloklanması.\n"
          "IR: header və IOC-ləri toplamaq → kampaniyanı bütün mailbox-larda tapıb silmək → kim klikləyib/parol daxil edib — parol sıfırlama, sessiya ləğvi → URL/domen/IP bloklama, endpoint təcridi → forwarding qaydalarını yoxlamaq, sənədləşdirmə."),
        S("Spoofing və hesabın ələ keçirilməsi",
          "Spoofing: SMTP MAIL FROM və From: sahələrini yoxlamır — domenin DMARC siyasəti yoxdursa, hücumçu rektor@uni.example adından göndərə bilər.\n"
          "Hesab ələ keçirmə: POP3/IMAP/SMTP-yə (xüsusən legacy basic auth ilə) password spraying və ya oğurlanmış parollarla giriş; sonra hesabdan daxili phishing göndərilir (etibarlı mənbə olduğu üçün daha təsirli). Hücumçu tez-tez gizli inbox qaydası yaradır: \"bank/ödəniş sözü olan məktubları xarici ünvana forward et və sil\".\n"
          "Əlamətlər: öz domeninizdən gələn kimi görünən, amma xarici IP-dən gələn məktublar; DMARC hesabatlarında tanınmayan IP-lər; çoxlu uğursuz POP3/IMAP login; istifadəçinin Sent qovluğunda tanımadığı məktublar.\n"
          "Müdafiə: DMARC p=reject, open relay-in bağlanması, legacy auth-un söndürülməsi, yalnız TLS portları (993/995/587), MFA, rate-limit və şərti giriş.\n"
          "IR: parol sıfırlama, sessiya və app parollarının ləğvi → hesabdan göndərilmiş məktubları tapıb alıcıları xəbərdar etmək → forwarding/inbox qaydalarını silmək → mənbə IP-ləri bloklamaq və digər hesablara cəhdləri axtarmaq."),
        S("SOC-da mail logları: normal və şübhəli",
          "SOC analitikinin ilk yoxlaması: 1) uğursuz login-lər bir istifadəçi, bir daxili IP-dəndir (köhnə telefon) — yoxsa çox istifadəçi, xarici IP? 2) Uğurlu login olubsa: sessiyada nə edilib (məktublar endirilib, qayda yaradılıb)? 3) Mənbə IP-nin reputasiyası. 4) Outbound 25 — hansı proses göndərir (EDR)?",
          table=[["", "Normal", "Şübhəli və ya xətalı"], ["SMTP (25/587)", "Yalnız mail serverlər 25-də; client-lər 587 ilə", "İstifadəçi PC-sindən birbaşa xarici serverlərə TCP 25"],
                 ["POP3/IMAP login", "Tanış IP-lərdən, iş saatlarında", "Bir xarici IP-dən çox hesaba ardıcıl uğursuz login, sonra uğurlu (password spraying)"],
                 ["Şifrələmə", "587+STARTTLS, 993, 995", "Açıq 110/143 (tls=no) — parollar şəbəkədə görünür"],
                 ["Konfiqurasiya xətası", "—", "Bir client-in davamlı \"connection failed\" və ya \"auth failed\" xətası"]],
          code="Dec 10 09:31:02 mail pop3d: LOGIN user=leyla rip=192.168.1.20 proto=POP3 tls=no result=OK\nDec 10 03:12:44 mail pop3d: LOGIN FAILED user=ali rip=203.0.113.77 proto=POP3 reason=bad_password\n"
               "Dec 10 03:12:45 mail pop3d: LOGIN FAILED user=leyla rip=203.0.113.77 proto=POP3 reason=bad_password\nDec 10 03:12:45 mail pop3d: LOGIN FAILED user=director rip=203.0.113.77 proto=POP3 reason=bad_password\n"
               "Dec 10 03:12:47 mail pop3d: LOGIN user=soc rip=203.0.113.77 proto=POP3 tls=no result=OK\nFW Dec 10 10:15:20 ALLOW tcp 192.168.1.44:49822 -> 198.51.100.25:25 (outbound SMTP from workstation)",
          note="Nümunə log tədris üçün hazırlanıb. Gecə bir xarici IP-dən müxtəlif istifadəçilərə ardıcıl uğursuz login, sonra uğurlu login — hesab ələ keçirilib. Break/Fix-dəki kimi server logunda heç bir qeyd yoxdursa, client serverə çatmır — bu, konfiqurasiya problemidir.", kind="soc"),
        S("Yanlış konfiqurasiya, yoxsa insident?",
          "Real həyat ssenarisi: mühasibatlıq \"direktor\"dan (direktor@netIab.local — böyük I ilə) \"təcili, gizli: bu hesaba 5000 AZN köçürün\" məktubu alır. Analiz: BEC. Domen oxşarlığı, təciliyyət, qeyri-adi tələb. SOC header-ləri yoxlayır, oxşar domeni bloklayır, eyni göndərəndən digər məktubları silir, maliyyədə \"ikinci kanal ilə təsdiq\" (telefon zəngi) qaydasını tövsiyə edir.",
          table=[["Yanlış konfiqurasiya", "Təhlükəsizlik insidenti"], ["Client serverə çatmır — loglarda heç bir login qeydi yoxdur", "Serverdə çoxlu login cəhdi qeydi var"],
                 ["Bir istifadəçi, daxili IP, sabit xəta", "Çox istifadəçi, xarici IP, qeyri-iş saatı"], ["Parol dəyişəndən sonra köhnə cihaz cəhd edir", "Uğursuzluq seriyasından sonra uğurlu giriş"]]),
    ],
    [
        Q("q1", "Bir xarici IP-dən 3 saniyədə ali, leyla, director hesablarına uğursuz login, sonra soc-a uğurlu. Bu nədir?", ["Köhnə telefon", "Password spraying və hesabın ələ keçirilməsi", "Server nasazlığı", "Normal"], 1, "Çox hesab, bir mənbə, sonda uğur."),
        Q("q2", "İş stansiyasından xarici serverə TCP 25 bağlantısı nəyi göstərə bilər?", ["Normal göndərmə", "Spam botu / zərərli proqram", "DNS sorğusu", "Yeniləmə"], 1, "Client-lər 587 ilə öz serverinə göndərir; birbaşa 25 şübhəlidir."),
        Q("q3", "BEC hücumuna qarşı ən effektiv proses nəzarəti hansıdır?", ["SSID gizlətmək", "Ödəniş tələblərini ikinci kanalla (telefon) təsdiqləmək", "Port 25-i açmaq", "POP3 istifadə etmək"], 1, "BEC-də zərərli fayl olmaya bilər — proses nəzarəti həlledicidir."),
        Q("q4", "Ələ keçirilmiş mailbox-da hücumçu tez-tez nə yaradır?", ["Yeni SSID", "Gizli forwarding/inbox qaydası", "DHCP rezervasiyası", "VLAN"], 1, "Məktubları xaricə ötürmək və izləri gizlətmək üçün."),
    ],
)

LESSONS = (BASICS, SMTP, POPIMAP, SERVICES, FLOW, AUTH, LAB7, TROUBLE, HEADERS, SOCVIEW)

FAQ = (
    ("Niyə göndərmə üçün bir protokol (SMTP), oxuma üçün başqa (POP3/IMAP) lazımdır?", "Çünki iş fərqlidir: SMTP məktubu itələyir (push) — client-dən serverə və serverdən serverə, alıcının onlayn olmasından asılı olmadan. Oxuma isə istifadəçinin istədiyi vaxt serverdən çəkməsidir (pull) və autentifikasiya, qovluq idarəsi tələb edir."),
    ("POP3 yoxsa IMAP seçməliyəm?", "Bir neçə cihazdan istifadə edirsinizsə — IMAP. Yalnız bir kompüterdə oflayn arxiv saxlamaq istəyirsinizsə — POP3 (\"serverdə nüsxə saxla\" ilə). Müasir xidmətlər IMAP tövsiyə edir."),
    ("Məktubu göndərdim, amma alıcıya çatmadı. Haradan başlayım?", "1) Göndərilmiş qovluqda varmı? 2) Bounce (NDR) gəlibmi — 550 user unknown, 554 rejected (SPF)? 3) Alıcının spam qovluğu. 4) Alıcı domenin MX-i düzgündürmü (nslookup -type=mx domain)? 5) Server loglarında (message trace) məktubun hansı mərhələdə qaldığı."),
    ("From: sahəsindəki ünvana etibar etmək olarmı?", "Xeyr. From: sadə mətn sahəsidir və asanlıqla saxtalaşdırılır. Etibarlılığı SPF/DKIM/DMARC nəticələri (Authentication-Results) və Received: zənciri göstərir. Display name (\"Rektorluq\" <xyz@random.tld>) xüsusilə aldadıcıdır."),
    ("Email şifrələnirmi?", "Transport səviyyəsində adətən bəli (TLS 587/993/995/HTTPS, serverlər arası opportunistic STARTTLS). Amma serverdə məktub açıq saxlanılır; end-to-end üçün S/MIME və ya PGP lazımdır. PT-də hər şey açıq mətndir."),
    ("Packet Tracer-də \"Send Success\" olur, amma alıcı heç nə almır. Niyə?", "Alıcının User Name/Password serverdəki ilə uyğun deyil, Domain Name serverdə Set edilməyib, ünvanda domen səhvdir (netlab.lokal), və ya alıcı Receive basmayıb (POP3 avtomatik yoxlamır)."),
    ("DMARC p=none qoymaq bizi qoruyurmu?", "Xeyr, p=none yalnız monitorinq və hesabatdır — saxta məktublar çatdırılmağa davam edir. Hesabatlarla bütün legit göndəriciləri müəyyən edib mərhələli quarantine, sonra reject-ə keçmək lazımdır."),
    ("Ən çox edilən səhvlər hansılardır?", "Incoming/Outgoing sahələrinə səhv ünvan yazmaq və ya DNS A qeydini unutmaq; serverdə Domain Name-i yazıb Set basmamaq; User Name sahəsinə tam ünvan yazmaq; POP3 ilə IMAP-ın port və məntiqini qarışdırmaq; From: sahəsini etibarlı sübut kimi qəbul etmək."),
)

CAPTURE = (
    P(1, "0.000", "192.168.10.25", "192.168.20.25", "TCP", 66, "50511 → 25 [SYN]", ("TCP", ("Source port: 50511", "Destination port: 25", "Flags: SYN"))),
    P(2, "0.004", "192.168.20.25", "192.168.10.25", "SMTP", 92, "S: 220 mail.netlab.local ESMTP ready",
      ("TCP", ("Source port: 25", "Destination port: 50511")), ("SMTP", ("Response: 220 mail.netlab.local ESMTP ready",))),
    P(3, "0.005", "192.168.10.25", "192.168.20.25", "SMTP", 80, "C: EHLO pc-aysel.netlab.local",
      ("TCP", ("Source port: 50511", "Destination port: 25")), ("SMTP", ("Command: EHLO pc-aysel.netlab.local",))),
    P(4, "0.006", "192.168.10.25", "192.168.20.25", "SMTP", 84, "C: MAIL FROM:<aysel@netlab.local>",
      ("TCP", ("Source port: 50511", "Destination port: 25")), ("SMTP", ("Command: MAIL FROM:<aysel@netlab.local>",))),
    P(5, "0.008", "192.168.10.25", "192.168.20.25", "SMTP", 82, "C: RCPT TO:<rauf@netlab.local>",
      ("TCP", ("Source port: 50511", "Destination port: 25")), ("SMTP", ("Command: RCPT TO:<rauf@netlab.local>",))),
    P(6, "0.010", "192.168.20.25", "192.168.10.25", "SMTP", 70, "S: 250 OK", ("SMTP", ("Response: 250 OK",))),
    P(7, "0.012", "192.168.10.25", "192.168.20.25", "SMTP", 260, "C: DATA — Subject: Növbə qrafiki",
      ("SMTP", ("Command: DATA", "From: \"Aysel\" <aysel@netlab.local>", "To: <rauf@netlab.local>", "Subject: Növbə qrafiki", "Date: Mon, 14 Dec 2026 09:02:10 +0400"))),
    P(8, "0.015", "192.168.20.25", "192.168.10.25", "SMTP", 86, "S: 250 OK queued as 4F2A1", ("SMTP", ("Response: 250 OK queued as 4F2A1",))),
    P(9, "41.200", "192.168.10.31", "192.168.20.25", "TCP", 66, "51020 → 110 [SYN]", ("TCP", ("Source port: 51020", "Destination port: 110", "Flags: SYN"))),
    P(10, "41.204", "192.168.20.25", "192.168.10.31", "POP", 70, "S: +OK POP3 ready", ("TCP", ("Source port: 110", "Destination port: 51020")), ("POP", ("Response: +OK POP3 ready",))),
    P(11, "41.206", "192.168.10.31", "192.168.20.25", "POP", 66, "C: USER rauf", ("TCP", ("Source port: 51020", "Destination port: 110")), ("POP", ("Request command: USER", "Request parameter: rauf"))),
    P(12, "41.209", "192.168.10.31", "192.168.20.25", "POP", 76, "C: PASS Lab-Pop3-2026", ("TCP", ("Source port: 51020", "Destination port: 110")), ("POP", ("Request command: PASS", "Request parameter: Lab-Pop3-2026"))),
    P(13, "41.212", "192.168.20.25", "192.168.10.31", "POP", 72, "S: +OK Logged in.", ("POP", ("Response: +OK Logged in.",))),
    P(14, "41.214", "192.168.10.31", "192.168.20.25", "POP", 62, "C: RETR 1", ("POP", ("Request command: RETR", "Request parameter: 1"))),
    P(15, "41.220", "192.168.20.25", "192.168.10.31", "POP", 1890, "S: +OK 1830 octets (message)",
      ("POP", ("Response: +OK 1830 octets", "From: \"Aysel\" <aysel@netlab.local>", "Subject: Növbə qrafiki"))),
)

LAB = (
    T("e1", "capture", "Capture-da məktubun alıcısı (RCPT TO) kimdir?", "Paket 5: RCPT TO:<rauf@netlab.local>.", accept=("rauf@netlab.local", "<rauf@netlab.local>"), hint="Filtr: smtp"),
    T("e2", "capture", "SMTP sessiyası serverin hansı portuna gedir?", "Serverlərarası SMTP TCP 25 portunu işlədir.", accept=("25",), hint="TCP başlığında Destination port"),
    T("e3", "capture", "Server məktubu hansı növbə identifikatoru ilə qəbul edib?", "Paket 8: 250 OK queued as 4F2A1 — bu ID server logunda (message trace) məktubu tapmaq üçün istifadə olunur.", accept=("4f2a1",), hint="Paket 8"),
    T("e4", "capture", "POP3 sessiyasında (paket 12) rauf hansı parolla login olur?", "POP3 110 şifrəsizdir: PASS Lab-Pop3-2026 açıq görünür. (Sintetik laboratoriya dəyəri.) Real həyatda yalnız 995/993.",
      accept=("lab-pop3-2026",), hint="Filtr: pop"),
    T("e5", "capture", "Məktubu oxumaq üçün rauf hansı protokol və portdan istifadə edir?", "Paket 9–15: POP3, TCP 110.", options=("SMTP 25", "IMAP 143", "POP3 110", "HTTPS 443"), correct=2, hint="Paket 9"),
    T("e6", "terminal", "netlab.local domeninin mail serveri (MX) hansıdır?", "MX qeydi: mail.netlab.local (preference 10).", accept=("mail.netlab.local",), hint="Terminalda: nslookup -type=mx netlab.local"),
    T("e7", "terminal", "nmap 192.168.20.25 — mail serverdə şifrəli IMAPS (993) portu açıqdırmı?", "Açıq portlar 25, 110, 143, 587 — 993/995 yoxdur. Yəni mailbox girişi yalnız şifrəsiz 110/143 ilə mümkündür: audit tapıntısı.",
      options=("Bəli, 993 açıqdır", "Xeyr — yalnız 25, 110, 143, 587 açıqdır; şifrəli 993/995 yoxdur", "Server cavab vermir", "Yalnız 443 açıqdır"), correct=1, hint="Terminal: nmap 192.168.20.25 (yalnız lab şəbəkəsi)"),
    T("e8", "evidence", "Bu məktub haqqında düzgün nəticə hansıdır?", "SPF/DKIM/DMARC uğursuzdur, Reply-To başqa domendir, link saxta login səhifəsinə aparır, təcili ton var — klassik phishing.",
      options=("Bankdan gələn həqiqi məktubdur", "Saxta göndəricidir (phishing): SPF və DKIM uğursuzdur, link başqa domenə aparır", "Spam deyil, sadəcə reklamdır", "Daxili IT məktubudur"), correct=1,
      evidence="From: \"Bank Security\" <security@bank-az.example>\nReply-To: verify@mail-check.example\nAuthentication-Results: spf=fail smtp.mailfrom=bank-az.example; dkim=fail; dmarc=fail\n"
               "Subject: Hesabınız bloklandı — 24 saat ərzində təsdiqləyin\nLink: http://bank-az-verify.example/login"),
    T("e9", "evidence", "Break/Fix #7: PC-Leyla-da Incoming Mail Server sahəsinə nə yazılmalıdır? (IP)",
      "192.168.1.15 şəbəkədə yoxdur — ARP cavabsız, POP3 sessiyası başlamır. Göndərmə Outgoing (mail.netlab.local) ilə işləyir. Düzgün dəyər server: 192.168.1.5 (və ya mail.netlab.local).",
      accept=("192.168.1.5", "mail.netlab.local"),
      evidence="PC-Leyla → Configure Mail:\n  Incoming Mail Server: 192.168.1.15\n  Outgoing Mail Server: mail.netlab.local\n  User: leyla / leyla123\n\n"
               "C:\\> ping 192.168.1.5   → Reply from 192.168.1.5: TTL=128\nC:\\> ping 192.168.1.15  → Request timed out.\nC:\\> nslookup mail.netlab.local → Address: 192.168.1.5\n"
               "Simulation (Receive): ARP Who has 192.168.1.15? Tell 192.168.1.20 — cavab yoxdur\nServer0 pop3 log: leyla üçün qeyd yoxdur"),
    T("e10", "evidence", "Incident #7: kök səbəb nədir?", "Mail logu: SMTP service OFF, tcp/25 bağlantısı RST alır — məktub serverə heç vaxt çatmır. POP3 işləyir (Leyla login olur), ona görə qutusu boşdur.",
      options=("POP3 söndürülüb", "Mail serverdə SMTP xidməti Off — göndərmə serverə çatmır", "DNS-də MX yoxdur", "Leyla-nın parolu səhvdir"), correct=1,
      evidence="13:02:11 SMTP service: OFF\n13:02:11 POP3 service: ON   users: ali, leyla\n13:05:44 client 192.168.1.10 connect tcp/25 -> RST (no listener)\n13:06:02 client 192.168.1.11 POP3 LOGIN leyla OK, STAT 0 messages\n\n"
               "Ali-PC Mail Browser: Send Mail ali@netlab.local -> leyla@netlab.local  Status: Send Mail Failed"),
    T("e11", "evidence", "Mail server auth logu nəyi göstərir?", "Bir xarici IP-dən 3 saniyədə müxtəlif hesablara uğursuz login, sonra soc hesabına uğurlu — password spraying və hesabın ələ keçirilməsi; üstəlik tls=no.",
      options=("İstifadəçilər parolu unudub", "Password spraying və soc hesabının ələ keçirilməsi", "Server yenidən başladılıb", "Normal POP3 trafiki"), correct=1,
      evidence="Dec 10 03:12:44 mail pop3d: LOGIN FAILED user=ali rip=203.0.113.77 proto=POP3 reason=bad_password\nDec 10 03:12:45 mail pop3d: LOGIN FAILED user=leyla rip=203.0.113.77 proto=POP3 reason=bad_password\n"
               "Dec 10 03:12:45 mail pop3d: LOGIN FAILED user=director rip=203.0.113.77 proto=POP3 reason=bad_password\nDec 10 03:12:47 mail pop3d: LOGIN user=soc rip=203.0.113.77 proto=POP3 tls=no result=OK"),
    T("e12", "evidence", "Bu header-ə görə məktubun ilk keçdiyi (real mənbə) serverin IP-si nədir?", "Received zəncirini aşağıdan yuxarı oxuyuruq: ən aşağıdakı — 198.51.100.77 (mailer-77.example). From: netlab.local olsa da, məktub xarici serverdən gəlib — spoofing.",
      accept=("198.51.100.77",),
      evidence="Received: from mx-edge.netlab.local (10.0.0.25) by mail.netlab.local; Mon, 14 Dec 2026 08:41:03 +0000\nReceived: from mailer-77.example (198.51.100.77) by mx-edge.netlab.local; Mon, 14 Dec 2026 08:41:02 +0000\n"
               "From: \"IT Support\" <it-support@netlab.local>\nReply-To: helpdesk-reset@outlook-verify.example\nAuthentication-Results: mx-edge.netlab.local; spf=fail smtp.mailfrom=mailer-77.example; dkim=none; dmarc=fail header.from=netlab.local"),
    T("e13", "evidence", "netlab.local domeninin DNS qeydlərinə baxın. Hansı problem saxta məktubların istifadəçilərə çatmasına imkan verir?", "DMARC p=none — yalnız monitorinq; SPF ~all (softfail) da zəifdir. p=quarantine/reject olmadan spoof edilmiş məktublar çatdırılır.",
      options=("MX qeydi səhvdir", "DMARC p=none (və SPF ~all) — saxta məktublara qarşı tətbiq yoxdur", "DKIM açarı çox uzundur", "A qeydi yoxdur"), correct=1,
      evidence="netlab.local.        TXT  \"v=spf1 ip4:203.0.113.25 ~all\"\nsel1._domainkey      TXT  \"v=DKIM1; k=rsa; p=MIIBIjANBgkq...\"\n_dmarc.netlab.local. TXT  \"v=DMARC1; p=none; rua=mailto:dmarc@netlab.local\"\n\n"
               "DMARC aggregate hesabatı (son 7 gün): 198.51.100.77 — 1 240 məktub header.from=netlab.local, spf=fail, dkim=none, disposition=none"),
    T("e14", "evidence", "Mailbox audit logunda hansı hadisə ən təcili araşdırılmalıdır?", "Gecə xarici IP-dən yaradılan, ödəniş sözləri olan məktubları xarici ünvana forward edib silən gizli qayda — hesab ələ keçirilib (BEC hazırlığı).",
      options=("09:10 a.huseynova — Inbox qovluğunu yenidən adlandırıb", "02:14 r.aliyev — 'faktura|ödəniş|invoice' məktublarını xarici ünvana forward edib silən qayda (IP 203.0.113.77)",
               "10:02 s.mammadli — imza dəyişib", "11:30 helpdesk — paylaşılan qutuya giriş"), correct=1,
      evidence="09:10 a.huseynova  RenameFolder  'Inbox/Hesabatlar' → 'Inbox/Hesabat-2026'  src=10.20.5.31\n02:14 r.aliyev      New-InboxRule  name='.'  condition=subject contains 'faktura|ödəniş|invoice'  action=ForwardTo payments-desk@mail-check.example; Delete  src=203.0.113.77\n"
               "10:02 s.mammadli   SetSignature  src=10.20.5.44\n11:30 helpdesk      MailboxLogin  mailbox=support@netlab.local  src=10.20.1.15"),
)

SOC = Soc(
    "Təchizatçının \"yeni bank hesabı\"",
    "Maliyyə şöbəsi təchizatçı \"Kaspian Supply\"dan gələn məktubla 18 400 AZN-i yeni hesaba köçürmək üzrədir. Müdir \"təcili ödənilsin\" deyə məktuba cavab da yazıb. SOC-a şübhə ilə bildiriş gəlir. "
    "Header, gateway, mailbox audit və IdP loglarına baxın: məktub saxtadırmı, hansı hesab ələ keçirilib və nə etmək lazımdır?",
    (
        ("Şübhəli məktubun header-i (sintetik)",
         "Received: from mail.kaspian-suppIy.example (198.51.100.140) by mx-edge.netlab.local; Mon, 14 Dec 2026 10:12:31 +0000\nFrom: \"Kaspian Supply — Mühasibatlıq\" <accounts@kaspian-suppIy.example>\n"
         "Reply-To: accounts@kaspian-suppIy.example\nIn-Reply-To: <a83f1@kaspian-supply.example>\nSubject: RE: Faktura KS-2026/118 — bank rekvizitləri dəyişib\n"
         "Authentication-Results: mx-edge.netlab.local; spf=pass smtp.mailfrom=kaspian-suppIy.example; dkim=pass header.d=kaspian-suppIy.example; dmarc=pass\n"
         "Body: \"...yeni hesab AZ00XXXX0000000000000099... ödəniş bu gün edilməlidir, köhnə hesab bağlanıb...\""),
        ("Təchizatçı reyestri və WHOIS (sintetik)",
         "Legit domen: kaspian-supply.example (2019-dan), əlaqə: +994 12 555 01 18\nkaspian-suppIy.example — qeydiyyat tarixi: 2026-12-11 (3 gün əvvəl), qeydiyyatçı: anonim"),
        ("Mailbox audit — r.aliyev (maliyyə, sintetik)",
         "12-11 02:14 New-InboxRule name='.' condition=from contains 'kaspian-supply.example' action=MoveToFolder 'RSS Feeds'; MarkAsRead  src=203.0.113.77\n"
         "12-11 02:16 MailItemsAccessed folder=Inbox count=212 src=203.0.113.77"),
        ("IdP sign-in log (sintetik)",
         "12-11 02:09 r.aliyev  SUCCESS  src=203.0.113.77  client=IMAP (legacy auth, MFA tətbiq olunmur)\n12-11 01:58–02:08 r.aliyev  FAILED x14  src=203.0.113.77  client=IMAP\n12-14 09:01 r.aliyev  SUCCESS  src=10.20.5.12  client=Browser  MFA=approved"),
    ),
    (
        T("q1", "evidence", "Saxta məktub hansı domendən gəlib?", "kaspian-suppIy.example — kiçik L əvəzinə böyük I; 3 gün əvvəl qeydiyyatdan keçib. Legit domen kaspian-supply.example-dir.", accept=("kaspian-suppiy.example",)),
        T("q2", "evidence", "SPF, DKIM və DMARC pass olduğu halda məktub niyə saxtadır?", "Yoxlamalar hücumçunun öz oxşar domeni üçün keçib — onlar domenin kimə məxsus olduğunu yox, məktubun həmin domendən gəldiyini təsdiqləyir.",
          options=("Pass olduğu üçün saxta deyil", "Yoxlamalar hücumçunun öz oxşar domeni (lookalike) üçün keçib — domen legit təchizatçıya məxsus deyil", "DKIM açarı oğurlanıb", "DMARC səhv işləyir"), correct=1),
        T("q3", "evidence", "Hansı daxili hesab ələ keçirilib?", "r.aliyev — 203.0.113.77-dən IMAP legacy auth ilə (MFA yoxdur) 14 uğursuz cəhddən sonra uğurlu login, gizli qayda və 212 məktubun oxunması.", accept=("r.aliyev",)),
        T("q4", "evidence", "Hücumçu r.aliyev-in qutusunda gizli qaydanı nə üçün yaradıb?", "Legit təchizatçının məktublarını \"RSS Feeds\"-ə köçürüb oxunmuş edir — istifadəçi əsl təchizatçının xəbərdarlıqlarını görməsin, BEC söhbəti gizli qalsın.",
          options=("Spam-ı azaltmaq üçün", "Legit təchizatçının məktublarını gizlətmək — istifadəçi saxta söhbəti fərq etməsin", "Yedəkləmə üçün", "Mailbox-u təmizləmək üçün"), correct=1),
        T("q5", "evidence", "İlk düzgün addımlar?", "Ödənişi dayandırmaq və təchizatçını reyestrdəki telefonla təsdiqləmək; r.aliyev parolu, sessiyalar, qayda; legacy auth söndürmək; domeni bloklamaq; eskalasiya.",
          options=("Ödənişi etmək, sonra yoxlamaq", "Ödənişi dərhal dayandırıb təchizatçını reyestrdəki telefonla təsdiqləmək; r.aliyev-in parolunu sıfırlamaq, sessiyaları və gizli qaydanı silmək; IMAP legacy auth-u söndürmək; kaspian-suppIy.example və 203.0.113.77-ni bloklamaq; bank və rəhbərliyə xəbər, Tier 2-yə eskalasiya",
                   "Yalnız saxta domeni bloklamaq", "Müdirə məktubu silməyi demək"), correct=1),
    ),
    "Hadisəni izah edin: hesab necə ələ keçirilib, hücumçu nə hazırlayıb, saxta məktubu necə tanıdınız (SPF/DKIM/DMARC pass olmasına baxmayaraq), maliyyə riski və 4–5 ilk addım.",
    "12-11 01:58–02:09 arası 203.0.113.77 r.aliyev (maliyyə) hesabına IMAP legacy auth ilə 14 uğursuz, sonra uğurlu login etdi — legacy auth MFA tətbiq etmədiyi üçün parol kifayət idi. 02:14-də gizli qayda yaradıldı: legit kaspian-supply.example məktubları \"RSS Feeds\"-ə köçürülür və oxunmuş edilir; 02:16-da 212 məktub oxundu (təchizatçı yazışmasının öyrənilməsi).\n"
    "Eyni gün kaspian-suppIy.example (böyük I) qeydiyyatdan keçdi. 12-14-də bu domendən, mövcud söhbətin davamı kimi (In-Reply-To), \"bank rekvizitləri dəyişib\" məktubu gəldi. SPF/DKIM/DMARC pass-dır, çünki hücumçu öz domenini düzgün qurub — bu yoxlamalar domenin kimə məxsus olduğunu yox, məktubun həmin domendən gəldiyini sübut edir. Klassik BEC/vendor email compromise; risk 18 400 AZN.\n"
    "Addımlar: 1) ödənişi dərhal dayandırmaq, təchizatçını reyestrdəki telefonla (məktubdakı deyil) təsdiqləmək; 2) r.aliyev-in parolunu sıfırlamaq, bütün sessiyaları ləğv etmək, gizli qaydanı silmək; 3) IMAP/POP legacy auth-u söndürmək, MFA-nı bütün protokollara tətbiq etmək; "
    "4) kaspian-suppIy.example, 198.51.100.140 və 203.0.113.77-ni bloklamaq, eyni domendən digər alıcılara gələn məktubları tapıb silmək; 5) bank, rəhbərlik və hüquq şöbəsinə məlumat, ödəniş proseduruna \"ikinci kanal ilə təsdiq\" qaydası; Tier 2-yə eskalasiya.",
    ("Lookalike domen kaspian-suppIy.example (3 günlük)", "SPF/DKIM/DMARC pass — domen hücumçunundur", "r.aliyev IMAP legacy auth ilə ələ keçib + gizli qayda", "Ödənişi dayandır, telefonla təsdiq, parol/sessiya/qayda, legacy auth Off, eskalasiya"),
)

MODULE = TrackModule(
    key="mail", num=13, category="services", title="E-mail", title_az="E-poçt", icon="✉️",
    summary="MUA/MTA/MDA və ünvan quruluşu, SMTP əmrləri və cavab kodları, POP3 və IMAP, webmail və messencer fərqi, MX ilə məktubun yolu, SPF/DKIM/DMARC, Laboratoriya 7, troubleshooting və break/fix, "
            "header analizi və şübhəli məktubla təhlükəsiz iş, phishing, BEC, spoofing, hesabın ələ keçirilməsi və SOC-da mail logları.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=CAPTURE,
    real_tools=(("Windows CMD", "nslookup -type=mx gmail.com", "Domenin mail serverləri"), ("Windows CMD", "nslookup -type=txt _dmarc.example.com", "Domenin DMARC siyasəti"),
                ("Mail client", "Show original / View source", "Məktub header-i: SPF, DKIM, DMARC nəticələri"), ("Wireshark", "smtp || pop || imap", "Şifrəsiz mail trafiki (yalnız lab)"),
                ("PowerShell", "Get-FileHash fayl -Algorithm SHA256", "Şübhəli qoşmanın hash-i (açmadan)")),
    soc=SOC, platform=(("Learning: Incident Response", "/learning/topics/incident-response"), ("Log Explorer — mail və IdP logları", "/logs")),
)

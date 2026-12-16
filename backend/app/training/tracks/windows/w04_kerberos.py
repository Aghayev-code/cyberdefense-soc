"""Windows Event Logs, module 4: Kerberos and NTLM Authentication (4768, 4769, 4771, 4776, Kerberoasting, AS-REP roasting,
Pass-the-Hash and Pass-the-Ticket indicators). Detection-oriented: attacks are described only as far as needed to recognise
their traces in the logs."""
from __future__ import annotations

from app.training.tracks.build import L, Q, S, T, X
from app.training.tracks.engine import Soc, TrackModule
from app.training.tracks.windows.dc_01_kerberos import DC_01_KERBEROS

# ---------------------------------------------------------------- 1. Kerberos basics

BASICS = L(
    "kerberos-basics", "Kerberos necə işləyir və hansı hadisələri yaradır?",
    "Kerberos domendə əsas autentifikasiya protokoludur. İstifadəçi əvvəl domain controller-dən (KDC) TGT alır (4768), sonra onunla hər servis üçün servis bileti istəyir (4769). Parol şəbəkədə getmir; biletlər isə şifrələnmiş olur.",
    [
        S("Üç mübadilə: AS, TGS, AP",
          "Kerberos-da üç tərəf var: istifadəçi (client), KDC (Key Distribution Center, domain controller-də işləyir) və servis (fayl serveri, SQL və s.).\n"
          "1. AS exchange (Authentication Service): istifadəçi parolundan alınan açarla vaxt damğasını şifrələyib göndərir (pre-authentication). KDC yoxlayır və TGT (Ticket Granting Ticket) verir. DC-də 4768.\n"
          "2. TGS exchange (Ticket Granting Service): istifadəçi TGT-ni göstərib konkret servis üçün servis bileti istəyir. DC-də 4769.\n"
          "3. AP exchange: istifadəçi servis biletini servisə təqdim edir. Servis biletin açarını bildiyi üçün DC-yə müraciət etmədən yoxlayır. Serverdə 4624 (Authentication Package: Kerberos).\n"
          "TGT krbtgt hesabının açarı ilə, servis bileti isə servis hesabının parolundan alınan açarla şifrələnir. Bu detal Kerberoasting-i başa düşmək üçün vacibdir.",
          "TGT binaya giriş kartıdır: bir dəfə qəbulda alırsan. Servis bileti isə hər otaq üçün ayrıca verilən açardır; onu qəbulda giriş kartını göstərib alırsan.",
          table=[["Mərhələ", "Nə baş verir", "Hadisə", "Harada"],
                 ["AS", "TGT sorğusu, pre-authentication", "4768 (uğur), 4771 (səhv parol), 4768 0x6 (istifadəçi yoxdur)", "DC"],
                 ["TGS", "Servis bileti sorğusu", "4769", "DC"],
                 ["Yeniləmə", "TGT-nin müddətinin uzadılması", "4770", "DC"],
                 ["AP", "Servisə giriş", "4624 (Kerberos), 4634", "Servis olan kompüter"]]),
        S("SPN və servis hesabları",
          "Servis bileti istəmək üçün servisin adı lazımdır: Service Principal Name (SPN), məsələn MSSQLSvc/SRV-SQL-01.cdslab.example:1433 və ya cifs/SRV-FS-01.\n"
          "Hər SPN AD-də bir hesaba bağlıdır:\n"
          "• Kompüter hesabına (SRV-FS-01$): parolu 120 simvollu təsadüfi dəyərdir və avtomatik dəyişir.\n"
          "• İstifadəçi tipli servis hesabına (svc_sql): parolu insan təyin edib, çox vaxt illərlə dəyişmir.\n"
          "• gMSA-ya: parolu AD idarə edir, kompüter hesabı kimi güclüdür.\n"
          "4769-da Service Name sahəsi SPN-i deyil, SPN-in bağlı olduğu HESABI göstərir (SRV-FS-01$, svc_sql).",
          "SPN otağın qapısındakı lövhədir (\"SQL serveri\"), arxasında isə həmin otağın açarını saxlayan konkret işçi (hesab) dayanır.",
          code="setspn -L svc_sql\nRegistered ServicePrincipalNames for CN=svc_sql,OU=Service Accounts,OU=CDSLab,DC=cdslab,DC=example:\n        MSSQLSvc/SRV-SQL-01.cdslab.example:1433\n        MSSQLSvc/SRV-SQL-01.cdslab.example",
          note="İnsan parolu olan servis hesabına bağlı SPN-lər Kerberoasting-in əsas hədəfidir: servis biletinin bir hissəsi həmin parolla şifrələnir.", kind="soc"),
        S("Vaxt və Kerberos",
          "Kerberos vaxta həssasdır: client ilə DC arasında saat fərqi standart olaraq 5 dəqiqədən çox olarsa, autentifikasiya uğursuz olur (KRB_AP_ERR_SKEW, 0x25).\n"
          "TGT standart olaraq 10 saat etibarlıdır, 7 gün ərzində yenilənə bilər (4770). Servis biletləri də müddətlidir.\n"
          "Bu, W1-dəki vaxt mövzusu ilə bağlıdır: DC-lər domen üçün vaxt mənbəyidir.",
          "Biletin üstündə \"bu gün 10:00-dan 20:00-a qədər\" yazılıb. Saatın səhvdirsə, nəzarətçi biletini qəbul etməz.",
          note="Kerberos uğurlu hadisələri (4768/4769) çox sayda olur: böyük domendə saatda yüz minlərlə. Ona görə bəzi mühitlərdə yalnız uğursuzluqlar audit olunur (W3-dəki DC-01 kimi). Bu, Kerberoasting kimi hücumları görünməz edir.", kind="warn"),
    ],
    [
        Q("q1", "İstifadəçi fayl serverinə qoşulmaq üçün servis bileti istəyir. DC-də hansı hadisə yazılır?", ["4768", "4769", "4776", "4740"], 1,
          "Servis bileti TGS mübadiləsidir: 4769. TGT isə 4768-dir."),
        Q("q2", "4769-da Service Name: SRV-FS-01$. Bu nədir?",
          ["SPN-in özü", "SPN-in bağlı olduğu hesab: fayl serverinin kompüter hesabı", "İstifadəçi adı", "Domen adı"], 1,
          "4769 SPN-i yox, onun sahibi olan hesabı göstərir. $ ilə bitən ad kompüter hesabıdır."),
        Q("q3", "Servis bileti hansı açarla şifrələnir?",
          ["İstifadəçinin parolu ilə", "Servis hesabının parolundan alınan açarla", "krbtgt açarı ilə", "Şifrələnmir"], 1,
          "Servis bileti servis hesabının açarı ilə şifrələnir ki, servis onu açıb yoxlaya bilsin. TGT isə krbtgt açarı ilə."),
        Q("q4", "İstifadəçinin kompüterinin saatı DC-dən 12 dəqiqə geridədir. Nə baş verəcək?",
          ["Heç nə", "Kerberos autentifikasiyası uğursuz olacaq (0x25 clock skew)", "Hesab bloklanacaq", "NTLM söndürüləcək"], 1,
          "Standart icazə verilən fərq 5 dəqiqədir."),
    ],
)

# ---------------------------------------------------------------- 2. 4768 and result codes

E4768 = L(
    "event-4768", "4768 və 4771: TGT sorğusu, nəticə kodları, şifrələmə növləri",
    "4768 TGT sorğusudur: kim (Account Name), haradan (Client Address), hansı şifrələmə ilə (Ticket Encryption Type) və pre-authentication növü ilə. Uğursuz pre-authentication (səhv parol) 4771-də, mövcud olmayan istifadəçi isə 4768-də Result Code 0x6 ilə görünür.",
    [
        S("4768-in sahələri",
          "4768 hər TGT sorğusunda (adətən hər girişdə və kompüter işə düşəndə) yazılır.",
          "Qəbulda giriş kartı verəndə qeyd olunur: kimə, hansı qapıdan gəlib, kartın növü.",
          table=[["Sahə", "Mənası", "SOC üçün"],
                 ["Account Name (TargetUserName)", "TGT istəyən hesab", "Hesab bu yerdən daxil olmalıdırmı?"],
                 ["Client Address (IpAddress)", "::ffff:10.20.30.47 (IPv4 IPv6 formatında)", "Mənbə; ::1 = DC-nin özü"],
                 ["Result Code (Status)", "0x0 uğur, əks halda xəta", "Cədvəl aşağıda"],
                 ["Ticket Encryption Type", "0x12 AES256, 0x17 RC4 və s.", "Gözlənilməz RC4"],
                 ["Pre-Authentication Type", "2 = parol, 15/16 = smart kart (PKINIT), 0 = pre-auth yoxdur", "0 = AS-REP roasting riski"],
                 ["Ticket Options", "Bilet bayraqları (0x40810010 adi)", "Alət imzası kimi istifadə oluna bilər"]]),
        S("Nəticə (Result / Failure) kodları",
          "Kerberos xəta kodları RFC 4120-dən gəlir. 4768 və 4771-də ən çox görünənlər:",
          "Qəbulun imtina səbəbləri: \"siyahıda yoxsan\", \"parol səhvdir\", \"kartın bloklanıb\", \"saatın düz deyil\".",
          table=[["Kod", "Ad", "Mənası", "Hadisə"],
                 ["0x6", "KDC_ERR_C_PRINCIPAL_UNKNOWN", "Belə istifadəçi yoxdur", "4768 (Audit Failure)"],
                 ["0x12", "KDC_ERR_CLIENT_REVOKED", "Hesab söndürülüb, bloklanıb və ya müddəti bitib", "4768 / 4771"],
                 ["0x17", "KDC_ERR_KEY_EXPIRED", "Parolun müddəti bitib", "4768 / 4771"],
                 ["0x18", "KDC_ERR_PREAUTH_FAILED", "Səhv parol", "4771"],
                 ["0x25", "KRB_AP_ERR_SKEW", "Saat fərqi çoxdur", "4771"],
                 ["0xE", "KDC_ERR_ETYPE_NOTSUPP", "Şifrələmə növü dəstəklənmir (məs. RC4 söndürülüb)", "4768 / 4769"]],
          note="Diqqət: Result Code 0x17 (parolun müddəti bitib) ilə Ticket Encryption Type 0x17 (RC4) eyni rəqəmdir, amma tamamilə fərqli sahələrdir.", kind="warn"),
        S("Şifrələmə növləri",
          "Müasir domendə (Windows Server 2008 funksional səviyyəsindən sonra) biletlər adətən AES ilə şifrələnir. RC4 köhnədir və zəifdir: RC4 açarı birbaşa parolun NT hash-idir.",
          "AES müasir seyf kilididir, RC4 isə köhnə asma kilid: hələ işləyir, amma onu seçən adətən ya çox köhnə qapıdır, ya da kilidi qırmaq istəyən.",
          table=[["Kod", "Alqoritm", "Qiymətləndirmə"],
                 ["0x1, 0x3", "DES", "Çox köhnə, söndürülməlidir; görünürsə tapıntıdır"],
                 ["0x11", "AES128", "Normal"],
                 ["0x12", "AES256", "Normal (ən çox görünən)"],
                 ["0x17", "RC4-HMAC", "Köhnə sistemlər və ya hücum alətləri; servis biletində şübhəli"],
                 ["0x18", "RC4-HMAC-EXP", "Köhnə, zəif"],
                 ["0xFFFFFFFF", "-", "Uğursuz sorğu (bilet verilməyib)"]]),
    ],
    [
        Q("q1", "4768-də Result Code 0x6 nə deməkdir?",
          ["Səhv parol", "Belə istifadəçi adı mövcud deyil", "Hesab bloklanıb", "Uğurlu TGT"], 1,
          "0x6 KDC_ERR_C_PRINCIPAL_UNKNOWN: istifadəçi yoxdur. Bir mənbədən çoxlu 0x6 hesab adlarının yoxlanmasıdır (enumeration)."),
        Q("q2", "Səhv parol Kerberos-da hansı hadisə və kodla görünür?", ["4768 0x6", "4771 0x18", "4769 0x0", "4776 0x0"], 1,
          "Pre-authentication uğursuz olur: 4771 Failure Code 0x18."),
        Q("q3", "Bu sorğuda nə qeyri-adidir?",
          ["Heç nə", "Pre-Authentication Type 0: hesab pre-auth tələb etmir və RC4 bilet verilib", "Client Address IPv6-dır", "Ticket Options"], 1,
          "Pre-auth olmadan istənilən şəxs bu hesab üçün parolla şifrələnmiş cavab ala bilər (AS-REP roasting).",
          context="4768  Account Name: svc_legacy  Client Address: ::ffff:10.20.30.47\n      Result Code: 0x0  Ticket Encryption Type: 0x17  Pre-Authentication Type: 0"),
        Q("q4", "Domendə bütün biletlər 0x12 ilə verilir, bir hesab üçün isə birdən 0x17 görünür. Bu nəyi göstərə bilər?",
          ["Normal davranış", "Köhnə sistem və ya RC4 istəyən alət (Kerberoasting, overpass-the-hash); araşdırılmalıdır", "Parol dəyişib", "Hesab silinib"], 1,
          "Baseline AES-dirsə, RC4 anomaliyadır."),
    ],
)

# ---------------------------------------------------------------- 3. 4769

E4769 = L(
    "event-4769", "4769: servis biletləri və normal həcm",
    "4769 hər servis bileti sorğusunda yazılır və domendə ən çox görünən hadisələrdən biridir. Tək 4769 adətən heç nə demir; SOC üçün vacib olan nümunədir: kim, qısa müddətdə neçə fərqli servis üçün, hansı şifrələmə ilə bilet istəyib.",
    [
        S("4769-un sahələri",
          "Account Name burada user@REALM formatındadır (r.aliyev@CDSLAB.EXAMPLE). Service Name SPN-in sahibi olan hesabdır.",
          "Hər otağın açarı verilərkən qeyd olunur: kimə, hansı otaq üçün, hansı növ açar.",
          table=[["Sahə", "Mənası", "Nümunə"],
                 ["Account Name", "Bileti istəyən", "r.aliyev@CDSLAB.EXAMPLE"],
                 ["Service Name", "SPN-in sahibi olan hesab", "SRV-FS-01$, svc_sql, krbtgt"],
                 ["Client Address", "Mənbə", "::ffff:10.20.30.47"],
                 ["Ticket Options", "Bilet bayraqları", "0x40810000 (adi), 0x40810010"],
                 ["Ticket Encryption Type", "Servis biletinin şifrələnməsi", "0x12 (AES256), 0x17 (RC4)"],
                 ["Failure Code", "0x0 uğur", "0x1B, 0x20, 0x1F (xətalar)"]]),
        S("Normal 4769 nümunələri",
          "Normal iş günü 4769-ları:\n"
          "• İstifadəçi daxil olanda öz kompüteri üçün (WS-FIN-03$) bilet alır.\n"
          "• Xəritələnmiş disk üçün fayl serveri (SRV-FS-01$), GPO və LDAP üçün DC (DC-01$).\n"
          "• Tətbiqlər üçün servis hesabları (svc_sql), amma adətən bu servisi istifadə edən insanlardan və proqramlardan.\n"
          "• Service Name = krbtgt: TGT yeniləmə və ya başqa domen üçün referral.\n"
          "Bütün bunlar AES (0x12) ilə olmalıdır. Kompüter hesabına (X$) gedən biletlər Kerberoasting üçün maraqsızdır, çünki onların parolları sındırıla bilməz.",
          "Gündə yüz dəfə otaq açarı verilir. Diqqət çəkən odur ki, kimsə bir dəqiqədə bütün otaqların açarlarını istəsin.",
          code="09:31:12  4769  t.mammadov@CDSLAB.EXAMPLE  Service=DC-01$       Enc=0x12  10.20.30.62\n09:31:40  4769  t.mammadov@CDSLAB.EXAMPLE  Service=SRV-FS-01$   Enc=0x12  10.20.30.62\n09:33:03  4769  s.huseynli@CDSLAB.EXAMPLE  Service=SRV-FS-01$   Enc=0x12  10.20.30.74"),
        S("4769 xəta kodları və Pass-the-Ticket izləri",
          "Uğursuz 4769-lar azdır və maraqlıdır:\n"
          "• 0x1B (KDC_ERR_MUST_USE_USER2USER), 0xD (KDC_ERR_BADOPTION): bəzən delegasiya səhvləri.\n"
          "• 0x1F (KRB_AP_ERR_BAD_INTEGRITY): bilet yoxlanmadı; saxta bilet ola bilər.\n"
          "• 0x20 (KRB_AP_ERR_TKT_EXPIRED): müddəti bitmiş bilet; adətən zərərsizdir.\n"
          "Pass-the-Ticket (T1550.003) və saxta TGT (\"Golden Ticket\", T1558.001) izləri:\n"
          "• Bir hesab üçün 4769 var, amma həmin mənbədən əvvəlcə 4768 yoxdur (bilet başqa yerdən gətirilib).\n"
          "• Eyni hesabın biletləri eyni anda iki fərqli IP-dən istifadə olunur.\n"
          "• Hesab adı ilə SID uyğun gəlmir və ya mövcud olmayan hesab üçün 4769.\n"
          "Bu izlər tək başına sübut deyil (məs. TGT başqa DC-dən alına bilər): bütün DC-lərin log-ları birlikdə yoxlanmalıdır.",
          "Qəbulda giriş kartı almadan otaq açarı istəyən şəxs ya başqa binadan kart gətirib, ya da kartı saxtadır.",
          note="Golden Ticket-dən sonra krbtgt parolu iki dəfə (replikasiyanı gözləyərək) dəyişdirilir. Bu, böyük insidentdən sonrakı bərpa addımıdır və planlı edilir.", kind="tip"),
    ],
    [
        Q("q1", "Hansı 4769 Kerberoasting baxımından maraqsızdır?",
          ["Service Name: svc_sql, Enc 0x17", "Service Name: SRV-FS-01$, Enc 0x12", "Service Name: svc_backup, Enc 0x17", "Service Name: svc_report, Enc 0x17"], 1,
          "Kompüter hesabının parolu uzun və təsadüfidir, AES ilə şifrələnib: oflayn sındırmaq praktik deyil."),
        Q("q2", "Eyni hesab üçün 4769 var, amma heç bir DC-də həmin mənbədən 4768 yoxdur. Bu nəyi göstərə bilər?",
          ["Normal hal", "Bilet başqa yerdən gətirilib (Pass-the-Ticket) və ya saxta TGT; bütün DC-lər yoxlanmalıdır", "Parol səhvdir", "Hesab bloklanıb"], 1,
          "TGT almadan servis bileti istəmək olmaz. 4768 başqa DC-də də ola bilər, ona görə hamısı yoxlanır."),
        Q("q3", "4769-un həcmi barədə hansı fikir doğrudur?",
          ["Gündə bir neçə dəfə olur", "Çox sayda olur; SOC üçün tək hadisə yox, aqreqasiya (hesab × servis sayı × şifrələmə) vacibdir", "Yalnız hücumda yaranır", "Yalnız DC yenidən başlayanda"], 1,
          "4769 çox səs-küylüdür. Aşkarlama nümunə və aqreqasiya ilə qurulur."),
    ],
)

# ---------------------------------------------------------------- 4. NTLM

NTLM = L(
    "ntlm", "NTLM: 4776 və nə zaman NTLM istifadə olunur?",
    "NTLM köhnə challenge-response protokoludur. Domen hesabı ilə NTLM girişində server istifadəçinin cavabını DC-yə göndərir və DC-də 4776 yazılır. Kerberos mümkün olduğu halda NTLM görünməsi araşdırma tələb edə bilər.",
    [
        S("NTLM necə işləyir?",
          "1. Client serverə qoşulur, server təsadüfi \"challenge\" göndərir.\n"
          "2. Client parolun hash-i ilə challenge-dən \"response\" hesablayır.\n"
          "3. Domen hesabıdırsa, server challenge və response-u DC-yə göndərir (pass-through). DC hash-i bilir və yoxlayır: DC-də 4776, serverdə 4624/4625 (Authentication Package: NTLM).\n"
          "Lokal hesabdırsa, server özü yoxlayır və 4776 serverin öz log-unda yazılır.\n"
          "Vacib nəticə: NTLM-də parolun özü yox, hash-i istifadə olunur. Hash-i olan şəxs parolu bilmədən də autentifikasiya edə bilər: Pass-the-Hash buradan gəlir.",
          "Qapıçı sual verir, sən cavabı gizli düsturla hesablayırsan. Düsturu (hash-i) oğurlayan sənin yerinə cavab verə bilər, hətta sözü (parolu) bilməsə də.",
          table=[["", "Kerberos", "NTLM"],
                 ["DC-də hadisə", "4768, 4769, 4771", "4776"],
                 ["Serverdə 4624", "Authentication Package: Kerberos", "NTLM (NTLM V2 / V1)"],
                 ["Qarşılıqlı autentifikasiya", "Var", "Yoxdur"],
                 ["Hash ilə autentifikasiya", "Overpass-the-hash ilə mümkün", "Birbaşa mümkün (Pass-the-Hash)"]]),
        S("4776 və xəta kodları",
          "4776 \"The computer attempted to validate the credentials for an account\". Sahələri azdır: Logon Account, Source Workstation (müştərinin bildirdiyi ad), Error Code. IP ünvanı yoxdur: IP-ni serverdəki 4624/4625-dən götürmək lazımdır.",
          "DC yalnız \"filan adlı kompüterdən gələn sorğunu yoxladım\" yazır. Hansı IP olduğunu sorğunu göndərən serverin jurnalında axtarmaq lazımdır.",
          table=[["Error Code", "Mənası"],
                 ["0x0", "Uğurlu"],
                 ["0xC0000064", "İstifadəçi yoxdur"],
                 ["0xC000006A", "Səhv parol"],
                 ["0xC0000234", "Hesab bloklanıb"],
                 ["0xC0000072", "Hesab söndürülüb"],
                 ["0xC0000071", "Parolun müddəti bitib"],
                 ["0xC0000193", "Hesabın müddəti bitib"],
                 ["0xC0000224", "Növbəti girişdə parol dəyişməlidir"],
                 ["0xC000006F / 0xC0000070", "İcazəli saat / kompüter xaricində"]]),
        S("Nə zaman NTLM normaldır?",
          "Domendə Kerberos əsasdır, amma NTLM bu hallarda normaldır:\n"
          "• Resursa IP ünvanla qoşulma (\\\\10.20.10.40\\Finance): IP üçün SPN yoxdur.\n"
          "• Lokal hesablar və workgroup kompüterləri.\n"
          "• Domenə qoşulmamış cihazlar: printer/skaner (MFP), Linux servisləri (LNX-BKP-01), köhnə tətbiqlər.\n"
          "• DC əlçatmaz olanda bəzi fallback hallar.\n"
          "Şübhəli NTLM:\n"
          "• İş stansiyasından başqa iş stansiyasına və ya serverə, Kerberos-un işləməli olduğu yerdə.\n"
          "• Admin hesabları ilə NTLM, xüsusən çoxlu kompüterə qısa müddətdə.\n"
          "• NTLM V1 (LmPackageName) müasir mühitdə.\n"
          "NTLM-in harada istifadə olunduğunu öyrənmək üçün NTLM audit siyasəti və Microsoft-Windows-NTLM/Operational log-u (8001–8004) istifadə olunur.",
          "Köhnə açarla qapı açılması bəzi otaqlar üçün normaldır (anbar, printer otağı). Direktorun kabinetinin köhnə açarla açılması isə sual doğurur.",
          note="Baseline: CDS Lab Corp-da NTLM yalnız svc_backup (LNX-BKP-01-dən) və svc_scan (MFP-FL3-01 skanerindən) üçün gözlənilir.", kind="soc"),
    ],
    [
        Q("q1", "Domen hesabı ilə NTLM girişində DC-də hansı hadisə yazılır?", ["4768", "4769", "4776", "4672"], 2,
          "DC response-u yoxlayır və 4776 yazır."),
        Q("q2", "4776-da IP ünvanı yoxdur. Mənbəni necə tapırsınız?",
          ["Tapmaq olmaz", "Source Workstation adı və girilən serverdəki 4624/4625-in IpAddress sahəsi ilə", "4740-dan", "LogonGuid-dən"], 1,
          "4776 yalnız müştərinin bildirdiyi adı göstərir. IP serverin öz hadisəsindədir."),
        Q("q3", "Hansı NTLM istifadəsi ən çox şübhəlidir?",
          ["Skanerin (MFP) svc_scan ilə NTLM-i", "LNX-BKP-01-dən svc_backup NTLM-i", "Admin hesabı ilə 10 dəqiqədə 15 iş stansiyasına NTLM type 3 girişi",
           "\\\\10.20.10.40 ünvanına IP ilə qoşulma"], 2,
          "Çoxlu kompüterə admin hesabı ilə NTLM: Pass-the-Hash ilə lateral movement-in tipik izi."),
        Q("q4", "4776 Error Code 0xC0000224 nə deməkdir?",
          ["Səhv parol", "İstifadəçi növbəti girişdə parolunu dəyişməlidir", "Hesab silinib", "Hash səhvdir"], 1,
          "Bu, adətən yeni hesab və ya admin reset-indən sonra olur."),
        Q("q5", "Bu iki 4776 hadisəsini necə qiymətləndirirsiniz?",
          ["Hər ikisi şübhəlidir", "Hər ikisi baseline-a uyğundur: servis hesabları öz cihazlarından NTLM istifadə edir", "Skaner ələ keçib", "NTLM V1 istifadə olunur"], 1,
          "svc_backup LNX-BKP-01-dən, svc_scan MFP-FL3-01 skanerindən: hər ikisi gözlənilən mənbə və protokoldur.",
          context="09:30:05  4776  Logon Account: svc_backup  Source Workstation: LNX-BKP-01  Error Code: 0x0\n09:34:10  4776  Logon Account: svc_scan    Source Workstation: MFP-FL3-01  Error Code: 0x0"),
    ],
)

# ---------------------------------------------------------------- 5. Kerberoasting

ROAST = L(
    "kerberoasting", "Kerberoasting (T1558.003): servis hesablarının parollarının oğurlanması",
    "İstənilən domen istifadəçisi istənilən SPN üçün servis bileti ala bilər. Biletin bir hissəsi servis hesabının parolu ilə şifrələnir; hücumçu bileti götürüb parolu oflayn sındırmağa çalışır. Log-da bu, bir hesabdan qısa müddətdə bir neçə servis hesabı üçün RC4 (0x17) 4769 kimi görünür.",
    [
        S("Hücumun məntiqi (müdafiəçi baxışı)",
          "1. Hücumçunun hər hansı domen hesabı var (burada spraying ilə ələ keçirilmiş r.aliyev).\n"
          "2. AD-dən insan parolu olan servis hesablarının SPN-lərini sorğulayır (LDAP sorğusu, adi istifadəçi üçün icazəlidir).\n"
          "3. Hər SPN üçün servis bileti istəyir (4769), çox vaxt RC4 ilə, çünki RC4 bileti daha tez sındırılır.\n"
          "4. Biletləri öz kompüterinə çıxarıb parolu oflayn sındırmağa çalışır: DC-də və serverlərdə bu mərhələ heç bir iz qoymur.\n"
          "5. Parol zəifdirsə (qısa, köhnə, lüğətdə olan), servis hesabı ələ keçir. Servis hesabları çox vaxt yüksək hüquqludur.\n"
          "Bu hücumda heç bir uğursuz giriş yoxdur: hamısı uğurlu, \"normal\" 4769-dır. Ona görə lockout və 4625 qaydaları onu görmür.",
          "Hər işçi seyf otağının kilidinin modelini soruşa bilər. Hücumçu kilidin modelini götürüb evdə sakit-sakit açar uyğunlaşdırır: binada heç kim bunu görmür.",
          table=[["Mərhələ", "Görünürmü?", "Harada"],
                 ["SPN-lərin LDAP ilə sorğulanması", "Adətən yox (LDAP auditi tələb edir)", "DC (1644, xüsusi konfiqurasiya)"],
                 ["Servis biletləri", "Bəli, əgər 4769 uğurları audit olunursa", "DC 4769"],
                 ["Oflayn sındırma", "Yox", "Hücumçunun kompüteri"],
                 ["Servis hesabının sonradan istifadəsi", "Bəli", "DC 4768/4776, serverlərdə 4624"]]),
        S("Aşkarlama",
          "Ən etibarlı əlamətlər:\n"
          "• 4769 Ticket Encryption Type 0x17 (RC4), Service Name kompüter hesabı ($) DEYİL və krbtgt deyil, domendə AES əsasdır.\n"
          "• Bir hesab qısa müddətdə (məs. 1 dəqiqə) 3+ fərqli servis hesabı üçün bilet istəyir.\n"
          "• Bileti istəyən hesab adi istifadəçidir və bu servislərdən normalda istifadə etmir (mühasib SQL servis hesabının biletini niyə istəyir?).\n"
          "• Mənbə qeyri-adi kompüterdir (hesabın öz iş stansiyası deyil).\n"
          "• Honey SPN: heç vaxt istifadə olunmayan saxta servis hesabı yaradılır; onun üçün hər 4769 alertdir.\n"
          "Yanlış həyəcanlar: köhnə tətbiqlər RC4 istəyə bilər; onları baseline-a salın və AES-ə keçirin.",
          "Bir şəxsin bir dəqiqədə üç fərqli seyf otağının açarını istəməsi, özü də köhnə tip açarları, həmin şəxs bu otaqlarda heç vaxt işləməyibsə.",
          code="SIEM pseudo-qayda:\n  EventID = 4769 AND TicketEncryptionType = 0x17\n  AND ServiceName NOT ENDS WITH \"$\" AND ServiceName != \"krbtgt\"\n  | group by TargetUserName, IpAddress within 5m\n  | where distinct(ServiceName) >= 3"),
        S("Qarşısının alınması",
          "• Servis hesabları üçün gMSA (parolu AD idarə edir, 240 bitlik təsadüfi).\n"
          "• gMSA mümkün deyilsə, 25+ simvollu təsadüfi parol və müntəzəm dəyişmə.\n"
          "• Servis hesablarında RC4-ü söndürmək (msDS-SupportedEncryptionTypes = AES), domendə RC4-ün tədricən ləğvi.\n"
          "• Servis hesablarına minimum hüquq: Domain Admins və ya Backup Operators üzvlüyü olmamalıdır.\n"
          "• Lazımsız SPN-ləri silmək.\n"
          "Kerberoasting aşkarlananda: hədəf olan BÜTÜN servis hesablarının parolları dərhal dəyişdirilir, çünki hücumçu onları vaxt keçdikcə sındıra bilər.",
          "Seyfin kilidi elə olmalıdır ki, modelini bilsən də, açar uyğunlaşdırmaq illər çəksin.",
          note="Parolu 2019-dan dəyişməyən, 10 simvollu servis hesabı Kerberoasting üçün ideal hədəfdir. AD-də pwdLastSet atributunu yoxlayın.", kind="warn"),
    ],
    [
        Q("q1", "Kerberoasting üçün hücumçuya nə lazımdır?",
          ["Domain Admin hüququ", "Hər hansı bir domen hesabı", "DC-yə fiziki giriş", "Servis hesabının parolu"], 1,
          "İstənilən autentifikasiya olunmuş istifadəçi servis bileti istəyə bilər."),
        Q("q2", "Bu nümunə nədir?",
          ["Normal iş", "Kerberoasting: bir hesabdan bir neçə saniyədə üç servis hesabı üçün RC4 bilet", "Pass-the-Hash", "Brute force"], 1,
          "Bir hesab, qısa müddət, insan tipli servis hesabları, RC4: klassik Kerberoasting.",
          context="09:36:01.204  4769  r.aliyev@CDSLAB.EXAMPLE  Service=svc_sql     Enc=0x17  ::ffff:10.20.30.47\n09:36:01.512  4769  r.aliyev@CDSLAB.EXAMPLE  Service=svc_report  Enc=0x17  ::ffff:10.20.30.47\n09:36:01.809  4769  r.aliyev@CDSLAB.EXAMPLE  Service=svc_backup  Enc=0x17  ::ffff:10.20.30.47"),
        Q("q3", "Niyə lockout və uğursuz giriş qaydaları Kerberoasting-i görmür?",
          ["Çünki hücum gecə olur", "Çünki bütün sorğular uğurlu 4769-dır, parol sındırılması isə oflayn edilir", "Çünki NTLM istifadə olunur", "Çünki hesab bloklanır"], 1,
          "Sındırma hücumçunun kompüterində edilir; DC yalnız uğurlu bilet sorğularını görür."),
        Q("q4", "Kerberoasting aşkarlandı. Ən vacib cavab tədbiri hansıdır?",
          ["Heç nə, çünki parol hələ sındırılmayıb", "Hədəf olan bütün servis hesablarının parollarını dərhal dəyişmək (və mənbəni təcrid etmək)",
           "Yalnız r.aliyev-in parolunu dəyişmək", "DC-ni yenidən başlatmaq"], 1,
          "Biletlər artıq hücumçudadır; sındırılma istənilən vaxt baş verə bilər. Parolların dəyişdirilməsi biletləri faydasız edir."),
    ],
)

# ---------------------------------------------------------------- 6. AS-REP roasting and username probing

ASREP = L(
    "asrep", "AS-REP roasting (T1558.004) və istifadəçi adlarının yoxlanması",
    "Hesabda \"Do not require Kerberos preauthentication\" aktivdirsə, istənilən şəxs (hətta hesabsız) onun üçün TGT cavabı alıb parolunu oflayn sındırmağa çalışa bilər. Log-da bu, 4768 Pre-Authentication Type 0 kimi görünür. Hesab adlarının yoxlanması isə 4768 Result Code 0x6 kimi görünür.",
    [
        S("Pre-authentication niyə vacibdir?",
          "Normalda istifadəçi TGT istəyəndə vaxt damğasını öz parolu ilə şifrələyib göndərir (Pre-Authentication Type 2). KDC yalnız düzgün şifrələnmiş sorğuya cavab verir.\n"
          "\"Don't Require Preauth\" (UF_DONT_REQUIRE_PREAUTH) bayrağı olan hesab üçün KDC yoxlamadan cavab qaytarır və cavabın bir hissəsi hesabın parolu ilə şifrələnir. Hücumçu bu cavabı oflayn sındırmağa çalışır.\n"
          "Bu bayraq çox köhnə sistemlər üçün idi və bu gün demək olar ki, heç vaxt lazım deyil. W3-də öyrəndiniz: 4738-də \"'Don't Require Preauth' - Enabled\" görünməsi alert olmalıdır.",
          "Qəbulda vəsiqə soruşulmadan, sadəcə adı deyən hər kəsə həmin işçinin seyfinin kilidli qutusu verilir.",
          code="4768  Account Name: svc_legacy\n      Client Address: ::ffff:10.20.30.47\n      Result Code: 0x0\n      Ticket Encryption Type: 0x17\n      Pre-Authentication Type: 0      <- pre-auth olmadan verilib"),
        S("İstifadəçi adlarının yoxlanması",
          "Kerberos KDC mövcud olmayan istifadəçiyə (0x6) və mövcud, amma pre-auth tələb edən istifadəçiyə fərqli cavab verir. Hücumçu alətlər bundan istifadə edərək parol göndərmədən hansı adların mövcud olduğunu yoxlayır (T1087.002 Account Discovery: Domain Account).\n"
          "İzlər:\n"
          "• Bir mənbədən qısa müddətdə çoxlu 4768 Result Code 0x6 (admin, backup, sqladmin...).\n"
          "• Mövcud adlar üçün isə uğursuzluq yazılmaya bilər (parol göndərilmir): yalnız 0x6-lar görünür.\n"
          "• Ümumi adlar siyahısı: admin, administrator, backup, test, sql, svc...\n"
          "Lockout-a təsir etmir, çünki parol yoxlanmır.",
          "Kimsə qəbulda bir-bir soruşur: \"Admin burda işləyir? Backup? Sqladmin?\" Mövcud olmayan adlara \"belə adam yoxdur\" deyilir və bu qeyd olunur.",
          note="4768 uğursuzluqlarını (0x6) audit etmək ucuzdur və enumeration-u görməyə imkan verir. W3-dəki DC-01-də uğursuzluqlar audit olunurdu.", kind="tip"),
        S("Aşkarlama və qarşısının alınması",
          "Aşkarlama:\n"
          "• 4768 Pre-Authentication Type = 0: demək olar ki, həmişə araşdırılmalıdır (köhnə sistem istisnadırsa, sənədləşdirilməlidir).\n"
          "• 4768 0x6 bir mənbədən 3+ dəfə qısa müddətdə.\n"
          "• Eyni mənbədən 0x6, sonra pre-auth=0 hesab üçün uğurlu 4768: kəşfiyyat → AS-REP roasting.\n"
          "Qarşısının alınması:\n"
          "• Bütün hesablarda pre-auth tələbini aktiv saxlamaq; mütəmadi yoxlama:\n"
          "  Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'\n"
          "• Belə hesablar lazım olsa, uzun təsadüfi parol.\n"
          "• Köhnə hesabları (svc_legacy kimi) söndürmək.",
          "Vəsiqəsiz giriş icazəsi olan hər qapı siyahıda olmalı və hər açılışı alert yaratmalıdır."),
    ],
    [
        Q("q1", "AS-REP roasting üçün hücumçuya nə lazımdır?",
          ["Domain Admin", "Pre-auth tələb etməyən hesabın adı (domen hesabı olmasa belə)", "Servis biletləri", "DC-nin parolu"], 1,
          "Pre-auth olmadığı üçün hücumçunun öz hesabı olmadan da cavab almaq mümkündür."),
        Q("q2", "Log-da AS-REP roasting necə görünür?", ["4769 0x17", "4768 Pre-Authentication Type 0", "4771 0x18", "4776 0xC000006A"], 1,
          "Pre-auth olmadan verilmiş TGT cavabı: 4768 PreAuthType 0."),
        Q("q3", "Bu nümunə nədir?",
          ["Brute force", "Hesab adlarının yoxlanması (enumeration)", "Kerberoasting", "Normal giriş"], 1,
          "Mövcud olmayan ümumi adlar üçün ardıcıl 0x6: kəşfiyyat.",
          context="09:36:30.118  4768  admin     Result 0x6  ::ffff:10.20.30.47\n09:36:30.402  4768  backup    Result 0x6  ::ffff:10.20.30.47\n09:36:30.690  4768  sqladmin  Result 0x6  ::ffff:10.20.30.47"),
    ],
)

# ---------------------------------------------------------------- 7. Pass-the-Hash and related

PTH = L(
    "pth", "Pass-the-Hash, Overpass-the-Hash və Pass-the-Ticket göstəriciləri",
    "Hücumçu parolun özü əvəzinə onun hash-ini (NTLM) və ya oğurlanmış Kerberos biletini istifadə edə bilər. Bu hücumların izləri dolayıdır: gözlənilməz protokol, gözlənilməz mənbə, gözlənilməz şifrələmə və bir hesabın eyni anda bir neçə yerdə görünməsi.",
    [
        S("Üç texnika",
          "MITRE T1550 Use Alternate Authentication Material:",
          "Açarın surəti (hash) və ya başqasının giriş kartı (bilet) ilə qapı açmaq: qapı fərqi bilmir, amma jurnalda qəribəliklər qalır.",
          table=[["Texnika", "Nə istifadə olunur", "Tipik izlər"],
                 ["Pass-the-Hash (T1550.002)", "NT hash ilə NTLM autentifikasiyası", "Hədəfdə 4624 type 3 NTLM (Kerberos gözlənilən yerdə), DC-də 4776; mənbədə 4624 type 9 + 4648"],
                 ["Overpass-the-Hash (T1550.002)", "NT hash ilə Kerberos TGT almaq", "4768 RC4 (0x17) hesab üçün, adətən AES istifadə edən hesabda"],
                 ["Pass-the-Ticket (T1550.003)", "Oğurlanmış Kerberos bileti", "4769 / 4624 Kerberos, amma həmin mənbədən 4768 yoxdur; eyni bilet iki IP-dən"]]),
        S("Mənbə kompüterdə izlər",
          "Hash ilə yeni proses başladan bəzi alətlər mənbə kompüterdə bu izləri qoyur:\n"
          "• 4624 Logon Type 9 (NewCredentials), Logon Process: seclogo, və eyni anda 4648 (explicit credentials).\n"
          "• Type 9 normalda \"runas /netonly\" ilə yaranır; adi istifadəçilərdə nadirdir.\n"
          "• Sysmon 10 (lsass.exe-yə proses girişi) hash oğurluğunu göstərə bilər (W7).\n"
          "Hədəfdə isə hər şey adi şəbəkə girişi kimi görünür: ona görə korrelyasiya lazımdır.",
          "Saxta açarı düzəldən şəxs öz evində iz qoyur (alətlər, ovuntu). Qapının özündə isə adi açılış kimi görünür.",
          code="Mənbə (WS-FIN-07):\n  4624  LogonType=9  LogonProcessName=seclogo  TargetUserName=a.karimova\n        TargetOutboundUserName=adm.user  TargetOutboundDomainName=CDSLAB\n  4648  Account Whose Credentials Were Used: adm.user\n\nHədəf (SRV-FS-01):\n  4624  LogonType=3  AuthenticationPackageName=NTLM  TargetUserName=adm.user  IpAddress=10.20.30.47"),
        S("Göstəriciləri kontekstdə oxumaq",
          "Bu göstəricilərin heç biri tək başına sübut deyil:\n"
          "• NTLM-in çox normal səbəbləri var (IP ilə qoşulma, köhnə cihazlar).\n"
          "• RC4 köhnə tətbiqlərdən gələ bilər.\n"
          "• 4768-in olmaması başqa DC-dən TGT alınması ilə izah oluna bilər.\n"
          "Güclü siqnal birləşmədən yaranır: imtiyazlı hesab + qeyri-adi mənbə + gözlənilməz protokol/şifrələmə + qısa müddətdə çoxlu hədəf. "
          "Baseline (hesab normalda haradan, hansı protokolla daxil olur) olmadan bu siqnalları ayırmaq çətindir.",
          "Bir qəribəlik təsadüf ola bilər. Eyni anda dörd qəribəlik isə artıq iz deməkdir.",
          note="Lokal Administrator hesabı ilə bir neçə iş stansiyasına NTLM girişləri, eyni parol hər yerdə istifadə olunubsa (LAPS yoxdursa), Pass-the-Hash ilə yayılmanın klassik nümunəsidir.", kind="soc"),
    ],
    [
        Q("q1", "Hansı əlamət Overpass-the-Hash-ə uyğundur?",
          ["4768 AES256, hesabın öz kompüterindən", "4768 RC4 (0x17) AES istifadə edən adi hesab üçün, qeyri-adi mənbədən", "4776 svc_scan-dan", "4740"], 1,
          "Hash (RC4 açarı) ilə TGT alınanda şifrələmə RC4 olur."),
        Q("q2", "Mənbə kompüterdə 4624 Logon Type 9, Logon Process seclogo və 4648 eyni anda görünür. Bu nəyi göstərə bilər?",
          ["Kilid ekranının açılması", "runas /netonly və ya hash ilə yeni kredensiallarla proses başladılması", "Servisin başlaması", "RDP"], 1,
          "Type 9 NewCredentials-dır. Adi istifadəçidə gözlənilmirsə, Pass-the-Hash alətinin izi ola bilər."),
        Q("q3", "Bu göstəricilərdən hansı tək başına ən zəifdir?",
          ["Admin hesabı ilə 15 iş stansiyasına 10 dəqiqədə NTLM", "Bir 4624 NTLM type 3 girişi fayl serverinə", "Eyni TGT-nin iki fərqli IP-dən istifadəsi", "Type 9 seclogo + 4648 adi istifadəçidə"], 1,
          "Tək NTLM girişi çox vaxt normaldır (IP ilə qoşulma və s.). Digərləri daha güclü siqnallardır."),
        Q("q4", "SRV-FS-01-də bu giriş görünür. adm.t.mammadov normalda yalnız WS-IT-02-dən Kerberos ilə daxil olur. Ən uyğun fərziyyə hansıdır?",
          ["Normal admin işi", "Hash ilə NTLM autentifikasiyası (Pass-the-Hash) ola bilər: mənbə və protokol baseline-dan kənardır", "Kilid ekranı", "Servis başladılıb"], 1,
          "İmtiyazlı hesab + kompromis olunmuş iş stansiyası + gözlənilməz NTLM: Pass-the-Hash fərziyyəsi yoxlanmalıdır (mənbədə type 9 + 4648, digər hədəflər).",
          context="4624  Logon Type: 3  Account Name: adm.t.mammadov\n      Authentication Package: NTLM  Package Name (NTLM only): NTLM V2\n      Source Network Address: 10.20.30.47"),
    ],
)

# ---------------------------------------------------------------- 8. Baselines

BASELINE = L(
    "kerberos-baseline", "Baseline: hansı autentifikasiya normaldır?",
    "Kerberos və NTLM hadisələri çox olduğu üçün anomaliyaları yalnız baseline ilə tapmaq olar: hesab normalda haradan, hansı protokolla, hansı şifrələmə ilə və hansı servislərə daxil olur.",
    [
        S("Hesab növlərinə görə baseline",
          "CDS Lab Corp üçün nümunə baseline:",
          "Hər işçinin adi marşrutu var. Marşrutdan kənara çıxmaq dərhal görünür.",
          table=[["Hesab", "Gözlənilən mənbə", "Protokol / şifrələmə", "Gözlənilən servislər"],
                 ["İstifadəçilər (r.aliyev)", "Öz iş stansiyası (WS-FIN-03)", "Kerberos, AES", "Öz kompüteri, SRV-FS-01$, DC-01$"],
                 ["IT admin (t.mammadov)", "WS-IT-02", "Kerberos, AES", "DC-01$, serverlər"],
                 ["svc_backup", "LNX-BKP-01", "NTLM", "SRV-FS-01 (backup)"],
                 ["svc_scan", "MFP-FL3-01 (skaner)", "NTLM", "Skan qovluğu"],
                 ["svc_sql / svc_report", "SRV-SQL-01", "Kerberos, AES", "SQL, reporting"],
                 ["svc_legacy", "Heç yerdən (köhnə, istifadə olunmur)", "—", "—"]]),
        S("Anomaliya siyahısı",
          "• Hesab baseline-da olmayan mənbədən TGT alır (svc_backup WS-FIN-07-dən).\n"
          "• Servis hesabı Kerberos istifadə edir, baseline-da isə yalnız NTLM var (və ya əksinə).\n"
          "• Eyni istifadəçinin TGT-ləri qısa müddətdə iki fərqli kompüterdən.\n"
          "• AES baseline-ında RC4 biletləri.\n"
          "• İstifadə olunmayan (dormant) hesab üçün hər hansı 4768.\n"
          "• Pre-auth=0 ilə 4768.\n"
          "• Gecə saatlarında insan hesablarının TGT-ləri.\n"
          "Hər anomaliya \"niyə?\" sualı ilə yoxlanır: dəyişiklik tiketi, yeni sistem, istifadəçinin səfəri və s.",
          "Gecə saat üçdə mühasibin kartı ilə serverlər otağına giriş: kart doğrudur, amma marşrut yanlışdır."),
        S("Yanlış həyəcanları azaltmaq",
          "• Yeni işçinin ilk günü: bir neçə 4771 0x18 (parolu səhv yazmaq) normaldır, ardınca uğurlu 4768 gəlirsə.\n"
          "• İstifadəçi iclasdan qayıdıb öz kompüterindən daxil olur: eyni hesab, fərqli vaxtda, fərqli (amma onun) kompüterindən.\n"
          "• Köhnə tətbiqlərin RC4 sorğuları: siyahıya alınıb AES-ə keçirilir, keçənə qədər istisna kimi sənədləşdirilir.\n"
          "• VPN və DHCP: IP dəyişə bilər; IP-ni həmin vaxt üçün DHCP log-u ilə kompüterə bağlayın.\n"
          "Bu modulun laboratoriyasında həm hücum, həm də bu cür normal hadisələr var: hər birini ayırd edə bilməlisiniz.",
          "Hər səs oğru deyil: bəzən sadəcə yeni işçi qapını səhv açardan istifadə edir.",
          note="Eyni hesab (r.aliyev) həm hücumçunun kompüterindən, həm də öz kompüterindən görünə bilər. Hansının hücumçu olduğunu mənbə, vaxt və nə istənildiyi (hansı servislər) göstərir.", kind="soc"),
    ],
    [
        Q("q1", "svc_backup baseline-da yalnız LNX-BKP-01-dən NTLM istifadə edir. 10:04-də WS-FIN-07-dən Kerberos TGT alır. Nəticə?",
          ["Normal", "Anomaliya: qeyri-adi mənbə və protokol; hesab ələ keçirilmiş ola bilər", "Skaner xətası", "DC xətası"], 1,
          "Servis hesabı öz serverindən kənarda istifadə olunmamalıdır."),
        Q("q2", "n.qasimova (yeni işçi) üçün 4771 0x18, 14 saniyə sonra eyni kompüterdən uğurlu 4768. Nəticə?",
          ["Brute force", "Yeni işçi parolu bir dəfə səhv yazıb: normal", "AS-REP roasting", "Kerberoasting"], 1,
          "Bir səhv, ardınca öz kompüterindən uğur: istifadəçi səhvi."),
        Q("q3", "r.aliyev üçün iki 4768: 09:35:58 10.20.30.47-dən, 09:44:20 10.20.30.43-dən. Hansı daha çox şübhəlidir?",
          ["09:44 (WS-FIN-03, onun öz kompüteri)", "09:35 (WS-FIN-07, kompromis olunmuş başqasının kompüteri, iclas vaxtı)", "Hər ikisi normaldır", "Hər ikisi hücumdur"], 1,
          "WS-FIN-03 onun kompüteridir. WS-FIN-07-dən gələn sorğu və ardınca RC4 servis biletləri hücumçuya aiddir."),
    ],
)

# ---------------------------------------------------------------- 9. Workflow

WORKFLOW = L(
    "kerberos-workflow", "Kerberos alertini araşdırmaq: Kerberoasting-dən hesabın istifadəsinə qədər",
    "Kerberoasting alertində sual yalnız \"biletlər istənilibmi?\" deyil, həm də \"hansı hesablar risk altındadır və onlardan artıq istifadə olunubmu?\" sualıdır. Araşdırma bilet sorğusundan servis hesablarının sonrakı fəaliyyətinə qədər davam edir.",
    [
        S("Addımlar",
          "1. Sorğu edən hesab və mənbə: 4769-da TargetUserName və IpAddress. Hesabın öz kompüteridirmi?\n"
          "2. Hədəf servis hesabları: hansı Service Name-lər, hansı şifrələmə? Kompüter hesablarını ($) çıxarın.\n"
          "3. Hər servis hesabı üçün risk: parolun yaşı (pwdLastSet), qrup üzvlüyü (W3), gMSA-dırmı?\n"
          "4. Kontekst: eyni mənbədən başqa kəşfiyyat (4768 0x6, pre-auth=0)?\n"
          "5. Sonrakı istifadə: hədəf servis hesabları üçün baseline-dan kənar 4768/4776, serverlərdə 4624.\n"
          "6. Nəticə və tədbirlər: parolların dəyişdirilməsi, mənbənin təcridi, RC4-ün söndürülməsi, istifadə olunubsa, servis hesabının girdiyi sistemlərin araşdırılması.",
          "Seyf açarı modelinin oğurlandığını bilmək kifayət deyil: hansı seyflərin modeli götürülüb və onlardan hansısa artıq açılıbmı?",
          table=[["Sual", "Hadisə / mənbə"],
                 ["Kim istədi, haradan?", "4769 TargetUserName, IpAddress"],
                 ["Hansı hesablar hədəfdə?", "4769 ServiceName (X$ olmayanlar), Enc 0x17"],
                 ["Nə qədər risklidir?", "AD: pwdLastSet, memberOf, gMSA"],
                 ["Başqa kəşfiyyat?", "4768 0x6, 4768 PreAuthType 0"],
                 ["Hesab istifadə olunub?", "4768 / 4776 / 4624 baseline-dan kənar"]]),
        S("PowerShell ilə RC4 biletlərini tapmaq",
          "DC-də son bir saatın RC4 servis biletləri (yalnız oxuyur):",
          "Saatlarla jurnal oxumaq əvəzinə bir sorğu ilə şübhəli açarları siyahıya almaq.",
          code="Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769; StartTime=(Get-Date).AddHours(-1)} | ForEach-Object {\n"
               "  $x = [xml]$_.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }\n"
               "  if ($d.TicketEncryptionType -eq '0x17' -and $d.ServiceName -notlike '*$' -and $d.ServiceName -ne 'krbtgt') {\n"
               "    [pscustomobject]@{ Time = $_.TimeCreated; User = $d.TargetUserName; Service = $d.ServiceName; Ip = $d.IpAddress }\n"
               "  }\n"
               "} | Group-Object User, Ip | Select-Object Count, Name, @{n='Services';e={($_.Group.Service | Sort-Object -Unique) -join ', '}}"),
        S("Kontekst: bu hekayədə",
          "W1-dən bəri izlədiyiniz zəncir:\n"
          "• W1: WS-FIN-07-də phishing → PowerShell → beaconing.\n"
          "• W2: WS-FIN-07-dən SRV-FS-01-ə spraying, r.aliyev ələ keçir.\n"
          "• W3: Kerberos brute force, iki hesab bloklanır; hesab dəyişikliyi yoxdur.\n"
          "• W4: r.aliyev ilə Kerberoasting, enumeration, AS-REP roasting, sonra svc_backup-ın istifadəsi.\n"
          "Hər modul əvvəlkinin sualına cavab verir və yeni sual açır: svc_backup ilə nə edildi? Bu, sonrakı modulların (proseslər, PowerShell, Sysmon) mövzusudur.",
          "Hər fəsil əvvəlkinin davamıdır: oğru əvvəl qapını açdı, sonra kart oğurladı, indi isə seyflərin açarlarını axtarır.",
          note="Servis hesabının ələ keçməsi insidentin miqyasını dəyişir: svc_backup-ın hüquqları (məs. Backup Operators) insidentin şiddətini müəyyən edir.", kind="warn"),
    ],
    [
        Q("q1", "Kerberoasting araşdırmasında bileti istənilən servis hesabları üçün ilk yoxlanacaq atribut hansıdır?",
          ["Display Name", "Parolun yaşı (pwdLastSet) və qrup üzvlüyü", "Home Drive", "Logon Hours"], 1,
          "Köhnə parol sındırılma ehtimalını, qrup üzvlüyü isə mümkün zərəri göstərir."),
        Q("q2", "Kerberoasting-dən 30 dəqiqə sonra hədəf servis hesabı qeyri-adi mənbədən TGT alır. Bu nə deməkdir?",
          ["Heç nə", "Parol çox güman ki, oflayn sındırılıb və hesab istifadə olunur", "Bilet müddəti bitib", "Yeni işçi"], 1,
          "Bilet sorğusu → baseline-dan kənar istifadə ardıcıllığı hesabın ələ keçdiyini göstərir."),
        Q("q3", "Hansı tədbir Kerberoasting-ə qarşı uzunmüddətli həlldir?",
          ["Lockout həddini azaltmaq", "Servis hesablarını gMSA-ya keçirmək və RC4-ü söndürmək", "4769 auditini söndürmək", "Bütün SPN-ləri adi istifadəçilərə vermək"], 1,
          "gMSA parolları sındırılmaz uzunluqdadır; RC4-ün söndürülməsi sındırmanı daha da çətinləşdirir."),
    ],
)

LESSONS = (BASICS, E4768, E4769, NTLM, ROAST, ASREP, PTH, BASELINE, WORKFLOW)

# ---------------------------------------------------------------- Lab on DC-01 (Kerberos slice)

LAB = (
    T("l1", "events", "Neçə servis bileti (4769) RC4 (Ticket Encryption Type 0x17) ilə verilib?",
      "Üç: svc_sql, svc_report və svc_backup üçün, 09:36:01 UTC-də, bir saniyə ərzində. Qalan bütün 4769-lar 0x12 (AES256) ilə verilib.",
      accept=("3", "üç"), hint="Event IDs: 4769, Find: 0x17.", level="beginner"),
    T("l2", "events", "Həmin RC4 biletlərini hansı hesab istəyib? (hesab adı)",
      "r.aliyev@CDSLAB.EXAMPLE. Bu hesab W2-də spraying ilə ələ keçirilmişdi.",
      accept=("r.aliyev", "r.aliyev@CDSLAB.EXAMPLE", "CDSLAB\\r.aliyev"), hint="4769-da Account Information → Account Name.", level="beginner"),
    T("l3", "events", "RC4 biletləri hansı IP ünvandan istənilib?",
      "::ffff:10.20.30.47 = WS-FIN-07 (a.karimova-nın kompromis olunmuş kompüteri), r.aliyev-in öz kompüteri (WS-FIN-03, 10.20.30.43) deyil.",
      accept=("10.20.30.47", "::ffff:10.20.30.47"), hint="Network Information → Client Address.", level="beginner"),
    T("l4", "events", "Hansı hesab pre-authentication olmadan TGT alıb (Pre-Authentication Type 0)?",
      "svc_legacy: 4768 09:36:40 UTC, Pre-Authentication Type 0, Ticket Encryption Type 0x17, mənbə 10.20.30.47. Bu, AS-REP roasting-dir (T1558.004).",
      accept=("svc_legacy", "CDSLAB\\svc_legacy"), hint="Event IDs: 4768 və hadisələri bir-bir açın, Pre-Authentication Type-a baxın.", level="intermediate"),
    T("l5", "events", "09:36:30-da (UTC) admin, backup, sqladmin üçün 4768 Result Code 0x6 var. Bu nədir?",
      "0x6 KDC_ERR_C_PRINCIPAL_UNKNOWN: belə istifadəçi yoxdur. Üç ümumi ad bir saniyədə eyni mənbədən: hesab adlarının yoxlanması (T1087.002), parol göndərilmədən.",
      options=("Mövcud olmayan ümumi adların yoxlanması (enumeration)", "Səhv parollar (brute force)", "Bloklanmış hesablar", "Uğurlu girişlər"),
      correct=0, level="intermediate"),
    T("l6", "events", "Bu DC-də normal istifadəçilərin biletləri hansı şifrələmə ilə verilir?",
      "0x12 (AES256-CTS-HMAC-SHA1-96): t.mammadov, n.qasimova, s.huseynli, f.guliyev və r.aliyev-in öz kompüterindən gələn biletləri. RC4 yalnız WS-FIN-07-dən gələn sorğularda var.",
      options=("0x12 (AES256)", "0x17 (RC4)", "0x3 (DES)", "Şifrələnmir"), correct=0, level="intermediate"),
    T("l7", "events", "RC4 bileti istənilən servis hesablarından hansı sonradan WS-FIN-07-dən istifadə olunub? (hesab adı)",
      "svc_backup: 10:04:12 UTC 4768 (TGT) ::ffff:10.20.30.47-dən, ardınca SRV-FS-01$ üçün 4769. Baseline-da svc_backup yalnız LNX-BKP-01-dən NTLM (4776) istifadə edir.",
      accept=("svc_backup", "CDSLAB\\svc_backup"), hint="Find: 10.20.30.47, saat 10:04-ə (UTC) baxın.", level="intermediate"),
    T("l8", "events", "svc_backup-ın 10:04-dəki girişi niyə şübhəlidir?",
      "Baseline: svc_backup yalnız LNX-BKP-01-dən NTLM ilə (09:30:05 UTC-də olduğu kimi). 10:04-də isə kompromis olunmuş iş stansiyasından Kerberos ilə, Kerberoasting-dən 28 dəqiqə sonra: parol çox güman ki, oflayn sındırılıb (T1078.002).",
      options=("Baseline-dan kənar mənbə və protokol, Kerberoasting-dən 28 dəqiqə sonra: parol sındırılıb",
               "Backup işi vaxtında başlayıb", "Bilet müddəti bitdiyi üçün yenilənib", "svc_backup həmişə WS-FIN-07-dən işləyir"),
      correct=0, level="advanced"),
    T("l9", "events", "svc_backup TGT aldıqdan sonra hansı servis üçün bilet istəyib? (Service Name)",
      "4769 10:04:12 UTC: Service Name = SRV-FS-01$, yəni fayl serveri. Ardınca SRV-FS-01-də svc_backup üçün 4624 (Kerberos) gözlənilir.",
      accept=("SRV-FS-01$", "SRV-FS-01", "srv-fs-01.cdslab.example"), level="advanced"),
    T("l10", "events", "r.aliyev üçün 09:44:20-da (UTC) 10.20.30.43-dən TGT var. Bunu necə qiymətləndirirsiniz?",
      "10.20.30.43 r.aliyev-in öz kompüteridir (WS-FIN-03), AES ilə, iclas bitdikdən sonra, yalnız öz kompüteri üçün bilet: legitim giriş. Hücumçu eyni hesabı WS-FIN-07-dən istifadə edir; fərqi mənbə, vaxt və istənilən servislər göstərir.",
      options=("Legitim: istifadəçi iclasdan qayıdıb öz kompüterindən AES ilə daxil olub",
               "Hücumçu ikinci kompüterdən Kerberoasting edir", "Pass-the-Ticket", "AS-REP roasting"),
      correct=0, level="advanced"),
)

# ---------------------------------------------------------------- SOC scenario

_ALERTS = """SIEM alert 1: Possible Kerberoasting (RC4 service tickets)
  Severity: High     Time: 2026-11-18 09:37 UTC     Host: DC-01
  Rule: 4769 Enc=0x17, ServiceName not *$, >= 3 services / 5 min
  Account: r.aliyev@CDSLAB.EXAMPLE   Source: ::ffff:10.20.30.47

SIEM alert 2: Service account authentication from workstation
  Severity: Medium   Time: 2026-11-18 10:05 UTC     Host: DC-01
  Rule: svc_* TGT / NTLM from outside the service baseline
  Account: svc_backup   Source: ::ffff:10.20.30.47"""

_EVENTS = """DC-01, 09:35–10:05 UTC, 10.20.30.47-dən (WS-FIN-07) bütün hadisələr:

UTC           Id    Account     Service / Result     Enc   PreAuth
09:35:58.317  4768  r.aliyev    krbtgt / 0x0         0x12  2
09:36:01.204  4769  r.aliyev    svc_sql              0x17
09:36:01.512  4769  r.aliyev    svc_report           0x17
09:36:01.809  4769  r.aliyev    svc_backup           0x17
09:36:30.118  4768  admin       krbtgt / 0x6         -     -
09:36:30.402  4768  backup      krbtgt / 0x6         -     -
09:36:30.690  4768  sqladmin    krbtgt / 0x6         -     -
09:36:40.955  4768  svc_legacy  krbtgt / 0x0         0x17  0
10:04:12.204  4768  svc_backup  krbtgt / 0x0         0x12  2
10:04:12.377  4769  svc_backup  SRV-FS-01$           0x12"""

_AD = """Get-ADUser (servis hesabları):

Name        pwdLastSet   Enc types   SPN / qeyd
svc_sql     2021-02-03   RC4, AES    MSSQLSvc/SRV-SQL-01:1433
svc_report  2023-09-14   RC4, AES    HTTP/SRV-SQL-01.cdslab.example
svc_backup  2019-03-11   RC4, AES    CDSBackup/lnx-bkp-01.cdslab.example
svc_legacy  2016-07-20   RC4         DoesNotRequirePreAuth = True
                                     (son uğurlu giriş: 2024-05-02)

svc_backup memberOf: CDSLAB\\Backup Operators, CDSLAB\\FS-Backup-RW
svc_sql    memberOf: CDSLAB\\SQL-Service
svc_report memberOf: CDSLAB\\SQL-Service

Baseline (son 30 gün):
  svc_backup  yalnız LNX-BKP-01, NTLM (4776), hər saat :30
  r.aliyev    yalnız WS-FIN-03 (10.20.30.43), AES;
              servis hesabları üçün heç vaxt bilet istəməyib"""

_CONTEXT = """Əvvəlki tapıntılar:
  W1  WS-FIN-07 kompromis olunub (phishing, beaconing)
  W2  09:06 r.aliyev WS-FIN-07-dən spraying ilə ələ keçib
  W3  09:12 WS-FIN-07-dən Kerberos brute force; hesab dəyişikliyi yoxdur

r.aliyev-in təqvimi: iclas 08:30–09:30 UTC;
  09:44-də WS-FIN-03-də işə qayıdıb.
WS-FIN-07 hələ təcrid olunmayıb
  (təcrid sorğusu 09:50-də EDR komandasına göndərilib).
Parol siyasəti: servis hesabları üçün dəyişmə tələbi yoxdur."""

SOC = Soc(
    title="DC-01: Kerberoasting və servis hesabının istifadəsi",
    brief="18.11.2026, 10:06 UTC. İki alert gəlib: 09:37-də mümkün Kerberoasting (r.aliyev, WS-FIN-07) və 10:05-də svc_backup servis hesabının iş stansiyasından istifadəsi. "
          "Uğurlu Kerberos hadisələri 09:30-dan audit olunur (W3-ün tövsiyəsi). Tier 2 soruşur: hansı hesablar risk altındadır, hansı artıq ələ keçib, insidentin şiddəti dəyişirmi və nə dərhal edilməlidir?",
    evidence=(("SIEM alertləri", _ALERTS), ("WS-FIN-07-dən Kerberos hadisələri", _EVENTS), ("AD: servis hesabları və baseline", _AD),
              ("Kontekst", _CONTEXT)),
    tasks=(
        T("s1", "evidence", "09:36:01-dəki fəaliyyətin MITRE ATT&CK alt texnikasını yazın.",
          "T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting.", accept=("T1558.003",)),
        T("s2", "evidence", "svc_legacy ilə 09:36:40-da nə baş verib?",
          "Pre-auth tələb etməyən köhnə hesab üçün TGT cavabı alınıb (PreAuth 0, RC4): AS-REP roasting, T1558.004. Hesab 2024-dən istifadə olunmur, parolu 2016-dandır.",
          options=("AS-REP roasting: pre-auth tələb etməyən hesab üçün RC4 TGT cavabı alınıb", "svc_legacy-nin normal girişi",
                   "Brute force", "Hesab bloklanıb"), correct=0),
        T("s3", "evidence", "Hansı hesab(lar)ın parolları dərhal dəyişdirilməlidir?",
          "Bileti alınan bütün hesablar: svc_sql, svc_report, svc_backup (Kerberoasting), svc_legacy (AS-REP roasting; daha yaxşısı, söndürmək) və r.aliyev. "
          "Yalnız artıq istifadə olunan svc_backup-ı dəyişmək kifayət deyil: digər biletlər də hücumçudadır.",
          options=("svc_sql, svc_report, svc_backup, svc_legacy və r.aliyev", "Yalnız svc_backup", "Yalnız r.aliyev", "Heç biri, çünki parollar hələ sındırılmayıb"),
          correct=0),
        T("s4", "evidence", "svc_backup-ın 10:04-dəki istifadəsi necə qiymətləndirilməlidir?",
          "Baseline: yalnız LNX-BKP-01-dən NTLM. 10:04: WS-FIN-07-dən Kerberos, Kerberoasting-dən 28 dəqiqə sonra; parol 2019-dandır. Hesab ələ keçib (T1078.002).",
          options=("Hesab ələ keçib: parol oflayn sındırılıb və baseline-dan kənar istifadə olunur", "Normal backup işi",
                   "Yanlış həyəcan: Kerberos həmişə NTLM-dən təhlükəsizdir", "Müəyyən etmək mümkün deyil"), correct=0),
        T("s5", "evidence", "svc_backup-ın hansı qrup üzvlüyü insidentin şiddətini ən çox artırır? (qrupun adı)",
          "Backup Operators: DC-lərdən NTDS.dit (bütün parol hash-ləri) nüsxəsini çıxara bilər. Bu, domenin tam ələ keçməsinə aparan yoldur.",
          accept=("Backup Operators", "CDSLAB\\Backup Operators", "BUILTIN\\Backup Operators")),
        T("s6", "evidence", "İnsidentin şiddəti necə dəyişməlidir?",
          "High → Critical: Backup Operators üzvü olan servis hesabı ələ keçib və mənbə hələ təcrid olunmayıb.",
          options=("Critical: Backup Operators üzvü servis hesabı ələ keçib, mənbə hələ aktivdir", "Low: yalnız bilet istənilib",
                   "Dəyişməz: Medium", "Bağlanmalıdır"), correct=0),
        T("s7", "evidence", "İlk tədbirlər üçün ən düzgün seçim hansıdır?",
          "WS-FIN-07-nin dərhal təcridi; svc_backup-ı söndürmək və ya parolunu dəyişmək (LNX-BKP-01 backup-ı ilə koordinasiya); svc_sql/svc_report/r.aliyev parolları; svc_legacy-ni söndürmək; "
          "svc_backup-ın SRV-FS-01 və DC-lərdə fəaliyyətini axtarmaq (4624, 5140/5145, NTDS əlamətləri); IR-ə eskalasiya.",
          options=("WS-FIN-07-ni təcrid etmək, svc_backup-ı söndürmək/parolunu dəyişmək, digər roast edilən hesabların parollarını dəyişmək, svc_legacy-ni söndürmək, svc_backup-ın fəaliyyətini axtarmaq, IR-ə eskalasiya",
                   "Yalnız r.aliyev-ə xəbərdarlıq göndərmək", "4769 auditini söndürmək, çünki çox hadisə yaradır", "DC-01-i yenidən başlatmaq"),
          correct=0),
    ),
    conclusion="Qısa qeyd yazın: hansı texnikalar (MITRE ilə), hansı hesablar hədəfdə idi və hansı ələ keçib, bunu necə müəyyən etdiniz, şiddət və ilk tədbirlər.",
    model_answer="09:35:58–09:36:01 UTC r.aliyev hesabı (W2-də ələ keçib) WS-FIN-07-dən (10.20.30.47) TGT aldı və 3 saniyədə svc_sql, svc_report, svc_backup üçün RC4 servis biletləri istədi: Kerberoasting (T1558.003). "
                 "r.aliyev normalda yalnız WS-FIN-03-dən AES ilə işləyir və servis hesabları üçün bilet istəmir; 09:44-dəki WS-FIN-03 girişi onun özünə aiddir.\n"
                 "09:36:30 eyni mənbədən admin/backup/sqladmin adları yoxlanıldı (4768 0x6, T1087.002), 09:36:40 pre-auth tələb etməyən svc_legacy üçün RC4 TGT alındı (AS-REP roasting, T1558.004).\n"
                 "10:04:12 svc_backup (parol 2019-dan) WS-FIN-07-dən Kerberos ilə TGT aldı və SRV-FS-01$ üçün bilet istədi: baseline-da yalnız LNX-BKP-01-dən NTLM var. Parol oflayn sındırılıb, hesab ələ keçib (T1078.002).\n"
                 "svc_backup Backup Operators üzvüdür: DC-dən NTDS.dit çıxarma riski. Şiddət: Critical.\n"
                 "Tədbirlər: WS-FIN-07-nin dərhal təcridi; svc_backup-ı söndürmək və ya uzun təsadüfi parolla dəyişmək (backup ilə koordinasiya), Backup Operators üzvlüyünü yenidən qiymətləndirmək; "
                 "svc_sql, svc_report, r.aliyev parollarını dəyişmək, svc_legacy-ni söndürmək; svc_backup-ın SRV-FS-01 və DC-lərdə fəaliyyətini axtarmaq; uzunmüddətli: gMSA, RC4-ün söndürülməsi, pre-auth yoxlaması; IR-ə eskalasiya.",
    key_points=(
        "Kerberoasting (T1558.003) RC4, qısa müddət və çoxlu servis hesabı əlamətləri ilə tanınıb.",
        "Enumeration (0x6) və AS-REP roasting (PreAuth 0) ayrıca qeyd olunub.",
        "r.aliyev-in legitim girişi (WS-FIN-03) hücumçunun fəaliyyətindən ayrılıb.",
        "svc_backup-ın baseline-dan kənar istifadəsi ilə ələ keçdiyi əsaslandırılıb.",
        "Backup Operators üzvlüyünə görə şiddət Critical-a qaldırılıb.",
        "Bütün roast edilən hesabların parolları və mənbənin təcridi tədbirlərə daxildir.",
    ),
    level="intermediate",
    solution=(
        ("Yanaşma", "Bilet sorğusundan başlayıb risk altında olan hesablara, sonra onların istifadəsinə gedirik: kim istədi → hansı hesablar → nə qədər risklidir → artıq istifadə olunubmu → şiddət və tədbirlər. "
                    "Hər addımda baseline ilə müqayisə edirik, çünki bütün hadisələr \"uğurlu\"dur."),
        ("Sübutların oxunması", "• 09:36:01: bir saniyədə üç insan tipli servis hesabı, hamısı RC4 (0x17), domendə isə baseline AES (0x12).\n"
                                "• Ticket Options 0x40810010 bütün hücum sorğularında eynidir: eyni alət.\n"
                                "• 0x6 nəticələri: admin, backup, sqladmin — ümumi adlar siyahısı.\n"
                                "• svc_legacy: PreAuth 0, parol 2016-dan, 2024-dən istifadə olunmur — köhnəlmiş, unudulmuş hesab.\n"
                                "• svc_backup 10:04: baseline-da heç vaxt Kerberos və heç vaxt WS-FIN-07 olmayıb.\n"
                                "• r.aliyev 09:44: WS-FIN-03, AES, yalnız öz kompüteri üçün bilet — legitim."),
        ("Tapıntılar", "1. Kerberoasting: 3 servis hesabı (T1558.003).\n2. Enumeration və AS-REP roasting: svc_legacy (T1087.002, T1558.004).\n"
                       "3. svc_backup ələ keçib və istifadə olunur (T1078.002).\n4. svc_backup Backup Operators üzvüdür: domen səviyyəsində risk."),
        ("Tez-tez edilən səhvlər", "• Yalnız svc_backup-ın parolunu dəyişmək: svc_sql və svc_report biletləri də hücumçudadır.\n"
                                   "• r.aliyev-in 09:44 girişini də hücum saymaq (mənbəyə baxmamaq).\n"
                                   "• \"Uğursuz giriş yoxdur, demək təhlükə yoxdur\" düşüncəsi.\n"
                                   "• SRV-FS-01$ üçün 4769-u Kerberoasting saymaq: kompüter hesabı, AES — bu, svc_backup-ın istifadəsidir.\n"
                                   "• Şiddəti qrup üzvlüyünə baxmadan təyin etmək."),
        ("Alternativ izahlar", "• Köhnə tətbiq RC4 istəyir: bu halda sorğu tətbiq serverindən və tətbiqin hesabından gələrdi, mühasibin hesabından və iş stansiyasından yox.\n"
                               "• svc_backup-ın yeni backup konfiqurasiyası: dəyişiklik tiketi yoxdur, mənbə kompromis olunmuş iş stansiyasıdır."),
        ("Tövsiyə olunan nəticə", "True Positive, Critical. Dərhal: WS-FIN-07 təcridi, svc_backup-ın söndürülməsi və ya parolunun dəyişdirilməsi, digər hədəf hesabların parolları, svc_legacy-nin söndürülməsi, "
                                  "svc_backup fəaliyyətinin axtarılması (SRV-FS-01, DC-lər), IR komandasına eskalasiya."),
    ),
)

# ---------------------------------------------------------------- Real-tool tasks

EXT = (
    X("x1", "CMD (klist)", "Öz Kerberos biletlərinizə baxın",
      ("Domen kompüteri lazımdır (iş kompüteri). Ev kompüterində (workgroup) bilet olmayacaq: bu da öyrədicidir — orada NTLM istifadə olunur.",
       "Adi Command Prompt, admin tələb olunmur."),
      (("cmd", "klist"),
       ("look", "krbtgt/DOMEN biletini (TGT) tapın: KerbTicket Encryption Type (AES-256 gözlənilir), Start Time / End Time (təxminən 10 saat), Renew Time."),
       ("look", "cifs/, ldap/, HTTP/ ilə başlayan servis biletlərinə baxın: hansı serverlərə qoşulmusunuz?"),
       ("cmd", "klist tgt"),
       ("look", "RC4-HMAC ilə bilet varmı? Varsa, hansı servis üçündür?")),
      "TGT və bir neçə servis bileti; şifrələmə adətən AES-256-CTS-HMAC-SHA1-96. Workgroup kompüterində \"Cached Tickets: (0)\".",
      ("TGT-mi tapdım və şifrələmə növünü yoxladım", "Servis biletlərini və serverləri gördüm", "RC4 bilet olub-olmadığını yoxladım"),
      "klist purge biletləri silir; ehtiyac olmadan istifadə etməyin (yenidən daxil olmaq lazım ola bilər)."),
    X("x2", "PowerShell", "Öz kompüterinizdə girişləri protokola görə qruplaşdırın",
      ("PowerShell \"Run as administrator\".",),
      (("cmd", "$ev = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=(Get-Date).AddDays(-1)}"),
       ("cmd", "$ev | ForEach-Object { $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data | % { $d[$_.Name]=$_.'#text' }; [pscustomobject]@{Pkg=$d.AuthenticationPackageName; Lm=$d.LmPackageName; Type=$d.LogonType} } | Group-Object Pkg, Lm, Type | Sort-Object Count -Descending | Select-Object Count, Name"),
       ("look", "Kerberos, NTLM və Negotiate neçə dəfədir? NTLM V1 varmı (olmamalıdır)?"),
       ("cmd", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4776; StartTime=(Get-Date).AddDays(-1)} -MaxEvents 10 -ErrorAction SilentlyContinue | Format-List TimeCreated, Message"),
       ("look", "Lokal hesabla girişlər öz kompüterinizdə 4776 yaradır: Source Workstation nədir?")),
      "Girişlərin protokollara görə paylanması. Workgroup kompüterində əsasən NTLM və Negotiate, domen kompüterində Kerberos.",
      ("Girişləri protokola görə qruplaşdırdım", "NTLM V1 olub-olmadığını yoxladım", "4776 hadisəsini tapdım və ya olmadığını izah etdim"),
      "Bu skript yalnız oxuyur."),
    X("x3", "PowerShell", "NTLM və şifrələmə parametrlərini yoxlayın",
      ("PowerShell (admin).",),
      (("cmd", "Get-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa -Name LmCompatibilityLevel -ErrorAction SilentlyContinue"),
       ("look", "LmCompatibilityLevel 5 = yalnız NTLMv2; dəyər yoxdursa, Windows standartı (3) işləyir."),
       ("cmd", "Get-WinEvent -ListLog Microsoft-Windows-NTLM/Operational | Format-List LogName, IsEnabled, RecordCount"),
       ("look", "NTLM auditi aktivdirsə, 8001–8004 hadisələri NTLM-in harada istifadə olunduğunu göstərir."),
       ("site", "Microsoft Learn: \"Network security: Restrict NTLM\" siyasətləri və \"Kerberos encryption types\" haqqında sənədləri oxuyun.")),
      "NTLM səviyyəsi və NTLM Operational log-unun vəziyyəti barədə məlumat.",
      ("LmCompatibilityLevel-i yoxladım", "NTLM/Operational log-unun vəziyyətini gördüm"),
      "Bu tapşırıq heç nəyi dəyişmir. Ayarları iş kompüterində IT-nin icazəsi olmadan dəyişməyin.", required=False),
)

FAQ = (
    ("Kerberoasting-i niyə uğursuz giriş qaydaları görmür?",
     "Bütün sorğular uğurlu 4769-dır, parol isə hücumçunun kompüterində oflayn sındırılır. Aşkarlama RC4, qısa müddət və servis hesablarının sayı ilə edilir."),
    ("4769-da niyə SPN deyil, hesab adı görünür?",
     "Windows Service Name sahəsinə SPN-in sahibi olan hesabı yazır. SPN-i bilmək üçün AD-də həmin hesabın servicePrincipalName atributuna baxın."),
    ("Hər RC4 bileti hücumdur?",
     "Xeyr: köhnə sistemlər və tətbiqlər RC4 istəyə bilər. Baseline AES-dirsə, RC4 araşdırılmalı və köhnə sistemlər AES-ə keçirilməlidir."),
    ("Pass-the-Hash-i birbaşa göstərən bir Event ID varmı?",
     "Yoxdur. İzlər dolayıdır: NTLM-in gözlənilməz istifadəsi, mənbədə type 9 + 4648, çoxlu hədəf. Korrelyasiya və baseline lazımdır."),
    ("Uğurlu Kerberos hadisələrini audit etmək lazımdırmı, çox deyil?",
     "Çoxdur, amma Kerberoasting, Pass-the-Ticket və anomal mənbələri görmək üçün lazımdır. Ən azı SIEM-ə göndərib qısa müddət saxlamaq olar."),
    ("Bu modulda hücumu necə etməyi öyrənirəmmi?",
     "Xeyr. Burada yalnız hücumların log-da qoyduğu izlər və müdafiə tədbirləri öyrədilir. Bütün məlumatlar sintetikdir."),
)

MODULE = TrackModule(
    key="win-kerberos-ntlm", num=4, category="auth",
    title="Kerberos and NTLM Authentication", title_az="Kerberos və NTLM autentifikasiyası", icon="🎟️",
    summary="Kerberos və NTLM əsasları, 4768, 4769, 4771, 4776, şifrələmə növləri, Kerberoasting, AS-REP roasting, Pass-the-Hash və Pass-the-Ticket göstəriciləri.",
    lessons=LESSONS, faq=FAQ, lab=LAB, soc=SOC, ext=EXT, events=DC_01_KERBEROS,
    real_tools=(
        ("CMD", "klist", "Öz Kerberos biletləriniz və şifrələmə növləri"),
        ("PowerShell (admin)", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768,4769,4771,4776} -MaxEvents 50", "DC-də Kerberos / NTLM hadisələri"),
        ("PowerShell (RSAT)", "Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'", "Pre-auth tələb etməyən hesablar"),
        ("PowerShell (RSAT)", "Get-ADUser -Filter 'ServicePrincipalName -like \"*\"' -Properties ServicePrincipalName, PasswordLastSet",
         "SPN-i olan istifadəçi hesabları və parol yaşı"),
    ),
    platform=(("Log Explorer: autentifikasiya hadisələri", "/logs"), ("MITRE ATT&CK: T1558", "/mitre")),
)

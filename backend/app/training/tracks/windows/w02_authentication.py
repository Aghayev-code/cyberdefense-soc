"""Windows Event Logs, module 2: Windows Authentication Events (4624, 4625, 4634, 4647, 4648, 4672, Logon Types, RDP)."""
from __future__ import annotations

from app.training.tracks.build import L, Q, S, T, X
from app.training.tracks.engine import Soc, TrackModule
from app.training.tracks.windows.srv_fs_01 import SRV_FS_01

# ---------------------------------------------------------------- 1. Authentication and logon sessions

BASICS = L(
    "logon-basics", "Autentifikasiya, logon sessiyası və Logon ID",
    "Hər uğurlu girişdə Windows logon sessiyası yaradır və ona Logon ID verir. Giriş hadisəsi (4624/4625) girilən kompüterdə yazılır; domen hesabının yoxlanması isə domain controller-də ayrıca iz qoyur.",
    [
        S("Autentifikasiya və avtorizasiya",
          "Autentifikasiya (authentication) \"sən kimsən?\" sualıdır: istifadəçi adı və parol, smart kart, Kerberos bileti və ya NTLM cavabı ilə kimliyin yoxlanması. "
          "Avtorizasiya (authorization) isə \"nəyə icazən var?\" sualıdır: kimlik təsdiqləndikdən sonra fayla, qovluğa və ya servisə giriş hüququnun yoxlanması.\n"
          "Windows Security log-unda autentifikasiyanın nəticəsi giriş hadisələri kimi görünür: 4624 (uğurlu), 4625 (uğursuz). Avtorizasiyanın izləri isə başqa hadisələrdədir: 5140 (paylaşıma giriş), 4663 (obyektə giriş) və s.",
          "Autentifikasiya binaya girişdə vəsiqəni göstərməkdir, avtorizasiya isə hansı otağa girə biləcəyinin yoxlanmasıdır.",
          "Hava limanında pasport yoxlanışı autentifikasiyadır. Biznes-zala buraxılıb-buraxılmamağın isə biletin sinfi müəyyən edir: bu, avtorizasiyadır.",
          note="Uğurlu 4624 \"bu hesab bu kompüterə daxil oldu\" deməkdir. Daxil olan şəxsin həqiqətən hesabın sahibi olduğunu sübut etmir: oğurlanmış parol da uğurlu 4624 yaradır.", kind="soc"),
        S("Hadisə harada yazılır?",
          "Giriş hadisəsi GİRİLƏN kompüterdə yazılır. WS-FIN-07-dən SRV-FS-01-in paylaşımına qoşulanda 4624 SRV-FS-01-in Security log-unda olur, WS-FIN-07-də yox.\n"
          "Domen hesabı ilə girişdə parolun yoxlanması domain controller-də baş verir və orada ayrıca hadisələr yazılır: Kerberos üçün 4768/4769/4771, NTLM üçün 4776. Bunlar W4-də öyrənilir.\n"
          "Buna görə bir girişi tam görmək üçün çox vaxt iki yerə baxmaq lazımdır: girilən kompüter və DC.",
          "Qonaq kimin evinə gəlirsə, qeyd həmin evin jurnalına düşür. Vəsiqəni yoxlayan mühafizəçinin (DC) də öz jurnalı var.",
          table=[["Ssenari", "4624 / 4625 harada", "DC-də"],
                 ["İstifadəçi öz kompüterinə daxil olur", "Öz kompüterində (Logon Type 2)", "Kerberos 4768/4769 və ya 4771"],
                 ["Fayl serverinin paylaşımına qoşulur", "Fayl serverində (Logon Type 3)", "4769 (Kerberos) və ya 4776 (NTLM)"],
                 ["RDP ilə serverə qoşulur", "Serverdə (Logon Type 10)", "4768/4769 və ya 4776"],
                 ["Lokal hesabla giriş", "Həmin kompüterdə", "Heç nə: lokal hesabı DC yoxlamır"]]),
        S("Logon sessiyası və Logon ID",
          "Uğurlu girişdən sonra Windows logon sessiyası yaradır və ona Logon ID verir (məs. 0x6B2E7F1). Bu sessiya ərzində edilən çox şey eyni Logon ID ilə yazılır:\n"
          "• 4624-də TargetLogonId: sessiyanın başlanğıcı.\n"
          "• 4672, 4688, 5140, 4663 və s.-də SubjectLogonId: sessiyada edilənlər.\n"
          "• 4634 / 4647-də TargetLogonId: sessiyanın sonu.\n"
          "Logon ID ilə \"bu girişdən sonra hesab nə etdi?\" sualına cavab tapılır. Logon ID yalnız bir kompüter daxilində və yalnız növbəti yenidən başlatmaya qədər unikaldır.",
          "Logon ID ziyarətçiyə verilən müvəqqəti qonaq kartının nömrəsidir: içəridə hara getsə, həmin nömrə ilə qeyd olunur.",
          "Kinoteatrda biletin nömrəsi ilə kimin hansı yerdə oturduğunu və nə vaxt çıxdığını izləmək olar. Ertəsi gün eyni nömrə başqa adama verilə bilər.",
          code="4624  TargetLogonId  = 0x6B2E7F1   09:06:02  r.aliyev daxil oldu\n5140  SubjectLogonId = 0x6B2E7F1   09:06:30  \\\\*\\Finance paylaşımı açıldı\n4634  TargetLogonId  = 0x6B2E7F1   09:09:15  sessiya bağlandı"),
    ],
    [
        Q("q1", "WS-FIN-07-dən SRV-FS-01-in paylaşımına qoşulma üçün 4624 hadisəsi harada yazılır?",
          ["WS-FIN-07-də", "SRV-FS-01-də", "Yalnız DC-01-də", "Heç yerdə"], 1,
          "Giriş hadisəsi girilən kompüterdə yazılır: SRV-FS-01. DC-də isə parolun yoxlanması (4769 və ya 4776) görünə bilər."),
        Q("q2", "Uğurlu 4624 nəyi sübut edir?",
          ["Girişi hesabın sahibi edib", "Bu hesabla bu kompüterə uğurlu giriş olub", "İstifadəçi admin hüququ alıb", "Giriş zərərsizdir"], 1,
          "4624 yalnız hesabla uğurlu girişi göstərir. Oğurlanmış parolla giriş də eyni hadisəni yaradır."),
        Q("q3", "Girişdən sonra hesabın nə etdiyini izləmək üçün hansı sahədən istifadə olunur?",
          ["EventRecordID", "Logon ID (TargetLogonId → SubjectLogonId)", "Logon GUID həmişə", "Keywords"], 1,
          "4624-dəki TargetLogonId sonrakı hadisələrdə SubjectLogonId kimi görünür və sessiyanı izləməyə imkan verir.",
          context="4624 TargetLogonId=0x6B2E7F1\n5140 SubjectLogonId=0x6B2E7F1 ShareName=\\\\*\\Finance\n4634 TargetLogonId=0x6B2E7F1"),
    ],
)

# ---------------------------------------------------------------- 2. 4624 field by field

E4624 = L(
    "event-4624", "4624: uğurlu girişin sahələri",
    "4624-də Subject (girişi qeyd edən), New Logon (daxil olan hesab), Logon Type, Network Information (mənbə kompüter və IP) və Detailed Authentication Information (protokol) bölmələri var. Ən vacib sahələr TargetUserName, LogonType, IpAddress, WorkstationName və AuthenticationPackageName-dir.",
    [
        S("Bölmələr və sahələr",
          "4624-ün mesajı bir neçə bölmədən ibarətdir. Başlanğıcda ən çox səhv Subject ilə New Logon-un qarışdırılmasıdır: daxil olan hesab New Logon-dadır.",
          "Subject qapıçıdır, New Logon içəri giren qonaqdır.",
          table=[["Bölmə / sahə (EventData)", "Mənası", "Nümunə"],
                 ["Subject: SubjectUserName", "Girişi emal edən tərəf. Şəbəkə girişində NULL SID / \"-\", yerli girişdə kompüter hesabı (HOST$)", "SRV-FS-01$ və ya -"],
                 ["New Logon: TargetUserName / TargetDomainName", "Daxil olan hesab", "CDSLAB\\r.aliyev"],
                 ["TargetLogonId", "Yeni sessiyanın ID-si", "0x6B2E7F1"],
                 ["LogonType", "Girişin növü (3-cü mövzu)", "3"],
                 ["ElevatedToken", "Tam (admin) token verildimi: %%1842 = Yes, %%1843 = No", "%%1842"],
                 ["TargetLinkedLogonId", "UAC-də bir girişin iki sessiyası (limited + elevated) bir-birinə bağlanır", "0x5A31BF7"],
                 ["WorkstationName", "Mənbə kompüterin adı (müştərinin özünün bildirdiyi)", "WS-FIN-07"],
                 ["IpAddress / IpPort", "Mənbə ünvan və port", "10.20.30.47 / 50292"],
                 ["LogonProcessName", "Girişi emal edən proses: User32, NtLmSsp, Kerberos, Advapi", "NtLmSsp"],
                 ["AuthenticationPackageName", "Protokol: Kerberos, NTLM, Negotiate", "NTLM"],
                 ["LmPackageName", "NTLM versiyası: NTLM V1 / NTLM V2", "NTLM V2"],
                 ["ProcessName", "Girişi başladan yerli proses (şəbəkə girişində \"-\")", "C:\\Windows\\System32\\svchost.exe"]]),
        S("Network Information: mənbəni oxumaq",
          "Uzaqdan girişdə \"haradan?\" sualının cavabı IpAddress və WorkstationName sahələridir.\n"
          "• IpAddress etibarlıdır: TCP bağlantısının real ünvanıdır (NAT və ya proxy arxasında isə həmin cihazın ünvanı görünür).\n"
          "• WorkstationName müştəri tərəfindən bildirilir və saxtalaşdırıla bilər. Bəzi hücum alətləri təsadüfi və ya boş ad göndərir. Kerberos girişlərində çox vaxt \"-\" olur.\n"
          "• Yerli girişdə (Logon Type 2, 7) IpAddress 127.0.0.1 və ya \"-\" olur.\n"
          "IP-ni həmişə aktivlər siyahısı (CMDB), DHCP log-ları və ya DNS ilə yoxlayın: \"10.20.30.47 kimindir?\"",
          "IP ünvan zərfin üstündəki poçt möhürüdür, WorkstationName isə göndərənin öz yazdığı geri ünvan.",
          "Məktubun üstündə \"Göndərən: Bank\" yazıla bilər, amma poçt möhürü məktubun hansı şəhərdən atıldığını göstərir.",
          note="WorkstationName ilə IpAddress uyğun gəlmirsə (məs. ad WS-HR-04, IP isə WS-FIN-07-nin ünvanı), bu ayrıca araşdırma tələb edir.", kind="warn"),
        S("Detailed Authentication Information",
          "Bu bölmə girişin hansı protokolla edildiyini göstərir:\n"
          "• Kerberos: domen mühitində normal protokol. Mənbə adətən hostname ilə qoşulur.\n"
          "• NTLM: IP ünvanla qoşulma, lokal hesablar, köhnə sistemlər, və ya Kerberos-un alınmadığı hallar. Hücum alətləri də (spraying, Pass-the-Hash) tez-tez NTLM istifadə edir.\n"
          "• LmPackageName \"NTLM V1\" köhnə və zəif protokoldur, müasir mühitdə olmamalıdır.\n"
          "• KeyLength NTLM-də 128, Kerberos-da 0 olur.\n"
          "Domen mühitində iş stansiyasından serverə gözlənilməz NTLM girişləri (xüsusən uğursuzluqlarla birlikdə) diqqət çəkməlidir. Ətraflı W4-də.",
          "Kerberos şirkətin rəsmi buraxılış kartıdır, NTLM köhnə tipli açardır: hələ işləyir, amma ondan istifadə edildiyini görəndə səbəbini soruşmaq lazımdır.",
          code="Detailed Authentication Information:\n\tLogon Process:\t\tNtLmSsp\n\tAuthentication Package:\tNTLM\n\tPackage Name (NTLM only):\tNTLM V2\n\tKey Length:\t\t128"),
    ],
    [
        Q("q1", "Bu 4624-də daxil olan hesab hansıdır?",
          ["SRV-FS-01$", "r.aliyev", "NULL SID", "WS-FIN-07"], 1,
          "Daxil olan hesab New Logon bölməsindədir (TargetUserName). Şəbəkə girişində Subject NULL SID olur, WS-FIN-07 isə mənbə kompüterin adıdır.",
          context="Subject:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\t-\nLogon Type:\t\t3\nNew Logon:\n\tAccount Name:\t\tr.aliyev\n\tAccount Domain:\t\tCDSLAB\nNetwork Information:\n\tWorkstation Name:\tWS-FIN-07\n\tSource Network Address:\t10.20.30.47"),
        Q("q2", "Mənbəni müəyyən etmək üçün hansı sahə daha etibarlıdır?",
          ["WorkstationName", "IpAddress", "LogonGuid", "SubjectUserName"], 1,
          "IpAddress bağlantının real ünvanıdır. WorkstationName-i müştəri özü bildirir və saxtalaşdırıla bilər."),
        Q("q3", "Domen mühitində iş stansiyasından fayl serverinə AuthenticationPackageName = NTLM, LmPackageName = NTLM V2 ilə çoxlu girişlər görünür. Bu nəyi göstərə bilər?",
          ["Hər şey normaldır, NTLM həmişə istifadə olunur", "IP ilə qoşulma, Kerberos-un alınmaması və ya hücum aləti; səbəbi araşdırılmalıdır",
           "Hesab admin hüququ alıb", "Kompüter domendən çıxıb"], 1,
          "Domen mühitində normal protokol Kerberos-dur. Gözlənilməz NTLM tək başına hücum deyil, amma kontekstdə (uğursuzluqlar, qeyri-adi mənbə) vacib əlamətdir."),
        Q("q4", "ElevatedToken = %%1842 nəyi göstərir?",
          ["Giriş uğursuz olub", "Sessiyaya tam (admin) token verilib", "Hesab söndürülüb", "NTLM V1 istifadə olunub"], 1,
          "%%1842 = Yes: sessiyanın tam, yüksəldilmiş tokeni var. Adətən admin hesablarında görünür və çox vaxt 4672 ilə birlikdə olur."),
    ],
)

# ---------------------------------------------------------------- 3. Logon types

TYPES = L(
    "logon-types", "Logon Type-lar: girişin növünü tanımaq",
    "Logon Type girişin necə edildiyini göstərir: 2 klaviatura arxasında, 3 şəbəkə üzərindən, 5 servis, 7 kilidin açılması, 10 RDP və s. Eyni hesab üçün gözlənilməz Logon Type araşdırmanın vacib siqnalıdır.",
    [
        S("Logon Type cədvəli",
          "4624, 4625 və 4634-də LogonType sahəsi var. SOC-da ən çox 2, 3, 5, 7, 10 və 11 görünür.",
          "Logon Type qapıdan necə girildiyini göstərir: əsas qapı, xidməti qapı, pəncərə və ya uzaq məsafədən açılan qapı.",
          table=[["Type", "Ad", "Nə zaman", "SOC qeydi"],
                 ["2", "Interactive", "Klaviatura arxasında giriş, runas", "Serverdə gözlənilməz type 2 yoxlanılmalıdır"],
                 ["3", "Network", "Paylaşım (SMB), uzaqdan idarəetmə, ping deyil", "Ən çox görünən növ; lateral movement və spraying burada"],
                 ["4", "Batch", "Scheduled task", "Yeni task-dan sonra type 4: persistence ola bilər (W8)"],
                 ["5", "Service", "Servisin başlaması", "Qeyri-adi hesabla type 5: yeni servis"],
                 ["7", "Unlock", "Kilidli ekranın açılması", "Adətən zərərsizdir"],
                 ["8", "NetworkCleartext", "Parol açıq mətnlə (IIS Basic auth və s.)", "Parolun şəbəkədə açıq getdiyini göstərir"],
                 ["9", "NewCredentials", "runas /netonly", "Bəzi kredensial oğurluğu alətləri bu növü yaradır (W4)"],
                 ["10", "RemoteInteractive", "RDP", "Kim, haradan, nə vaxt RDP etdi?"],
                 ["11", "CachedInteractive", "DC əlçatmaz ikən keşlənmiş parolla giriş", "Noutbuk ofisdən kənarda"]]),
        S("Kontekstdə Logon Type",
          "Eyni Logon Type bir yerdə normal, başqa yerdə şübhəli ola bilər:\n"
          "• Fayl serverində iş saatlarında type 3: normaldır (istifadəçilər paylaşımlara qoşulur).\n"
          "• Fayl serverində mühasib hesabı ilə type 10 (RDP): adi istifadəçi serverə RDP etməməlidir.\n"
          "• İş stansiyasında başqa iş stansiyasından type 3 + admin hesabı: lateral movement ola bilər.\n"
          "• Servis hesabı ilə type 2 və ya 10: servis hesabı ilə interaktiv giriş edilməməlidir.\n"
          "Baseline (normal davranış) bilmək vacibdir: hansı hesab adətən hansı kompüterə hansı növlə daxil olur?",
          "Eyni hərəkət yerə görə fərqli məna verir: mətbəxə arxa qapıdan girmək aşpaz üçün normaldır, qonaq üçün yox.",
          note="Servis hesabının (svc_*) interaktiv girişi (type 2, 10) demək olar ki həmişə araşdırılmalıdır: bu hesablar insanlar üçün deyil.", kind="soc"),
        S("UAC və iki sessiya",
          "Admin hüquqlu hesab interaktiv daxil olanda UAC iki token yaradır: məhdud (limited) və yüksəldilmiş (elevated). Ona görə bir girişə iki 4624 düşə bilər: biri ElevatedToken = No, digəri Yes, və onlar TargetLinkedLogonId ilə bir-birinə bağlanır.\n"
          "Bu, iki ayrı giriş deyil: eyni girişin iki sessiyasıdır. Sayarkən bunu nəzərə alın.",
          "Eyni şəxsə iki kart verilir: biri adi otaqlar üçün, biri server otağı üçün. Hər ikisi bir girişdə verilir.",
          code="4624 LogonType=2 TargetLogonId=0x5A31BF7 ElevatedToken=%%1843 TargetLinkedLogonId=0x5A31C02\n4624 LogonType=2 TargetLogonId=0x5A31C02 ElevatedToken=%%1842 TargetLinkedLogonId=0x5A31BF7"),
    ],
    [
        Q("q1", "RDP ilə uğurlu giriş 4624-də hansı Logon Type ilə görünür?", ["2", "3", "7", "10"], 3,
          "10 = RemoteInteractive (RDP / Terminal Services)."),
        Q("q2", "İstifadəçi \\\\SRV-FS-01\\Finance paylaşımını açır. SRV-FS-01-də hansı Logon Type görünəcək?", ["2", "3", "5", "10"], 1,
          "Paylaşıma (SMB) qoşulma şəbəkə girişidir: Logon Type 3."),
        Q("q3", "Bu hadisələrdən hansı ən çox araşdırma tələb edir?",
          ["Fayl serverində iş saatında s.huseynli üçün type 3", "İş stansiyasında a.karimova üçün type 7",
           "svc_backup servis hesabı ilə fayl serverinə type 10 (RDP)", "Kompüter açılanda SYSTEM üçün type 5"], 2,
          "Servis hesabı interaktiv/RDP giriş etməməlidir. Digərləri gündəlik normal fəaliyyətdir.",
          context="SRV-FS-01  4624  svc_backup  LogonType=10  IpAddress=10.20.30.47  02:14 (yerli)"),
        Q("q4", "Admin hesabı ilə bir interaktiv girişdə eyni saniyədə iki 4624 görünür, biri ElevatedToken=No, digəri Yes, TargetLinkedLogonId ilə bağlıdır. Bu nədir?",
          ["İki fərqli adam daxil olub", "UAC: bir girişin məhdud və yüksəldilmiş iki sessiyası", "Brute force", "Log dublikatı xətası"], 1,
          "UAC admin hesabı üçün iki token yaradır və hər birinə 4624 yazılır. Linked Logon ID onları birləşdirir."),
    ],
)

# ---------------------------------------------------------------- 4. 4625 and failure codes

E4625 = L(
    "event-4625", "4625: uğursuz giriş və Status kodları",
    "4625 uğursuz giriş cəhdidir. Səbəbi Status və SubStatus kodları göstərir: səhv parol (0xC000006A), mövcud olmayan istifadəçi (0xC0000064), söndürülmüş hesab (0xC0000072), bloklanmış hesab (0xC0000234) və s.",
    [
        S("4625-in quruluşu",
          "4625 4624-ə çox oxşayır, amma \"New Logon\" əvəzinə \"Account For Which Logon Failed\" bölməsi var. Bu bölmədə Security ID həmişə NULL SID olur, çünki giriş baş tutmayıb və hesab müəyyənləşdirilməyib. Hesab adı TargetUserName-dədir: istifadəçinin YAZDIĞI ad, mövcud olmaya da bilər.\n"
          "Failure Information bölməsində Failure Reason (mətn), Status və Sub Status kodları var. Keywords = Audit Failure.",
          "4625 qapıda geri qaytarılan ziyarətçinin qeydidir: adını yazdılar, amma içəri buraxmadılar və səbəbini qeyd etdilər.",
          code="Account For Which Logon Failed:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\tj.doe\n\tAccount Domain:\t\tCDSLAB\n\nFailure Information:\n\tFailure Reason:\t\tUnknown user name or bad password.\n\tStatus:\t\t\t0xC000006D\n\tSub Status:\t\t0xC0000064"),
        S("Status və SubStatus kodları",
          "Status ümumi nəticədir, SubStatus isə dəqiq səbəb. Status 0xC000006D (\"logon failure\") olanda həmişə SubStatus-a baxın.",
          "Status \"içəri buraxılmadı\" deyir, SubStatus \"çünki ...\" deyir.",
          table=[["Kod", "Mənası", "SOC üçün"],
                 ["0xC000006A", "Parol səhvdir (hesab mövcuddur)", "Çoxlu olarsa brute force / spraying"],
                 ["0xC0000064", "Belə istifadəçi yoxdur", "Hesab adlarını təxmin etmək (enumeration), köhnə skript"],
                 ["0xC0000072", "Hesab söndürülüb (disabled)", "Söndürülmüş hesabla cəhd: köhnə servis və ya hücum"],
                 ["0xC0000234", "Hesab bloklanıb (locked out)", "Lockout-dan sonra davam edən cəhdlər"],
                 ["0xC000006F", "İcazəli saatlardan kənar giriş", "Qeyri-adi vaxt"],
                 ["0xC0000070", "Bu kompüterdən girişə icazə yoxdur", "Workstation məhdudiyyəti"],
                 ["0xC0000071", "Parolun müddəti bitib", "Çox vaxt servis hesabı problemi"],
                 ["0xC0000193", "Hesabın müddəti bitib", "Keçmiş işçi / müvəqqəti hesab"],
                 ["0xC000015B", "Bu Logon Type üçün hüquq yoxdur", "Məs. adi istifadəçi serverə RDP edir"]],
          note="Status və SubStatus-u sahə kimi oxuyun (EventData-da Status, SubStatus), mətnə yox: Failure Reason bir neçə kod üçün eyni ola bilər.", kind="tip"),
        S("4625-i şərh etmək: tək cəhd və nümunə",
          "Bir 4625 demək olar ki heç vaxt insident deyil: insanlar parolu səhv yazır. SOC üçün nümunə (pattern) vacibdir:\n"
          "• Bir hesab, çoxlu 0xC000006A, qısa müddət → brute force (və ya parolu dəyişib köhnəsini yadda saxlayan cihaz).\n"
          "• Çoxlu hesab, hər birinə 1–2 cəhd, eyni mənbə → password spraying.\n"
          "• Çoxlu 0xC0000064 müxtəlif adlarla → hesab adlarını təxmin etmə.\n"
          "• Uğursuzluqlardan sonra eyni mənbədən uğurlu 4624 → ən vacib siqnal: parol tapılıb ola bilər.\n"
          "Mənbə üçün IpAddress və WorkstationName, hədəf üçün TargetUserName, vaxt üçün TimeCreated istifadə olunur.",
          "Bir dəfə səhv nömrə yığmaq normaldır. Kimsə bütün qonşuların qapısını bir-bir yoxlayırsa, bu artıq başqa məsələdir.",
          note="\"Uğursuzluqlar → eyni mənbədən uğur\" ardıcıllığını həmişə axtarın. Bu, SIEM-də ən faydalı korrelyasiya qaydalarından biridir.", kind="soc"),
    ],
    [
        Q("q1", "SubStatus 0xC0000064 nə deməkdir?", ["Parol səhvdir", "Belə istifadəçi yoxdur", "Hesab bloklanıb", "Hesab söndürülüb"], 1,
          "0xC0000064: istifadəçi adı mövcud deyil. Parol səhvi 0xC000006A-dır."),
        Q("q2", "Bu hadisə nəyi göstərir?",
          ["Parol səhvdir", "Hesab söndürülmüş olduğu halda giriş cəhdi edilib", "Hesab bloklanıb", "Giriş uğurlu olub"], 1,
          "Status 0xC000006E / SubStatus 0xC0000072: hesab söndürülüb (disabled). Kim söndürülmüş hesabla daxil olmağa çalışır? Bu sual araşdırılmalıdır.",
          context="Account Name:\t\thelpdesk\nFailure Reason:\t\tAccount currently disabled.\nStatus:\t\t\t0xC000006E\nSub Status:\t\t0xC0000072\nSource Network Address:\t10.20.30.47"),
        Q("q3", "4625-də \"Account For Which Logon Failed → Security ID\" niyə NULL SID-dir?",
          ["Hücumçu SID-i silib", "Giriş baş tutmayıb və hesab müəyyənləşdirilməyib; ad TargetUserName-dədir", "Log korlanıb", "Hesab lokal hesabdır"], 1,
          "Uğursuz girişdə hesab təsdiqlənmədiyi üçün SID yazılmır. TargetUserName istifadəçinin yazdığı addır."),
        Q("q4", "Hansı nümunə ən çox diqqət tələb edir?",
          ["Bir istifadəçinin səhər bir dəfə parolu səhv yazması", "Bir mənbədən 7 hesaba 1–2 cəhd, sonra eyni mənbədən onlardan birinə uğurlu giriş",
           "Kilid ekranında səhv parol, sonra uğurlu açılış", "Parolu bitmiş servis hesabının gecə 0xC0000071 xətası"], 1,
          "Çoxlu hesab + az cəhd + eyni mənbə = spraying, ardınca uğurlu giriş: parol tapılıb ola bilər."),
    ],
)

# ---------------------------------------------------------------- 5. Logoff and session duration

LOGOFF = L(
    "logoff", "Çıxış hadisələri: 4634, 4647 və sessiyanın müddəti",
    "4634 sessiya bağlandı, 4647 isə istifadəçi çıxışı özü başlatdı deməkdir. 4624 ilə 4634-ü Logon ID ilə birləşdirib sessiyanın nə qədər davam etdiyini tapmaq olar.",
    [
        S("4634 və 4647 fərqi",
          "• 4647 \"User initiated logoff\": istifadəçi interaktiv sessiyadan (type 2, 10) özü çıxır (Start → Sign out). Yalnız interaktiv sessiyalarda olur.\n"
          "• 4634 \"An account was logged off\": sessiya həqiqətən məhv edilir. Bütün Logon Type-larda ola bilər.\n"
          "İnteraktiv çıxışda adətən əvvəl 4647, sonra 4634 gəlir. Şəbəkə sessiyalarında (type 3) isə yalnız 4634 olur və çox vaxt girişdən cəmi saniyələr və ya dəqiqələr sonra yazılır: paylaşımla iş bitən kimi sessiya bağlanır.",
          "4647 \"gedirəm\" demək, 4634 isə qapının arxadan bağlanmasıdır.",
          table=[["Hadisə", "Nə zaman", "Logon Type"],
                 ["4647", "İstifadəçi özü çıxır", "2, 10 (interaktiv)"],
                 ["4634", "Sessiya bağlanır", "Hamısı"],
                 ["4779 / 4778", "RDP sessiyası ayrıldı / yenidən qoşuldu (çıxış deyil)", "10"]]),
        S("Sessiyanın müddətini tapmaq",
          "Addımlar:\n"
          "1. 4624-də TargetLogonId-ni götürün (məs. 0x6B2E7F1).\n"
          "2. Eyni kompüterdə eyni TargetLogonId ilə 4634-ü tapın.\n"
          "3. Vaxt fərqi sessiyanın müddətidir. Arada SubjectLogonId = 0x6B2E7F1 olan hadisələr sessiyada edilənlərdir.\n"
          "Event Viewer-də bunun üçün Find və ya XML filtri, PowerShell-də isə EventData sahəsinə görə XPath istifadə olunur.",
          "Qonaq kartının giriş və çıxış saatı arasındakı fərq qonağın binada nə qədər qaldığını göstərir.",
          code="Get-WinEvent -LogName Security -FilterXPath \"*[EventData[Data[@Name='TargetLogonId']='0x6B2E7F1']]\" |\n  Select-Object TimeCreated, Id"),
        S("4634 olmayanda",
          "4634 həmişə olmur:\n"
          "• Kompüter qəfil söndürülüb və ya çöküb.\n"
          "• Log üzərinə yazılıb və ya hadisə toplanmayıb.\n"
          "• Sessiya hələ açıqdır.\n"
          "Ona görə 4634-ün yoxluğundan \"sessiya hələ də açıqdır\" nəticəsi çıxarmaq olmaz; başqa sübutlarla (yenidən başlatma 6005/6006, sonrakı fəaliyyət) yoxlayın.",
          "Çıxış qeydinin olmaması qonağın hələ içəridə olduğunu sübut etmir: bəlkə çıxış jurnalı itib.",
          note="Logon ID yenidən başlatmadan sonra təkrarlana bilər. Uzun dövrü araşdıranda Logon ID-ni həmişə kompüter adı və vaxt aralığı ilə birlikdə istifadə edin.", kind="warn"),
    ],
    [
        Q("q1", "İstifadəçi RDP sessiyasında Start → Sign out edir. Hansı ardıcıllıq gözlənilir?",
          ["4625 → 4624", "4647 → 4634", "4634 → 4624", "Yalnız 4779"], 1,
          "İnteraktiv çıxışda əvvəl 4647 (istifadəçi çıxışı başlatdı), sonra 4634 (sessiya bağlandı)."),
        Q("q2", "r.aliyev sessiyası nə qədər davam edib?",
          ["Təxminən 3 dəqiqə", "Təxminən 3 saat", "1 saniyə", "Hesablamaq olmaz"], 0,
          "Eyni Logon ID: 09:06:02 giriş, 09:09:15 çıxış: təxminən 3 dəqiqə 13 saniyə.",
          context="09:06:02  4624  TargetUserName=r.aliyev  TargetLogonId=0x6B2E7F1  LogonType=3\n09:06:30  5140  SubjectLogonId=0x6B2E7F1  ShareName=\\\\*\\Finance\n09:09:15  4634  TargetUserName=r.aliyev  TargetLogonId=0x6B2E7F1  LogonType=3"),
        Q("q3", "4779 hadisəsi nəyi göstərir?",
          ["İstifadəçi çıxdı", "RDP sessiyası ayrıldı (disconnect), sessiya açıq qalır", "Parol dəyişdi", "Uğursuz giriş"], 1,
          "4779 sessiyanın ayrılmasıdır, çıxış deyil. Sessiya serverdə qalır və 4778 ilə yenidən qoşula bilər."),
    ],
)

# ---------------------------------------------------------------- 6. Special privileges and explicit credentials

SPECIAL = L(
    "special-logons", "4672 və 4648: admin hüquqları və açıq kredensiallar",
    "4672 yeni sessiyaya xüsusi (admin səviyyəli) hüquqlar verildiyini göstərir. 4648 isə proses başqa hesabın kredensiallarını açıq şəkildə istifadə edəndə yazılır (runas, xəritələnmiş disk, bəzi lateral movement alətləri).",
    [
        S("4672: Special Logon",
          "4672 \"Special privileges assigned to new logon\" hadisəsi 4624-dən dərhal sonra, eyni Logon ID ilə yazılır, əgər sessiyanın tokenində həssas hüquqlar varsa: SeDebugPrivilege, SeBackupPrivilege, SeTcbPrivilege, SeTakeOwnershipPrivilege və s.\n"
          "SYSTEM, servis hesabları və adminlər üçün 4672 normaldır. SOC üçün sual: bu hesabın admin hüququ olmalıdırmı və bu kompüterdə?\n"
          "Faydalı qayda: \"adi istifadəçi qrupundakı hesab üçün 4672\" və ya \"admin hesabının qeyri-adi kompüterdə 4672-si\".",
          "4672 \"bu qonağa master açar verildi\" qeydidir.",
          code="4624  TargetUserName=t.mammadov  LogonType=10  TargetLogonId=0x5A31C02  ElevatedToken=%%1842\n4672  SubjectUserName=t.mammadov  SubjectLogonId=0x5A31C02  Privileges: SeDebugPrivilege, SeBackupPrivilege ...",
          note="İmtiyazlı hesabların siyahısını (Domain Admins, server adminləri) əlinizdə saxlayın: 4672-ni bu siyahı ilə müqayisə etmək ən sadə və faydalı yoxlamalardandır.", kind="soc"),
        S("4648: explicit credentials",
          "4648 \"A logon was attempted using explicit credentials\" hadisəsi o zaman yazılır ki, artıq daxil olmuş istifadəçinin prosesi başqa hesabın adını və parolunu açıq şəkildə verir:\n"
          "• runas /user:CDSLAB\\adm.user cmd.exe\n"
          "• net use \\\\server\\share /user:CDSLAB\\başqa.hesab\n"
          "• Scheduled task və ya servis başqa hesabla işə düşəndə\n"
          "• Bəzi uzaqdan icra alətləri.\n"
          "4648 MƏNBƏ kompüterdə yazılır (kredensialı istifadə edən tərəfdə). Subject: kim istifadə edir; Account Whose Credentials Were Used: kimin kredensialı; Target Server: hara.",
          "4648 \"başqasının açarı ilə qapı açmağa cəhd\" qeydidir.",
          "Katibə müdirin icazəsi ilə müdirin kartını götürüb arxivə girir. Bu, qaydada ola bilər, amma qeyd olunmalıdır.",
          table=[["Sahə", "Mənası"],
                 ["SubjectUserName", "Hazırda daxil olmuş hesab (kim edir)"],
                 ["TargetUserName / TargetDomainName", "İstifadə edilən kredensial"],
                 ["TargetServerName", "Hədəf kompüter (localhost = yerli)"],
                 ["ProcessName", "Kredensialı göndərən proses"]]),
        S("Lateral movement-də iki tərəf",
          "Hücumçu A kompüterindən B kompüterinə başqa hesabla keçəndə:\n"
          "• A-da (mənbə): 4648 (açıq kredensiallar), ola bilsin prosesin 4688-i.\n"
          "• B-də (hədəf): 4624 (çox vaxt type 3), admin hesabdırsa 4672.\n"
          "• DC-də: 4769 / 4776 (W4).\n"
          "Bu modulun SOC ssenarisində yalnız hədəf tərəfi (SRV-FS-01) var. Capstone-da hər iki tərəf birləşdiriləcək.",
          "Bir hadisəni həm göndərənin, həm də qəbul edənin jurnalında axtarmaq lazımdır.",
          note="Mənbə kompüterdə 4648, hədəfdə isə eyni vaxtda type 3 4624: bu cütlük lateral movement üçün güclü siqnaldır.", kind="soc"),
    ],
    [
        Q("q1", "4672 harada və nə ilə birlikdə görünür?",
          ["DC-də 4625 ilə", "Girilən kompüterdə, 4624-dən dərhal sonra eyni Logon ID ilə", "Yalnız Sysmon-da", "Yalnız System log-unda"], 1,
          "4672 4624-dən sonra eyni sessiya üçün yazılır, əgər tokendə həssas hüquqlar varsa."),
        Q("q2", "4648 hansı kompüterdə yazılır?",
          ["Hədəf kompüterdə", "Kredensialı açıq istifadə edən mənbə kompüterdə", "Yalnız DC-də", "Heç yerdə"], 1,
          "4648 kredensialı istifadə edən tərəfdə yazılır. Hədəfdə isə 4624 (çox vaxt type 3) görünür."),
        Q("q3", "Bu 4648 nəyi göstərir?",
          ["a.karimova öz parolu ilə daxil olub", "a.karimova-nın sessiyasında bir proses r.aliyev-in kredensialları ilə SRV-FS-01-ə qoşulmağa çalışıb",
           "r.aliyev a.karimova-nın kompüterinə daxil olub", "Hesab bloklanıb"], 1,
          "Subject a.karimova-dır, istifadə edilən kredensial r.aliyev-indir, hədəf SRV-FS-01. Bu, başqasının kredensialı ilə uzaq qoşulmadır.",
          context="Subject: Account Name: a.karimova\nAccount Whose Credentials Were Used: Account Name: r.aliyev  Account Domain: CDSLAB\nTarget Server Name: SRV-FS-01\nProcess Name: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
    ],
)

# ---------------------------------------------------------------- 7. RDP trail

RDP = L(
    "rdp", "RDP girişlərinin izi",
    "RDP girişi Security-də 4624 Logon Type 10, ayrılma/qoşulma 4779/4778, TerminalServices-LocalSessionManager/Operational-da isə 21, 22, 23, 24, 25 hadisələri ilə görünür. NLA ilə uğursuz RDP cəhdi isə Logon Type 3 kimi yazılır.",
    [
        S("RDP sessiyasının həyat dövrü",
          "Bir RDP sessiyası bir neçə kanalda iz qoyur. Hamısı hədəf (RDP edilən) kompüterdədir.",
          "RDP sessiyası otel otağına bənzəyir: qeydiyyat (21), açar verildi (22), otaqdan çıxdı amma əşyaları qaldı (24), geri qayıtdı (25), hesabı bağladı (23).",
          table=[["Mərhələ", "Security", "LocalSessionManager/Operational"],
                 ["Uğurlu giriş", "4624 type 10 (+4672 admin üçün)", "21 Session logon succeeded"],
                 ["Masaüstü hazırdır", "—", "22 Shell start notification"],
                 ["Ayrılma (pəncərəni bağladı, şəbəkə qırıldı)", "4779", "24 Session has been disconnected"],
                 ["Yenidən qoşulma", "4778", "25 Session reconnection succeeded"],
                 ["Çıxış", "4647, 4634", "23 Session logoff succeeded"]],
          note="TerminalServices-RemoteConnectionManager/Operational 1149 da \"istifadəçi autentifikasiyadan keçdi\" kimi tez-tez istifadə olunur, amma adı bir az aldadıcıdır: o, şəbəkə bağlantısının qəbul edildiyini göstərir.", kind="tip"),
        S("NLA və uğursuz RDP cəhdləri",
          "Müasir Windows-da RDP Network Level Authentication (NLA) ilə işləyir: parol masaüstü açılmamışdan əvvəl şəbəkə səviyyəsində yoxlanılır. Buna görə səhv parolla RDP cəhdi 4625-də Logon Type 10 deyil, Logon Type 3 kimi yazılır.\n"
          "Nəticə: \"4625 type 10 yoxdur, deməli RDP brute force yoxdur\" düşüncəsi səhvdir. RDP serverində 4625 type 3-lərə də baxmaq lazımdır, xüsusən mənbə IP-si RDP edən kompüterdirsə.",
          "NLA qapıçının qonağı qapını açmadan əvvəl, interkomda yoxlamasıdır. Uğursuz cəhd \"interkom\" qeydi kimi yazılır, \"otağa giriş\" kimi yox.",
          code="08:40:02  4625  t.mammadov  LogonType=3  NTLM  IpAddress=10.20.30.62  Workstation=WS-IT-02   (səhv parol, NLA)\n08:40:12  4624  t.mammadov  LogonType=10  IpAddress=10.20.30.62                          (uğurlu RDP)\n08:40:13  LSM 21  Session logon succeeded  Source 10.20.30.62"),
        S("RDP-ni araşdırmaq",
          "Suallar:\n"
          "• Kim? TargetUserName. Bu hesab bu serverə RDP etməlidirmi?\n"
          "• Haradan? IpAddress (və LSM 21-də Source Network Address). Mənbə admin stansiyasıdırmı?\n"
          "• Nə vaxt? İş saatıdırmı, dəyişiklik tiketi varmı?\n"
          "• Sessiyada nə edildi? Eyni Logon ID ilə 4688, 4672, 5140, Sysmon hadisələri.\n"
          "MITRE: T1021.001 (Remote Services: RDP).",
          "Uzaqdan giriş icazəli bir xidmətdir, amma hər girişin \"kim, haradan, nə üçün\" cavabı olmalıdır.",
          note="Xaricdən (internetdən) RDP cəhdləri ümumiyyətlə olmamalıdır: RDP birbaşa internetə açıq olmamalıdır. Belə hadisələr görünürsə, bu özü tapıntıdır.", kind="warn"),
    ],
    [
        Q("q1", "NLA aktivdir. İstifadəçi RDP-də parolu səhv yazır. 4625-də hansı Logon Type görünəcək?", ["10", "3", "2", "7"], 1,
          "NLA ilə parol şəbəkə səviyyəsində yoxlanılır, uğursuzluq Logon Type 3 kimi yazılır."),
        Q("q2", "Hansı hadisə RDP sessiyasının ayrıldığını (çıxış etmədən) göstərir?", ["4647", "4779 / LSM 24", "4624", "LSM 21"], 1,
          "4779 Security-də, 24 isə LocalSessionManager-də ayrılmanı göstərir. Sessiya açıq qalır."),
        Q("q3", "Bu ardıcıllıq necə şərh olunur?",
          ["RDP brute force", "Admin parolu bir dəfə səhv yazıb, 10 saniyə sonra uğurla RDP edib: normal fəaliyyət", "Pass-the-Hash", "Hesab bloklanıb"], 1,
          "Bir səhv və dərhal uğurlu giriş, eyni admin stansiyasından, iş saatında: adi istifadəçi səhvi. Kontekst (kim, haradan) bunu təsdiqləyir.",
          context="08:40:02  4625  t.mammadov  LogonType=3  10.20.30.62 (WS-IT-02, IT admin stansiyası)\n08:40:12  4624  t.mammadov  LogonType=10  10.20.30.62\n08:40:13  LSM 21  Source Network Address: 10.20.30.62"),
    ],
)

# ---------------------------------------------------------------- 8. Attack patterns

ATTACKS = L(
    "patterns", "Brute force, password spraying və credential stuffing",
    "Brute force bir hesaba çoxlu parol, password spraying çoxlu hesaba az parol, credential stuffing isə başqa yerdən oğurlanmış istifadəçi/parol cütləridir. Hər birinin 4625 nümunəsi fərqlidir.",
    [
        S("Üç əsas parol hücumu",
          "MITRE ATT&CK T1110 (Brute Force) alt texnikaları:",
          "Brute force bir qapını bütün açarlarla yoxlamaqdır. Spraying isə bir açarla bütün qapıları yoxlamaqdır.",
          table=[["Növ", "MITRE", "4625 nümunəsi", "Lockout"],
                 ["Brute force (password guessing)", "T1110.001", "Bir hesab, çoxlu parol, qısa müddət, çoxlu 0xC000006A", "Tez bloklanır (4740, 0xC0000234)"],
                 ["Password spraying", "T1110.003", "Çoxlu hesab, hər birinə 1–2 cəhd, aralarla təkrar", "Bloklanmır: hər hesaba az cəhd"],
                 ["Credential stuffing", "T1110.004", "Müxtəlif hesablar, hər birinə öz parolu (sızmış siyahıdan)", "Adətən bloklanmır"],
                 ["Password cracking", "T1110.002", "Log-da görünmür: hash oflayn sındırılır", "—"]]),
        S("Spraying-i tanımaq",
          "Spraying lockout siyasətindən yayınmaq üçün qurulur: hesab, məsələn, 30 dəqiqədə 10 səhvdən sonra bloklanırsa, hücumçu hər hesaba 30 dəqiqədə 1–2 parol yoxlayır.\n"
          "Əlamətlər:\n"
          "• Bir mənbə IP-dən qısa müddətdə çoxlu fərqli TargetUserName.\n"
          "• Eyni SubStatus (0xC000006A) əksər hesablarda, bəzilərində 0xC0000064 (mövcud olmayan ad) və 0xC0000072 (söndürülmüş).\n"
          "• Raundlar: bir neçə saniyə ara ilə bütün hesablar, sonra bir neçə dəqiqə fasilə, sonra yenə.\n"
          "• Çox vaxt NTLM (LogonProcess NtLmSsp).\n"
          "• Ən vacibi: raunddan sonra eyni mənbədən uğurlu 4624.",
          "Biri bütün qonşuların qapısını eyni açarla yoxlayır, sonra yarım saat gözləyib başqa açarla yenidən gəzir.",
          code="# mənbə IP üzrə neçə fərqli hesab sınanıb?\nGet-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} | ForEach-Object {\n  $x = [xml]$_.ToXml()\n  $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }\n  [pscustomobject]@{ Ip = $d.IpAddress; User = $d.TargetUserName }\n} | Group-Object Ip | ForEach-Object {\n  [pscustomobject]@{ Ip = $_.Name; Attempts = $_.Count; Users = ($_.Group.User | Sort-Object -Unique).Count }\n}"),
        S("Yanlış həyəcanlar (false positive)",
          "Hər 4625 dalğası hücum deyil:\n"
          "• Parolu dəyişmiş istifadəçinin telefonu/köhnə xəritələnmiş diski köhnə parolu təkrar göndərir: bir hesab, eyni mənbə, müntəzəm.\n"
          "• Parolu bitmiş servis hesabı: 0xC0000071, eyni hesab, servis serverindən.\n"
          "• Zəif yazılmış skript mövcud olmayan hesabla qoşulur: 0xC0000064, eyni ad.\n"
          "• Vulnerability scanner (icazəli): təsdiqlənmiş tarama vaxtı və mənbəyi.\n"
          "Ayırd etmək üçün: mənbə kimindir, hansı hesablar, hansı kodlar, raund nümunəsi varmı, sonra uğur varmı.",
          "Siqnalizasiya hər dəfə səslənəndə oğru olmur: bəzən külək pəncərəni yelləyir. Fərqi detallara baxmaq göstərir.",
          note="İcazəli tarama və sınaq fəaliyyəti üçün SOC-da \"gözlənilən fəaliyyət\" siyahısı saxlanılır; amma onu da yoxlamaq lazımdır: mənbə və vaxt uyğundurmu?", kind="soc"),
    ],
    [
        Q("q1", "Bu nümunə hansı hücumdur?",
          ["Brute force", "Password spraying", "Credential stuffing", "Normal fəaliyyət"], 1,
          "Bir mənbədən çoxlu hesaba hər birinə bir cəhd: password spraying (T1110.003).",
          context="09:02:10 4625 Administrator 0xC000006A 10.20.30.47\n09:02:13 4625 r.aliyev      0xC000006A 10.20.30.47\n09:02:16 4625 s.huseynli    0xC000006A 10.20.30.47\n09:02:20 4625 t.mammadov    0xC000006A 10.20.30.47\n09:02:27 4625 helpdesk      0xC0000072 10.20.30.47\n09:02:30 4625 j.doe         0xC0000064 10.20.30.47"),
        Q("q2", "Niyə password spraying çox vaxt hesabları bloklamır?",
          ["Spraying parol yoxlamır", "Hər hesaba lockout həddindən az cəhd edilir", "Lockout yalnız lokal hesablarda işləyir", "NTLM lockout-u söndürür"], 1,
          "Hücumçu hər hesaba müəyyən müddətdə 1–2 cəhd edir, lockout həddi (məs. 10) keçilmir."),
        Q("q3", "Hansı nümunə çox güman ki yanlış həyəcandır?",
          ["Bir IP-dən 40 hesaba bir-bir cəhd", "svc_report hesabı üçün hər 5 dəqiqədən bir 0xC0000071, eyni hesabat serverindən",
           "Bir hesaba 3 dəqiqədə 200 cəhd", "Spraying-dən sonra eyni IP-dən uğurlu giriş"], 1,
          "0xC0000071 parolun müddətinin bitməsidir: servis hesabı köhnə parolla işləyir. Bu, konfiqurasiya problemidir, amma yenə də düzəldilməlidir."),
    ],
)

# ---------------------------------------------------------------- 9. Investigation workflow

WORKFLOW = L(
    "workflow", "Autentifikasiya alertini araşdırmaq: addım-addım",
    "Alertdən başlayıb mənbəyə, hesablara, uğurlu girişə, sessiyaya və nəticəyə gedən ardıcıllıq: kim, haradan, nə vaxt, necə, sonra nə oldu.",
    [
        S("Pivot ardıcıllığı",
          "Autentifikasiya alerti (məs. \"çoxlu uğursuz giriş\") üçün praktik ardıcıllıq:\n"
          "1. Mənbə: IpAddress və WorkstationName. Bu kimindir (CMDB, DHCP, DNS)?\n"
          "2. Hədəf hesablar: neçə fərqli TargetUserName, hansı SubStatus kodları?\n"
          "3. Nümunə: brute force, spraying, enumeration, yoxsa konfiqurasiya xətası?\n"
          "4. Uğur: eyni mənbədən 4624 varmı? Hansı hesab, hansı Logon Type, hansı protokol?\n"
          "5. Sessiya: o Logon ID ilə nə edilib (5140, 4688, 4672)? Nə vaxt bitib (4634)?\n"
          "6. Kontekst: hesab sahibi o vaxt harada idi? Mənbə kompüterdə başqa alert varmı?\n"
          "7. Nəticə və tədbirlər.",
          "Detektiv kimi: əvvəl \"kim gəldi\", sonra \"hansı qapıları yoxladı\", sonra \"hansını açdı\" və \"içəridə nə etdi\".",
          table=[["Addım", "Sual", "Sahə / hadisə"],
                 ["1", "Haradan?", "IpAddress, WorkstationName"],
                 ["2", "Kimə qarşı?", "4625 TargetUserName, SubStatus"],
                 ["3", "Necə?", "Vaxt nümunəsi, LogonType, AuthenticationPackageName"],
                 ["4", "Alındımı?", "4624 eyni mənbədən"],
                 ["5", "Sonra nə oldu?", "Logon ID → 5140, 4688, 4672, 4634"],
                 ["6", "Normaldırmı?", "İstifadəçi, təqvim, CMDB, başqa alertlər"]]),
        S("Baseline: normal nədir?",
          "Şübhəlini tanımaq üçün normalı bilmək lazımdır. SRV-FS-01 üçün normal:\n"
          "• İş saatlarında istifadəçilərdən type 3 Kerberos girişləri (xəritələnmiş disklər).\n"
          "• svc_backup-dan hər gecə və səhər type 3 (backup).\n"
          "• Yalnız IT adminlərindən (WS-IT-02) type 10 RDP.\n"
          "Bu baseline-a uyğun gəlməyən hər şey sual doğurur: maliyyə işçisinin hesabı ilə NTLM, maliyyə iş stansiyasından, iclas vaxtında.",
          "Hər səhər eyni saatda gələn poçtalyon normaldır. Gecə üçdə qapını döyən poçtalyon isə başqa məsələdir."),
        S("Tədbirlər (response)",
          "Kredensialın ələ keçirildiyi təsdiqlənəndə tipik tədbirlər:\n"
          "• Hesabın parolunu sıfırlamaq və aktiv sessiyaları bağlamaq (lazım olsa hesabı müvəqqəti söndürmək).\n"
          "• Mənbə kompüteri təcrid etmək (EDR network isolation), çünki spraying oradan gəlib.\n"
          "• Hesabın girdiyi bütün sistemləri yoxlamaq: hansı fayllar oxundu / dəyişdi (5145, 4663, fayl serveri audit).\n"
          "• Eyni mənbədən digər sistemlərə qarşı cəhdləri axtarmaq (SIEM).\n"
          "• Uzunmüddətli: MFA, NTLM-in məhdudlaşdırılması, güclü parol siyasəti, spraying üçün SIEM qaydası.\n"
          "Sübut toplamadan log silmək, kompüteri yenidən qurmaq kimi addımlar edilməz.",
          "Açar oğurlananda qıfıl dəyişdirilir, oğrunun girdiyi otaqlar yoxlanılır və oğrunun haradan gəldiyi araşdırılır.",
          note="Hesabın sahibi ilə danışarkən onu günahlandırmayın: spraying zamanı parolu tapılan istifadəçi çox vaxt sadəcə zəif və ya təkrarlanan parol istifadə edib.", kind="soc"),
    ],
    [
        Q("q1", "Spraying alertində uğursuzluqların siyahısını yoxladıqdan sonra ən vacib növbəti addım hansıdır?",
          ["Alerti bağlamaq", "Eyni mənbədən uğurlu 4624 olub-olmadığını yoxlamaq", "Bütün hesabları silmək", "Serveri yenidən başlatmaq"], 1,
          "Uğursuz cəhdlər hələ zərər deyil. Uğurlu giriş varsa, hesab ələ keçirilib ola bilər və araşdırma sessiyaya keçir."),
        Q("q2", "r.aliyev-in iş stansiyası WS-FIN-03 (10.20.30.43)-dür və o, 09:00–09:30 UTC iclasdadır. Giriş 09:06-da 10.20.30.47-dən olub. Nəticə?",
          ["Normal: istifadəçi öz kompüterindən daxil olub", "Şübhəli: mənbə onun kompüteri deyil və o, həmin vaxt iclasdadır", "Hesablamaq olmaz", "DC səhv edib"], 1,
          "Mənbə başqa kompüterdir, vaxt istifadəçinin iclası ilə üst-üstə düşür və giriş spraying-dən dərhal sonradır: kredensialın ələ keçirilməsi ehtimalı yüksəkdir."),
        Q("q3", "Hansı tədbir sübutu məhv edir və edilməməlidir?",
          ["r.aliyev-in parolunu sıfırlamaq", "WS-FIN-07-ni şəbəkədən təcrid etmək", "SRV-FS-01-in Security log-unu \"təmizləmək\"", "SIEM-də eyni mənbədən digər cəhdləri axtarmaq"], 2,
          "Log-u təmizləmək sübutu məhv edir (və 1102 yaradır). Digərləri düzgün cavab tədbirləridir."),
    ],
)

LESSONS = (BASICS, E4624, TYPES, E4625, LOGOFF, SPECIAL, RDP, ATTACKS, WORKFLOW)

# ---------------------------------------------------------------- Lab on SRV-FS-01

LAB = (
    T("l1", "events", "SRV-FS-01-in Security log-unda neçə uğursuz giriş (4625) var?",
      "Security → Event IDs: 4625 → 12 hadisə: 08:40:02-də t.mammadov (1) və 09:02–09:06 arasında 10.20.30.47-dən 11 cəhd.",
      accept=("12",), hint="Security → Event IDs xanasına 4625.", level="beginner"),
    T("l2", "events", "Uğursuz girişlərin əksəriyyəti hansı IP ünvandan gəlib?",
      "11 cəhd 10.20.30.47-dən (WorkstationName WS-FIN-07) gəlib. Bu, W1-dəki maliyyə iş stansiyasıdır.",
      accept=("10.20.30.47",), hint="4625 hadisələrində Network Information → Source Network Address.", level="beginner"),
    T("l3", "events", "t.mammadov 12:40 (yerli) civarında SRV-FS-01-ə necə daxil olub?",
      "08:40:12 UTC 4624, LogonType 10 (RemoteInteractive), mənbə 10.20.30.62 (WS-IT-02). LocalSessionManager 21 də bunu təsdiqləyir. Admin olduğu üçün 4672 də var.",
      options=("Logon Type 10: RDP", "Logon Type 3: paylaşıma qoşulma", "Logon Type 2: serverin klaviaturası arxasında", "Logon Type 5: servis kimi"),
      correct=0, hint="User xanasına t.mammadov yazın, 4624-ə baxın.", level="beginner"),
    T("l4", "events", "10.20.30.47-dən neçə FƏRQLİ hesaba uğursuz giriş cəhdi edilib?",
      "Administrator, r.aliyev, s.huseynli, t.mammadov, svc_backup, helpdesk, j.doe: 7 hesab. 11 cəhd, 2 raund. Çoxlu hesab, hər birinə 1–2 cəhd: password spraying.",
      accept=("7", "yeddi"), hint="4625 + Find: 10.20.30.47; hər hadisədə Account Name-ə baxın.", level="intermediate"),
    T("l5", "events", "j.doe üçün 4625-də SubStatus 0xC0000064-dür. Bu nə deməkdir?",
      "0xC0000064: belə istifadəçi yoxdur. Hücumçunun siyahısında mövcud olmayan ad var: hesab adları təxmin edilib və ya köhnə siyahı istifadə olunub.",
      options=("Belə istifadəçi adı mövcud deyil", "Parol səhvdir", "Hesab bloklanıb", "Hesab söndürülüb"),
      correct=0, level="intermediate"),
    T("l6", "events", "helpdesk hesabı üçün 4625-də Status 0xC000006E, SubStatus 0xC0000072-dir. Səbəb nədir?",
      "0xC0000072: hesab söndürülüb (Account currently disabled). Söndürülmüş hesaba cəhd hücumçunun ümumi hesab adları siyahısından istifadə etdiyini göstərir.",
      options=("Hesab söndürülüb", "Parolun müddəti bitib", "İcazəli saatlardan kənar", "Hesab bloklanıb"),
      correct=0, level="intermediate"),
    T("l7", "events", "Spraying-dən sonra 10.20.30.47-dən hansı hesabla UĞURLU giriş olub?",
      "09:06:02 UTC 4624: r.aliyev, LogonType 3, NTLM (NtLmSsp, NTLM V2), WorkstationName WS-FIN-07, IP 10.20.30.47. Bu, ikinci raundun sonuncu cəhdidir: parol tapılıb.",
      accept=("r.aliyev", "CDSLAB\\r.aliyev"), hint="Event IDs: 4624, Find: 10.20.30.47.", level="intermediate"),
    T("l8", "events", "Həmin r.aliyev sessiyası nə vaxt bağlanıb? UTC ilə HH:MM:SS yazın.",
      "4624-də TargetLogonId = 0x6B2E7F1. Eyni Logon ID ilə 4634 09:09:15 UTC-dədir (yerli 13:09:15). Arada 5140: IPC$ və \\\\*\\Finance paylaşımı. Sessiya ~3 dəqiqə davam edib.",
      accept=("09:09:15", "9:09:15", "09:09:15 utc"), level="advanced"),
    T("l9", "events", "08:40:02-də t.mammadov üçün 4625 (Logon Type 3, WS-IT-02), 10 saniyə sonra isə 4624 Logon Type 10 var. Ən düzgün şərh hansıdır?",
      "NLA ilə səhv RDP parolu Logon Type 3 kimi yazılır. Admin öz stansiyasından (WS-IT-02) bir dəfə səhv yazıb, sonra uğurla RDP edib, LSM 21 də var: normal fəaliyyət. Spraying ilə qarışdırılmamalıdır: mənbə, vaxt və nümunə fərqlidir.",
      options=("RDP parolu bir dəfə səhv yazılıb (NLA səbəbindən type 3), sonra uğurlu RDP: normal",
               "Spraying-in bir hissəsidir", "Pass-the-Hash hücumudur", "Hesab bloklanıb, sonra açılıb"),
      correct=0, level="advanced"),
)

# ---------------------------------------------------------------- SOC scenario

_ALERT = """SIEM alert: Multiple failed logons from a single source
Severity: Medium        Time: 2026-11-18 09:07 UTC
Host: SRV-FS-01.cdslab.example (10.20.10.40)
Rule: >= 5 distinct accounts with 4625 from one IpAddress within 10 minutes
Source: 10.20.30.47"""

_SUMMARY = """Get-WinEvent: SRV-FS-01, Security, 4624/4625, 09:00–09:10 UTC (sahələr EventData-dan).
Hamısında: LogonType=3, WorkstationName=WS-FIN-07, AuthenticationPackageName=NTLM.

Time (UTC) Id    TargetUserName SubStatus   IpAddress
09:02:10   4625  Administrator  0xC000006A  10.20.30.47
09:02:13   4625  r.aliyev       0xC000006A  10.20.30.47
09:02:16   4625  s.huseynli     0xC000006A  10.20.30.47
09:02:20   4625  t.mammadov     0xC000006A  10.20.30.47
09:02:23   4625  svc_backup     0xC000006A  10.20.30.47
09:02:27   4625  helpdesk       0xC0000072  10.20.30.47
09:02:30   4625  j.doe          0xC0000064  10.20.30.47
09:05:40   4625  Administrator  0xC000006A  10.20.30.47
09:05:46   4625  s.huseynli     0xC000006A  10.20.30.47
09:05:52   4625  t.mammadov     0xC000006A  10.20.30.47
09:05:57   4625  svc_backup     0xC000006A  10.20.30.47
09:06:02   4624  r.aliyev       -           10.20.30.47

helpdesk: Status 0xC000006E (digərləri 0xC000006D). 4624 r.aliyev: LmPackageName NTLM V2."""

_SESSION = """4624  09:06:02.902  TargetUserName=r.aliyev  TargetLogonId=0x6B2E7F1  LogonType=3  ElevatedToken=%%1843
5140  09:06:03.118  SubjectUserName=r.aliyev  SubjectLogonId=0x6B2E7F1  ShareName=\\\\*\\IPC$      IpAddress=10.20.30.47
5140  09:06:30.740  SubjectUserName=r.aliyev  SubjectLogonId=0x6B2E7F1  ShareName=\\\\*\\Finance   ShareLocalPath=D:\\Shares\\Finance
4634  09:09:15.366  TargetUserName=r.aliyev  TargetLogonId=0x6B2E7F1  LogonType=3"""

_CONTEXT = """CMDB / AD:
  10.20.30.47  WS-FIN-07  Finance  istifadəçi: a.karimova   (W1: bu kompüterdən 08:55-dən bəri 198.51.100.23:443 beaconing)
  10.20.30.43  WS-FIN-03  Finance  istifadəçi: r.aliyev
  helpdesk     söndürülüb (2026-06-30, köhnə ümumi hesab)
  j.doe        AD-də yoxdur

Domen hesab bloklama siyasəti (Default Domain Policy):
  Account lockout threshold: 10 invalid logon attempts
  Reset account lockout counter after: 30 minutes

r.aliyev-in Outlook təqvimi: 18.11.2026 12:30–13:30 (yerli) — \"Q4 budget review\", 3-cü mərtəbə iclas otağı.
SRV-FS-01 normal davranış: istifadəçilər Kerberos ilə type 3; NTLM yalnız svc_backup (Linux backup serveri) üçün."""

SOC = Soc(
    title="SRV-FS-01: bir mənbədən çoxlu uğursuz giriş",
    brief="18.11.2026, 09:07 UTC. SIEM alerti: SRV-FS-01 fayl serverində 10 dəqiqə ərzində bir IP ünvandan 5-dən çox fərqli hesaba uğursuz giriş. "
          "Sizdən gözlənilən: nümunəni müəyyən etmək, uğurlu giriş olub-olmadığını və onun legitim olub-olmadığını yoxlamaq, nəticə (verdict) və ilk tədbirləri təklif etmək.",
    evidence=(("SIEM alerti", _ALERT), ("4624 / 4625 xülasəsi", _SUMMARY), ("r.aliyev sessiyası (Logon ID 0x6B2E7F1)", _SESSION),
              ("Kontekst: CMDB, AD, siyasət, təqvim", _CONTEXT)),
    tasks=(
        T("s1", "evidence", "Uğursuz cəhdlərin nümunəsi hansı hücuma uyğundur?",
          "7 fərqli hesab, hər birinə 1–2 cəhd, iki raund (09:02 və 09:05), eyni mənbə, NTLM: password spraying.",
          options=("Password spraying", "Bir hesaba brute force", "Parolu bitmiş servis hesabı", "İcazəli vulnerability scan"), correct=0),
        T("s2", "evidence", "Bu fəaliyyətin MITRE ATT&CK texnika ID-sini yazın (alt texnika ilə).",
          "T1110.003 Brute Force: Password Spraying.", accept=("T1110.003",)),
        T("s3", "evidence", "Niyə heç bir hesab bloklanmayıb?",
          "Lockout həddi 30 dəqiqədə 10 səhvdir; hər hesaba 1–2 cəhd edilib. Spraying məhz buna görə bu cür qurulur.",
          options=("Hər hesaba edilən cəhd sayı lockout həddindən (10) xeyli azdır", "NTLM lockout-u söndürür",
                   "Lockout siyasəti yoxdur", "Hesablar admin olduğu üçün bloklanmır"), correct=0),
        T("s4", "evidence", "09:06:02-dəki r.aliyev girişi legitimdirmi?",
          "Xeyr: mənbə onun kompüteri (WS-FIN-03) deyil, WS-FIN-07-dir; o, iclasdadır; giriş spraying raundunun dərhal ardıcadır; protokol bu serverdə istifadəçilər üçün qeyri-adi olan NTLM-dir.",
          options=("Xeyr: başqa kompüterdən, iclas vaxtında, spraying-in ardınca, NTLM ilə", "Bəli: düzgün parol daxil edilib",
                   "Bəli: Logon Type 3 həmişə normaldır", "Müəyyən etmək mümkün deyil"), correct=0),
        T("s5", "evidence", "Sessiya ərzində hansı paylaşım açılıb? (adını yazın, məs. HR)",
          "5140: \\\\*\\Finance (D:\\Shares\\Finance). IPC$ isə hər SMB bağlantısında açılan xidməti paylaşımdır.",
          accept=("Finance", "\\\\*\\Finance", "D:\\Shares\\Finance")),
        T("s6", "evidence", "Nəticə (verdict) hansıdır?",
          "True Positive: WS-FIN-07-dən password spraying, r.aliyev-in kredensialı ələ keçirilib və Finance paylaşımına giriş edilib. W1-dəki beaconing ilə birlikdə WS-FIN-07 kompromis olunmuş sayılır.",
          options=("True Positive: spraying uğurlu olub, r.aliyev kompromis olunub", "False Positive: istifadəçi parolu unudub",
                   "Benign Positive: icazəli tarama", "Inconclusive: sübut yoxdur"), correct=0),
        T("s7", "evidence", "İlk tədbirlər üçün ən düzgün seçim hansıdır?",
          "Parolu sıfırlamaq + sessiyaları bağlamaq, WS-FIN-07-ni təcrid etmək, Finance paylaşımında oxunan/dəyişən faylları yoxlamaq, 10.20.30.47-dən başqa sistemlərə cəhdləri axtarmaq. Log silmək və ya alerti bağlamaq səhvdir.",
          options=("r.aliyev parolunu sıfırlamaq və sessiyalarını bağlamaq, WS-FIN-07-ni təcrid etmək, Finance-dəki fəaliyyəti və digər hədəfləri yoxlamaq",
                   "Yalnız r.aliyev-ə e-poçtla xəbərdarlıq göndərmək", "SRV-FS-01 log-larını təmizləyib serveri yenidən başlatmaq",
                   "Alerti bağlamaq, çünki heç bir hesab bloklanmayıb"), correct=0),
    ),
    conclusion="Qısa insident qeydi yazın: nə baş verdi (nümunə və MITRE), hansı hesab ələ keçdi və necə bildiniz, sessiyada nə edildi, verdict və ilk 3–4 tədbir.",
    model_answer="18.11.2026, 09:02–09:06 UTC: 10.20.30.47 (WS-FIN-07, a.karimova-nın kompüteri) SRV-FS-01-ə qarşı NTLM ilə password spraying edib (T1110.003): "
                 "7 hesab (Administrator, r.aliyev, s.huseynli, t.mammadov, svc_backup, söndürülmüş helpdesk, mövcud olmayan j.doe), 2 raund, 11 uğursuz cəhd; lockout həddi (10/30 dəq) keçilmədiyi üçün heç bir hesab bloklanmayıb.\n"
                 "09:06:02-də eyni mənbədən r.aliyev ilə uğurlu şəbəkə girişi olub (4624 type 3, NTLM V2, Logon ID 0x6B2E7F1). Giriş legitim deyil: r.aliyev-in kompüteri WS-FIN-03-dür, o, həmin vaxt iclasda idi, "
                 "və bu serverdə istifadəçilər normalda Kerberos istifadə edir (T1078.002 Valid Accounts: Domain Accounts).\n"
                 "Sessiyada \\\\*\\Finance paylaşımı açılıb (5140, 09:06:30), sessiya 09:09:15-də bağlanıb.\n"
                 "Verdict: True Positive. WS-FIN-07 artıq beaconing-ə görə şübhəli idi (W1); indi daxili şəbəkədə kredensial hücumunun mənbəyidir.\n"
                 "Tədbirlər: r.aliyev parolunu sıfırlamaq və sessiyalarını bağlamaq; WS-FIN-07-ni təcrid etmək; Finance paylaşımında 09:06–09:09 arası fayl fəaliyyətini (5145/4663, fayl serveri audit) yoxlamaq; "
                 "SIEM-də 10.20.30.47-dən digər hostlara (DC-01, Linux serverlər) qarşı cəhdləri axtarmaq; spraying edilən digər hesabların parollarının zəifliyini qiymətləndirmək; uzunmüddətli: MFA və NTLM-in məhdudlaşdırılması.",
    key_points=(
        "Nümunə password spraying kimi tanınıb (çoxlu hesab, az cəhd, raundlar) və T1110.003 göstərilib.",
        "Uğurlu 4624 (r.aliyev, 09:06:02, type 3, NTLM) tapılıb və niyə legitim olmadığı əsaslandırılıb (mənbə, təqvim, protokol).",
        "Logon ID ilə sessiyada edilənlər (5140 Finance) və müddəti tapılıb.",
        "Lockout-un niyə işləmədiyi izah olunub.",
        "Verdict True Positive və W1 ilə əlaqə (WS-FIN-07) qeyd olunub.",
        "Konkret tədbirlər: parol sıfırlama, təcrid, fayl fəaliyyətinin yoxlanması, digər hədəflərin axtarılması.",
    ),
    level="intermediate",
    solution=(
        ("Yanaşma", "Autentifikasiya alertində ardıcıllıq: mənbə → hədəf hesablar → nümunə → uğur varmı → sessiyada nə edildi → kontekst → verdict. "
                    "Uğursuz cəhdlər özlüyündə zərər deyil; araşdırmanın mərkəzi \"uğurlu giriş olubmu və legitimdirmi?\" sualıdır."),
        ("Sübutların oxunması", "• Xülasədə 11 × 4625: hamısı 10.20.30.47 / WS-FIN-07, type 3, NTLM. SubStatus-lar: 0xC000006A (parol səhv), 0xC0000072 (helpdesk söndürülüb), 0xC0000064 (j.doe yoxdur).\n"
                                "• Vaxtlar: 09:02:10–09:02:30 (7 hesab, ~3 s ara) və 09:05:40–09:06:02 (5 hesab). İki raund, ikinci raundda artıq yoxlanılmayan hesablar (helpdesk, j.doe) çıxarılıb: avtomatlaşdırılmış alət.\n"
                                "• 09:06:02 4624 r.aliyev: ikinci raundun sonuncu cəhdi uğurlu olub.\n"
                                "• Logon ID 0x6B2E7F1: IPC$ → Finance → 4634 09:09:15.\n"
                                "• Kontekst: WS-FIN-07 a.karimova-nındır və W1-də beaconing edir; r.aliyev-in kompüteri WS-FIN-03-dür, iclasdadır; lockout 10/30 dəq."),
        ("Tapıntılar", "1. Password spraying (T1110.003) WS-FIN-07-dən.\n2. r.aliyev-in kredensialı ələ keçirilib (T1078.002).\n"
                       "3. Finance paylaşımına ~3 dəqiqəlik giriş olub: məlumat oğurluğu ehtimalı yoxlanılmalıdır.\n4. Lockout siyasəti spraying-ə qarşı təsirsiz qalıb."),
        ("Tez-tez edilən səhvlər", "• \"Heç bir hesab bloklanmayıb, deməli problem yoxdur\" düşüncəsi.\n"
                                   "• Yalnız 4625-lərə baxıb uğurlu 4624-ü qaçırmaq.\n"
                                   "• WorkstationName-ə kor-koranə inanmaq: burada IP ilə uyğundur, amma həmişə IP ilə yoxlayın.\n"
                                   "• IPC$ girişini \"fayl oğurluğu\" kimi şərh etmək: IPC$ hər SMB bağlantısında açılır; vacib olan Finance-dir.\n"
                                   "• r.aliyev-i günahlandırmaq: o, hücumun qurbanıdır."),
        ("Alternativ izahlar", "• İcazəli parol auditi / pentest: bu halda dəyişiklik tiketi və icazəli mənbə olmalıdır. Burada yoxdur və mənbə artıq beaconing edən kompüterdir.\n"
                               "• r.aliyev a.karimova-nın kompüterindən öz parolu ilə daxil olub: iclas təqvimi və əvvəlki 6 hesaba uğursuz cəhdlər bu izahı zəiflədir; yenə də istifadəçi ilə təsdiqləmək lazımdır."),
        ("Tövsiyə olunan nəticə", "True Positive, severity High: daxili şəbəkədə kompromis olunmuş kompüterdən uğurlu kredensial hücumu və həssas paylaşıma giriş. "
                                  "Dərhal: r.aliyev parolunu sıfırlamaq, sessiyaları bağlamaq, WS-FIN-07-ni təcrid etmək, Finance fayl fəaliyyətini yoxlamaq, digər hədəfləri axtarmaq, insidenti Tier 2-yə eskalasiya etmək."),
    ),
)

# ---------------------------------------------------------------- Real-tool tasks

EXT = (
    X("x1", "Event Viewer", "Öz girişlərinizi tapın: 4624, Logon Type və 4672",
      ("Windows 10/11, administrator kimi açılmış Event Viewer.", "Yalnız öz kompüterinizdə."),
      (("do", "Win + L ilə ekranı kilidləyin və yenidən daxil olun (kilidi açın)."),
       ("do", "eventvwr.msc → Windows Logs → Security → Filter Current Log → Event IDs: 4624,4634,4647,4672 → Logged: Last hour."),
       ("look", "Ən yeni 4624-ü açın: Logon Type 7 (Unlock) və ya 2 olmalıdır. New Logon → Account Name sizin adınızdır, Subject isə kompüter hesabıdır (KOMPÜTER$)."),
       ("look", "Eyni saniyədə ikinci 4624 varsa, ElevatedToken və Linked Logon ID sahələrini müqayisə edin (UAC)."),
       ("look", "Logon Type 5 (servis) və SYSTEM üçün 4672 hadisələrini tapın: bunlar normaldır."),
       ("do", "Details → XML View-da TargetLogonId-ni yazın, sonra Find ilə həmin ID-ni axtarın.")),
      "Siz öz interaktiv girişinizi (type 7/2), servis girişlərini (type 5) və admin hüquqlarını (4672) tanıyırsınız; Logon ID ilə hadisələri bir-birinə bağlaya bilirsiniz.",
      ("Öz 4624-ümü tapdım və Logon Type-ı müəyyən etdim", "Subject ilə New Logon fərqini gördüm", "4672 hadisəsini tapdım",
       "TargetLogonId ilə əlaqəli hadisələri axtardım"),
      "Ev versiyalarında (Windows Home) audit siyasəti fərqli ola bilər; 4624 adətən standart olaraq yazılır."),
    X("x2", "PowerShell", "Logon Type-lara görə xülasə hazırlayın",
      ("PowerShell \"Run as administrator\".",),
      (("cmd", "$ev = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=(Get-Date).AddDays(-1)}"),
       ("cmd", "$rows = $ev | ForEach-Object { $x = [xml]$_.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }; [pscustomobject]@{ Time = $_.TimeCreated; User = $d.TargetUserName; Type = $d.LogonType; Ip = $d.IpAddress; Pkg = $d.AuthenticationPackageName } }"),
       ("cmd", "$rows | Group-Object Type | Sort-Object Count -Descending | Select-Object Count, Name"),
       ("cmd", "$rows | Where-Object Type -in '2','7','10','11' | Select-Object -First 10 | Format-Table"),
       ("look", "Hansı Logon Type ən çoxdur? Hansı hesablar SYSTEM, LOCAL SERVICE, DWM-x, UMFD-x kimi sistem hesablarıdır?"),
       ("cmd", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-7)} -ErrorAction SilentlyContinue | Measure-Object")),
      "Son 24 saatın girişlərini Logon Type-a görə qruplaşdırırsınız. Adətən type 5 (servislər) ən çox olur; öz girişləriniz type 2/7/11 kimi görünür. Son 7 günün 4625 sayını bilirsiniz.",
      ("Girişləri Logon Type-a görə qruplaşdırdım", "Öz interaktiv girişlərimi ayırdım", "Sistem hesablarını tanıdım", "4625 sayını yoxladım"),
      "Bu skript yalnız oxuyur. Çox hadisə olan kompüterdə bir neçə saniyə çəkə bilər."),
    X("x3", "Event Viewer", "Öz kompüterinizdə nəzarətli 4625 yaradın və oxuyun",
      ("Yalnız ÖZ kompüteriniz. Başqasının hesabı və ya kompüteri ilə bunu etməyin.",
       "Lockout siyasəti varsa (iş kompüteri), yalnız bir dəfə səhv yazın."),
      (("do", "Win + L ilə ekranı kilidləyin."),
       ("do", "Parolu (və ya PIN-i deyil, parolu) BİR dəfə qəsdən səhv yazın, sonra düzgün yazıb daxil olun."),
       ("do", "Event Viewer → Security → Filter Current Log → Event IDs: 4625 → Last hour."),
       ("look", "Logon Type, Status, Sub Status (0xC000006D / 0xC000006A), Failure Reason, Caller Process Name sahələrinə baxın."),
       ("look", "Dərhal sonrakı 4624-ü tapın və vaxt fərqini hesablayın.")),
      "4625 Status 0xC000006D, Sub Status 0xC000006A (səhv parol) ilə görünür. Logon Type Windows versiyasından asılı olaraq 2 və ya 7 ola bilər. Ardınca 4624 gəlir.",
      ("4625-i tapdım", "Status və Sub Status-u oxudum", "Ardınca gələn 4624-ü tapdım"),
      "PIN (Windows Hello) ilə səhv cəhd fərqli yazıla bilər və ya ümumiyyətlə 4625 yaratmaya bilər; ona görə parol ilə edin. "
      "4625 görünmürsə, audit siyasətində Logon → Failure söndürülüb ola bilər (auditpol /get /subcategory:Logon).",
      required=False),
)

FAQ = (
    ("Niyə bir girişdə iki 4624 görürəm?",
     "Admin hüquqlu hesablar üçün UAC iki token yaradır (məhdud və yüksəldilmiş). Hər biri üçün 4624 yazılır və Linked Logon ID ilə bağlanır."),
    ("4625 həmişə hücum deməkdir?",
     "Xeyr. İnsanlar parolu səhv yazır, köhnə parollu cihazlar təkrar cəhd edir. Nümunə (çoxlu hesab, çoxlu cəhd, ardınca uğur) vacibdir."),
    ("Kerberos ilə uğursuz girişlər niyə fayl serverində görünmür?",
     "Kerberos-da parol DC-də yoxlanılır və uğursuzluq DC-də 4771 kimi yazılır. NTLM ilə isə uğursuzluq girilən serverdə 4625 kimi görünür. W4-də ətraflı."),
    ("WorkstationName-ə etibar etmək olarmı?",
     "Tam yox: onu müştəri bildirir. Mənbəni IpAddress ilə müəyyənləşdirin və CMDB/DHCP ilə yoxlayın."),
    ("Logon Type 3 həmişə normaldırmı?",
     "Fayl serverlərində çox vaxt normaldır. Amma iş stansiyasına başqa iş stansiyasından type 3, xüsusən admin hesabı ilə, lateral movement ola bilər."),
    ("4740 (hesab bloklandı) bu modulda niyə yoxdur?",
     "4740 hesab idarəsi hadisəsidir və DC-də yazılır. W3-də (Account Management) öyrənilir."),
)

MODULE = TrackModule(
    key="win-authentication", num=2, category="basics",
    title="Windows Authentication Events", title_az="Windows autentifikasiya eventləri", icon="🔑",
    summary="4624, 4625, 4634, 4647, 4648, 4672, Logon Type-lar, Status kodları, RDP izi, brute force və password spraying.",
    lessons=LESSONS, faq=FAQ, lab=LAB, soc=SOC, ext=EXT, events=SRV_FS_01,
    real_tools=(
        ("Event Viewer", "Security → Filter: 4624,4625,4634,4647,4648,4672", "Girişlər, uğursuzluqlar, çıxışlar"),
        ("PowerShell (admin)", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 20", "Son uğursuz girişlər"),
        ("PowerShell (admin)", "Get-WinEvent -LogName Security -FilterXPath \"*[EventData[Data[@Name='LogonType']='10']]\" -MaxEvents 10",
         "RDP girişləri"),
        ("PowerShell", "Get-WinEvent -LogName Microsoft-Windows-TerminalServices-LocalSessionManager/Operational -MaxEvents 10",
         "RDP sessiyaları (21–25)"),
    ),
    platform=(("Log Explorer: autentifikasiya hadisələri", "/logs"), ("Alert Queue", "/alerts")),
)

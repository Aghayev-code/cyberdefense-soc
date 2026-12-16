"""Windows Event Logs, module 3: Account Management Events (4720, 4722-4726, 4738, 4740, 4767, 4728/4732/4756, 4798/4799)."""
from __future__ import annotations

from app.training.tracks.build import L, Q, S, T, X
from app.training.tracks.engine import Soc, TrackModule
from app.training.tracks.windows.dc_01 import DC_01

# ---------------------------------------------------------------- 1. Accounts, SIDs and where the events are written

BASICS = L(
    "account-basics", "Hesablar, SID-lər və hadisələrin yazıldığı yer",
    "Hesab dəyişiklikləri hesabın saxlandığı yerdə yazılır: domen hesabları üçün dəyişikliyi emal edən domain controller-də, lokal hesablar üçün həmin kompüterdə. Hesabı adı ilə yox, SID ilə tanımaq lazımdır: ad dəyişə bilər, SID dəyişmir.",
    [
        S("Hesab növləri",
          "Windows-da bir neçə növ hesab var və hər biri fərqli risk daşıyır:\n"
          "• Domen istifadəçi hesabları: Active Directory-də saxlanılır (CDSLAB\\r.aliyev). Dəyişikliklər DC-də yazılır.\n"
          "• Lokal hesablar: kompüterin öz SAM bazasında saxlanılır (WS-FIN-07\\Administrator). Dəyişikliklər həmin kompüterdə yazılır və DC bunu görmür.\n"
          "• Kompüter hesabları: hər domen kompüterinin AD-də hesabı var, adı $ ilə bitir (WS-FIN-07$).\n"
          "• Servis hesabları: proqramlar üçün (svc_backup). İnsan bu hesabla interaktiv daxil olmamalıdır.\n"
          "• gMSA (Group Managed Service Account): parolu AD-nin özü idarə edən servis hesabı.\n"
          "• Admin hesabları: yaxşı praktikada adminin adi hesabından ayrı olur (f.guliyev və adm.f.guliyev).",
          "Domen hesabı şirkətin ümumi işçi kartıdır, lokal hesab isə yalnız bir otağın açarıdır: mərkəzi mühafizə onun kimə verildiyini bilmir.",
          table=[["Növ", "Harada saxlanılır", "Hadisələr harada", "Nümunə"],
                 ["Domen istifadəçisi", "Active Directory", "Dəyişikliyi emal edən DC", "CDSLAB\\n.qasimova"],
                 ["Lokal istifadəçi", "Kompüterin SAM bazası", "Həmin kompüter", "WS-FIN-07\\support"],
                 ["Kompüter hesabı", "Active Directory", "DC (4741–4743)", "WS-FIN-07$"],
                 ["Servis hesabı", "AD və ya lokal", "Harada saxlanılırsa", "svc_backup"]]),
        S("SID və RID",
          "Hər hesabın unikal Security Identifier-i (SID) var: S-1-5-21-3623811015-3361044348-30300820-1108. Son hissə (1108) RID-dir (Relative ID), əvvəlki hissə domeni göstərir.\n"
          "Ad dəyişdirilə bilər (4781), amma SID eyni qalır. Silinmiş hesabın SID-i bir daha istifadə olunmur. Ona görə araşdırmada hesabları SID ilə izləmək daha etibarlıdır.\n"
          "Bəzi RID-lər hər domendə eynidir və onları əzbər bilmək lazımdır:",
          "SID pasport nömrəsidir: soyad dəyişə bilər, nömrə dəyişmir.",
          table=[["RID / SID", "Hesab və ya qrup", "Qeyd"],
                 ["...-500", "Built-in Administrator", "Hücumçuların ilk hədəfi; standart olaraq bloklanmır"],
                 ["...-501", "Guest", "Söndürülmüş olmalıdır"],
                 ["...-502", "krbtgt", "Kerberos biletlərini imzalayan hesab (W4)"],
                 ["...-512", "Domain Admins", "Domenin tam idarəsi"],
                 ["...-513", "Domain Users", "Bütün istifadəçilərin əsas qrupu"],
                 ["...-518 / -519", "Schema Admins / Enterprise Admins", "Meşə (forest) səviyyəsində tam hüquq"],
                 ["S-1-5-32-544", "BUILTIN\\Administrators", "Lokal admin qrupu (hər kompüterdə)"],
                 ["S-1-5-18", "SYSTEM", "Əməliyyat sisteminin özü"]],
          note="RID-i 1000-dən böyük olanlar sonradan yaradılmış hesab və qruplardır. RID 500 hesabı adı dəyişdirilsə belə (məs. \"cdsadmin\") yenə də built-in Administrator-dur.", kind="soc"),
        S("Audit siyasəti və hadisə qrupları",
          "Hesab hadisələri yalnız müvafiq audit alt kateqoriyası aktiv olanda yazılır (Advanced Audit Policy → Account Management):\n"
          "• User Account Management: 4720–4726, 4738, 4740, 4767, 4781 və s.\n"
          "• Security Group Management: 4727–4737, 4754–4758, 4799.\n"
          "• Computer Account Management: 4741–4743.\n"
          "Bu hadisələr çox deyil (gündə onlarla), amma hər biri vacibdir. Ona görə SOC-da adətən hamısı SIEM-ə göndərilir.\n"
          "Domendə bir neçə DC varsa, hadisə dəyişikliyi emal edən DC-də yazılır. Bütün DC-lərin Security log-u toplanmalıdır, yoxsa dəyişikliklərin bir hissəsi görünməyəcək. Bloklanma (4740) isə həmişə PDC emulator rolunu daşıyan DC-də yazılır.",
          "Hər filialın öz jurnalı var. Mərkəz yalnız bir filialın jurnalını oxusa, digər filiallarda edilən dəyişiklikləri görməyəcək.",
          code="auditpol /get /category:\"Account Management\"\n\nAccount Management\n  Computer Account Management        Success\n  Security Group Management          Success\n  User Account Management            Success and Failure"),
    ],
    [
        Q("q1", "Domen hesabı CDSLAB\\n.qasimova yaradılıb. 4720 hadisəsini harada axtarmalısınız?",
          ["İstifadəçinin iş stansiyasında", "Dəyişikliyi emal edən domain controller-də", "Fayl serverində", "Hadisə yaranmır"], 1,
          "Domen hesabları AD-də saxlanılır və dəyişiklik onu emal edən DC-nin Security log-unda yazılır."),
        Q("q2", "Hesabın adı \"Administrator\"-dan \"cdsadmin\"-ə dəyişdirilib. Bu hesabı necə tanıyırsınız?",
          ["Tanımaq mümkün deyil", "SID-in sonu -500 olduğuna görə: bu, built-in Administrator-dur", "Adın uzunluğuna görə", "Hesab yeni yaradılmış sayılır"], 1,
          "Ad dəyişsə də SID dəyişmir. RID 500 həmişə built-in Administrator-dur."),
        Q("q3", "Hücumçu WS-FIN-07-də yerli (lokal) hesab yaradır. DC-01-də 4720 görünəcəkmi?",
          ["Bəli, həmişə", "Xeyr: lokal hesab kompüterin SAM bazasında yaradılır və hadisə yalnız WS-FIN-07-də yazılır", "Yalnız NTLM ilə", "Yalnız 4740 kimi"], 1,
          "Lokal hesablar domenə aid deyil. Onları görmək üçün iş stansiyalarının Security log-unu da toplamaq lazımdır."),
        Q("q4", "Bu SID hansı qrupa aiddir?",
          ["Domain Users", "Domain Admins", "BUILTIN\\Administrators", "Guest"], 1,
          "RID 512 Domain Admins qrupudur. Bu qrupa hər əlavə dərhal yoxlanmalıdır.",
          context="Group:\n\tSecurity ID:\t\tS-1-5-21-3623811015-3361044348-30300820-512"),
    ],
)

# ---------------------------------------------------------------- 2. Account lifecycle

LIFECYCLE = L(
    "lifecycle", "Hesabın həyat dövrü: 4720, 4722, 4725, 4726, 4738",
    "Hesab yaradılır (4720), aktivləşdirilir (4722), dəyişdirilir (4738), söndürülür (4725) və silinir (4726). Hər hadisədə Subject dəyişikliyi edən hesabdır, Target Account isə dəyişdirilən hesabdır.",
    [
        S("Əsas hadisələr",
          "Hesab idarəsi hadisələrinin hamısında iki tərəf var: Subject (kim etdi) və Target / New Account (kimə edildi). Ən çox edilən səhv ikisini qarışdırmaqdır.",
          "Subject sənədi imzalayan işçidir, Target isə sənədin aid olduğu şəxsdir.",
          table=[["Event ID", "Mənası", "SOC üçün sual"],
                 ["4720", "İstifadəçi hesabı yaradıldı", "Tiket varmı? Kim yaratdı, haradan, iş saatındamı?"],
                 ["4722", "Hesab aktivləşdirildi", "Söndürülmüş köhnə hesab niyə yenidən açılıb?"],
                 ["4725", "Hesab söndürüldü", "İşdən çıxma prosesidirmi, yoxsa sabotaj / hücum?"],
                 ["4726", "Hesab silindi", "Silmə siyasətə uyğundurmu? İzlərin silinməsi ola bilərmi?"],
                 ["4738", "Hesab dəyişdirildi", "Hansı atribut dəyişib? (parol tarixi, UAC flag-ları, SPN və s.)"],
                 ["4781", "Hesabın adı dəyişdirildi", "Köhnə və yeni ad; SID eyni qalır"],
                 ["4741 / 4742 / 4743", "Kompüter hesabı yaradıldı / dəyişdi / silindi", "Domenə yeni kompüter kim qoşub?"]]),
        S("Yaradılma ardıcıllığı və UAC flag-ları",
          "Active Directory Users and Computers (ADUC) ilə hesab yaradılanda bir neçə hadisə ardıcıl gəlir:\n"
          "1. 4720: hesab söndürülmüş halda yaradılır (New UAC Value 0x15: Account Disabled, Password Not Required, Normal Account).\n"
          "2. 4724: parol təyin edilir (admin tərəfindən reset).\n"
          "3. 4738: Password Last Set dəyişir.\n"
          "4. 4722: hesab aktivləşdirilir.\n"
          "5. 4738: UAC dəyişir (0x15 → 0x10).\n"
          "6. 4728 və ya 4732: qrupa əlavə.\n"
          "Bütün bu hadisələr eyni SubjectLogonId ilə, bir neçə saniyə ərzində olur. PowerShell (New-ADUser) və ya net user ilə yaradılanda ardıcıllıq bir az fərqli ola bilər.",
          "Yeni işçi üçün kart əvvəl boş çap olunur, sonra PIN təyin edilir, sonra aktivləşdirilir və nəhayət lazımi qapılara icazə verilir.",
          table=[["UAC flag (4738-də)", "Mənası", "Risk"],
                 ["Account Disabled", "Hesab söndürülüb", "Açılması (4722) yoxlanmalıdır"],
                 ["'Password Not Required' - Enabled", "Boş parola icazə", "Yüksək: hesab parolsuz qala bilər"],
                 ["'Don't Expire Password' - Enabled", "Parolun müddəti bitmir", "Servis hesablarında olur, insan hesabında şübhəli"],
                 ["'Don't Require Preauth' - Enabled", "Kerberos pre-auth tələb olunmur", "AS-REP roasting üçün açıq qapı (W4)"],
                 ["'Trusted For Delegation' - Enabled", "Unconstrained delegation", "Yüksək: başqalarının biletlərini toplaya bilər"]]),
        S("4738-i oxumaq: nə dəyişib?",
          "4738-in Changed Attributes bölməsində yalnız dəyişən atributların dəyəri olur, qalanları \"-\" göstərilir. Ona görə 4738-i oxuyanda \"-\" olmayan sətirləri axtarın.\n"
          "Tez-tez görünən dəyişikliklər:\n"
          "• Password Last Set: parol dəyişdirildi və ya reset edildi (ayrıca 4723/4724 da olur).\n"
          "• Old / New UAC Value: flag-lar dəyişdi (aktivləşdirmə, söndürmə, \"parol bitmir\" və s.).\n"
          "• User Principal Name, Display Name: ad dəyişiklikləri.\n"
          "• AllowedToDelegateTo: delegation dəyişikliyi (çox həssasdır).\n"
          "• SID History: başqa domendən SID əlavəsi (persistence üçün sui-istifadə oluna bilər, ayrıca 4765/4766 yaranır).",
          "Sənəddə yalnız düzəliş edilmiş sahələri vurğulamaq kimidir: boş qalan sahələr dəyişməyib.",
          code="Changed Attributes:\n\tSAM Account Name:\t-\n\tDisplay Name:\t-\n\t...\n\tPassword Last Set:\t11/18/2026 12:12:40 PM\n\t...\n\tOld UAC Value:\t-\n\tNew UAC Value:\t-",
          note="4738-də \"Don't Require Preauth\" və ya \"Trusted For Delegation\" görünürsə, bu adi IT işi deyil: dərhal kimin və niyə etdiyini yoxlayın.", kind="warn"),
    ],
    [
        Q("q1", "Bu hadisədə kim kimə nə edib?",
          ["n.qasimova t.mammadov-u yaradıb", "t.mammadov n.qasimova hesabını yaradıb", "SYSTEM hesab yaradıb", "n.qasimova öz hesabını aktivləşdirib"], 1,
          "Subject dəyişikliyi edəndir (t.mammadov), New Account yaradılan hesabdır (n.qasimova).",
          context="A user account was created.\n\nSubject:\n\tAccount Name:\t\tt.mammadov\n\tLogon ID:\t\t0x1C4A2E1\n\nNew Account:\n\tAccount Name:\t\tn.qasimova"),
        Q("q2", "4720-də New UAC Value 0x15 \"Account Disabled\" göstərir. Bu nə deməkdir?",
          ["Hesab silinib", "ADUC hesabı əvvəlcə söndürülmüş yaradır; ardınca 4722 ilə aktivləşdirilir", "Hücum əlamətidir", "Hesab bloklanıb"], 1,
          "Bu, normal yaradılma ardıcıllığıdır. Ardınca 4724, 4722 və 4738 gəlməlidir."),
        Q("q3", "4738-də hansı dəyişiklik ən çox narahatlıq doğurur?",
          ["Display Name dəyişib", "Password Last Set dəyişib", "'Don't Require Preauth' - Enabled", "Home Drive təyin edilib"], 2,
          "Kerberos pre-auth söndürülməsi hesabı AS-REP roasting hücumuna açır. Bu, adi idarəetmə dəyişikliyi deyil."),
        Q("q4", "İşdən çıxmış işçinin hesabı üçün düzgün proses hansıdır və log-da necə görünür?",
          ["Heç nə edilmir", "Hesab söndürülür (4725) və qruplardan çıxarılır (4729/4733), sonra siyasətə görə silinir (4726)",
           "Parol 4723 ilə dəyişdirilir", "Hesab bloklanır (4740)"], 1,
          "Offboarding: əvvəl söndürmə və qruplardan çıxarma, müəyyən müddətdən sonra silmə. Söndürülmüş hesabın sonradan 4722 ilə açılması isə yoxlanmalıdır."),
    ],
)

# ---------------------------------------------------------------- 3. Passwords

PASSWORDS = L(
    "passwords", "Parol hadisələri: 4723 və 4724",
    "4723 istifadəçinin öz parolunu dəyişməsidir (köhnə parolu bilir), 4724 isə başqasının (adətən adminin) parolu reset etməsidir. Hücumçu üçün 4724 hesabı ələ keçirmək, 4723 isə əsl sahibi çıxarmaq üsulu ola bilər.",
    [
        S("Dəyişmə və reset",
          "• 4723 \"An attempt was made to change an account's password\": Subject və Target eyni hesabdır. İstifadəçi köhnə parolu bilir (Ctrl+Alt+Del → Change a password, və ya parolun müddəti bitəndə).\n"
          "• 4724 \"An attempt was made to reset an account's password\": Subject başqa hesabdır (admin, helpdesk). Köhnə parol lazım deyil.\n"
          "Hər ikisi uğurlu olanda 4738-də Password Last Set dəyişir. Uğursuz olanda (məs. parol siyasətinə uyğun deyil) hadisə Audit Failure kimi yazılır.",
          "4723 öz açarını dəyişməkdir, 4724 isə qapıçının sənin üçün yeni açar düzəltməsidir.",
          table=[["", "4723 (change)", "4724 (reset)"],
                 ["Kim edir", "Hesabın özü", "Başqa hesab (admin, helpdesk)"],
                 ["Köhnə parol", "Lazımdır", "Lazım deyil"],
                 ["Subject = Target", "Bəli", "Xeyr"],
                 ["Normal hal", "Parolun müddəti bitib", "İstifadəçi unudub, yeni hesab"],
                 ["Şübhəli hal", "Hesab ələ keçirilib, hücumçu sahibi çıxarır", "Hücumçu admin hüququ ilə başqa hesabı ələ keçirir (T1098)"]]),
        S("Şübhəli parol hadisələri",
          "Diqqət tələb edən nümunələr:\n"
          "• Admin olmayan hesabdan başqa hesabın parolunun reset edilməsi (delegasiya düzgün qurulmayıb və ya sui-istifadə).\n"
          "• İmtiyazlı hesabın (Domain Admins üzvü) parolunun gözlənilmədən reset edilməsi.\n"
          "• Uzun müddət istifadə olunmayan (dormant) hesabın parolunun reset edilib aktivləşdirilməsi.\n"
          "• krbtgt (RID 502) parolunun dəyişməsi: bu, planlı təhlükəsizlik prosedurudur və ya böyük insidentdən sonrakı bərpa addımıdır; tiketsiz olmamalıdır.\n"
          "• Gecə saatlarında, adi admin stansiyasından olmayan sessiyadan reset.\n"
          "MITRE: T1098 Account Manipulation, T1531 Account Access Removal (sahibi çıxarmaq).",
          "Gecə yarısı başqasının seyfinin şifrəsini dəyişən işçi üçün mütləq izahat lazımdır.",
          note="Helpdesk-in parol reset-ləri gündə onlarla ola bilər. Baseline qurun: hansı hesablar reset edir, hansı saatlarda, hansı stansiyalardan.", kind="soc"),
        S("İstifadəçinin özünün parolu dəyişməsi necə görünür?",
          "İstifadəçi Ctrl+Alt+Del ilə parolunu dəyişəndə DC-də adətən bu ardıcıllıq görünür:\n"
          "1. 4624 (Logon Type 3): istifadəçinin kompüterindən DC-yə qısa şəbəkə sessiyası.\n"
          "2. 4723: Subject və Target eyni istifadəçidir.\n"
          "3. 4738: Password Last Set yeni tarixdir.\n"
          "4. 4634: sessiya bağlanır.\n"
          "SubjectLogonId ilə 4624-ü tapıb sorğunun hansı IP-dən gəldiyini görmək olar.",
          "Bank kartının PIN-ini bankomatda dəyişəndə bankın jurnalında hansı bankomatdan dəyişdiyin də yazılır.",
          code="08:46:17  4624  s.huseynli  LogonType=3  IpAddress=10.20.30.74  TargetLogonId=0x1D0B7A3\n08:46:17  4723  Subject=s.huseynli (0x1D0B7A3)  Target=s.huseynli\n08:46:17  4738  Target=s.huseynli  PasswordLastSet=11/18/2026 12:46:17 PM\n08:46:18  4634  s.huseynli  0x1D0B7A3"),
    ],
    [
        Q("q1", "Subject = f.guliyev, Target = r.aliyev. Hansı hadisədir?", ["4723", "4724", "4740", "4767"], 1,
          "Başqasının parolunu dəyişmək reset-dir: 4724."),
        Q("q2", "Bu hadisə nəyi göstərir?",
          ["Admin s.huseynli-nin parolunu reset edib", "s.huseynli öz parolunu dəyişib (köhnəni bilərək)", "Hesab bloklanıb", "Uğursuz giriş"], 1,
          "4723-də Subject və Target eynidir: istifadəçi öz parolunu dəyişib.",
          context="An attempt was made to change an account's password.\n\nSubject:\n\tAccount Name:\t\ts.huseynli\n\nTarget Account:\n\tAccount Name:\t\ts.huseynli"),
        Q("q3", "Hücumçu r.aliyev-in parolunu bilir (spraying ilə tapıb) və 4723 ilə onu dəyişir. Bu hansı MITRE texnikasına aiddir?",
          ["T1110.003", "T1531 Account Access Removal", "T1566", "T1053"], 1,
          "Sahibin hesabdan istifadəsinin qarşısını almaq T1531-dir. Eyni zamanda hesabın ələ keçirilməsinin davamıdır."),
    ],
)

# ---------------------------------------------------------------- 4. Lockout

LOCKOUT = L(
    "lockout", "Hesabın bloklanması: 4740, 4767 və mənbəni tapmaq",
    "Səhv parolların sayı lockout həddinə çatanda hesab bloklanır və PDC emulator DC-də 4740 yazılır. 4740-ın Caller Computer Name sahəsi mənbəni göstərir, amma Kerberos cəhdlərində çox vaxt boş olur: onda mənbəni 4771 / 4776 hadisələrində axtarmaq lazımdır.",
    [
        S("Lockout siyasəti necə işləyir?",
          "Domen siyasətində üç parametr var:\n"
          "• Account lockout threshold: neçə səhv parolda bloklanır (məs. 10).\n"
          "• Reset account lockout counter after: səhvlərin sayğacı nə vaxt sıfırlanır (məs. 30 dəqiqə).\n"
          "• Account lockout duration: bloklama nə qədər davam edir (0 = admin açana qədər).\n"
          "Sayğac (badPwdCount) DC-də saxlanılır və uğurlu girişdən sonra sıfırlanır. Səhv parollar NTLM (4776, 4625) və ya Kerberos (4771) ilə gələ bilər, hamısı eyni sayğaca yazılır.\n"
          "Vacib istisna: built-in Administrator hesabı (RID 500) standart olaraq bloklanmır. Hücumçular buna görə onu hədəf seçir: istənilən qədər parol yoxlamaq olar.",
          "Bankomat kartı üç səhv PIN-dən sonra udulur. Amma bankın öz master kartı udulmur: ona görə onu qorumaq üçün başqa tədbirlər lazımdır.",
          table=[["Hadisə", "Harada", "Mənası"],
                 ["4740", "PDC emulator DC", "Hesab bloklandı; Caller Computer Name"],
                 ["4767", "Dəyişikliyi emal edən DC", "Hesab açıldı (Subject: kim açdı)"],
                 ["4625 Sub Status 0xC0000234", "Girilən kompüter", "Bloklanmış hesabla giriş cəhdi"],
                 ["4771 Failure Code 0x12", "DC", "Kerberos: hesab bloklanıb / söndürülüb"],
                 ["4771 Failure Code 0x18", "DC", "Kerberos: səhv parol (pre-auth failed)"],
                 ["4776 Error Code 0xC000006A", "DC", "NTLM: səhv parol"]]),
        S("Caller Computer Name və mənbəni tapmaq",
          "4740-ın Additional Information → Caller Computer Name sahəsi (XML-də TargetDomainName) səhv parolların gəldiyi kompüteri göstərir. Amma:\n"
          "• NTLM cəhdlərində adətən kompüterin adı yazılır.\n"
          "• Kerberos cəhdlərində çox vaxt boş olur.\n"
          "• Ad saxtalaşdırıla bilər, çünki onu müştəri bildirir.\n"
          "Boş olanda mənbəni tapmaq üçün:\n"
          "1. 4740-dan əvvəlki 4771 hadisələrində eyni hesab üçün Client Address (məs. ::ffff:10.20.30.47).\n"
          "2. 4776 hadisələrində Source Workstation.\n"
          "3. Girilən serverlərdə 4625 (IpAddress).\n"
          "4. Lazım olsa, DC-də Netlogon debug log-u.",
          "Bloklanmış kartın qeydində \"hansı bankomatda\" sahəsi bəzən boş olur. Onda bankomatların öz jurnallarına baxmaq lazımdır.",
          code="4740: Account That Was Locked Out: t.mammadov   Caller Computer Name:  (boş)\n\n4771 (son 1 dəqiqə): TargetUserName=t.mammadov  Status=0x18  IpAddress=::ffff:10.20.30.47  × 8"),
        S("Bloklanma: problem, yoxsa simptom?",
          "Bloklanma özü təhlükəsizlik mexanizmidir, amma araşdırma tələb edir:\n"
          "• Tək hesab, mənbə istifadəçinin telefonu və ya köhnə xəritələnmiş disk: köhnə parolla təkrar cəhd, konfiqurasiya problemi.\n"
          "• Bir neçə hesab qısa müddətdə, eyni mənbədən: brute force / spraying (T1110).\n"
          "• Çoxlu hesab bloklanır və işçilər işləyə bilmir: bu, Denial of Service-dir (T1531), hücumçunun məqsədi ola bilər.\n"
          "Helpdesk üçün qayda: mənbə məlum deyilsə və ya hücum davam edirsə, hesabı açmaq onu yenidən bloklanmağa (və hücumçuya yeni cəhdlərə) açır. Əvvəl mənbə dayandırılmalıdır (təcrid), SOC-a xəbər verilməlidir.",
          "Siqnalizasiya işə düşəndə onu sadəcə söndürmək olmaz: əvvəl kimin pəncərəni açdığını tapmaq lazımdır.",
          note="Lockout-lar adətən helpdesk-ə zənglə gəlir. Helpdesk ilə SOC arasında qayda olmalıdır: qısa müddətdə 2+ bloklanma = SOC-a eskalasiya.", kind="soc"),
    ],
    [
        Q("q1", "4740 hadisəsi domendə harada yazılır?",
          ["İstifadəçinin kompüterində", "PDC emulator rolunu daşıyan DC-də", "Fayl serverində", "Yalnız SIEM-də"], 1,
          "Bloklanma PDC emulator-da emal olunur və 4740 orada yazılır."),
        Q("q2", "4740-da Caller Computer Name boşdur. Mənbəni necə tapırsınız?",
          ["Tapmaq mümkün deyil", "Eyni hesab üçün əvvəlki 4771 (Client Address) və 4776 (Source Workstation) hadisələrinə baxmaqla", "4767-yə baxmaqla", "Hesabı silməklə"], 1,
          "Kerberos cəhdlərində Caller Computer Name çox vaxt boş olur; 4771-in IP ünvanı mənbəni göstərir."),
        Q("q3", "Administrator (RID 500) hesabına 8 səhv parol cəhdi var, amma 4740 yoxdur. Niyə?",
          ["Log itib", "Built-in Administrator standart olaraq bloklanmır", "Cəhdlər uğurlu olub", "Lockout yalnız gecə işləyir"], 1,
          "RID 500 hesabı lockout-dan azaddır. Ona görə onun üçün güclü parol, ayrıca monitorinq və mümkünsə söndürmə lazımdır."),
        Q("q4", "Bu vəziyyətdə helpdesk nə etməlidir?",
          ["Hər iki hesabı dərhal açmaq", "SOC-a eskalasiya etmək; mənbə dayandırılmadan açmaq hesabları yenidən riskə atır",
           "Hesabları silmək", "Lockout siyasətini söndürmək"], 1,
          "Eyni mənbədən bir neçə hesab bloklanıb: bu, hücumdur. Əvvəl mənbə təcrid olunmalıdır.",
          context="09:12:52  4740  s.huseynli   Caller: (boş)\n09:12:55  4740  t.mammadov   Caller: (boş)\n09:12 (1 dəq.)  4771 × 24  IpAddress ::ffff:10.20.30.47  Status 0x18"),
    ],
)

# ---------------------------------------------------------------- 5. Groups

GROUPS = L(
    "groups", "Qrup üzvlüyü: 4728, 4732, 4756 və imtiyazlı qruplar",
    "Hüquqlar adətən qrup üzvlüyü ilə verilir. İmtiyazlı qrupa (Domain Admins, Administrators və s.) əlavə SOC-un ən vacib siqnallarından biridir: hücumçu bu yolla hüquqlarını artırır və ya özü üçün arxa qapı saxlayır.",
    [
        S("Qrup növləri və hadisələr",
          "Active Directory-də təhlükəsizlik qruplarının üç əhatə dairəsi (scope) var və hər biri üçün ayrıca Event ID-lər var. Lokal kompüter qrupları (BUILTIN\\Administrators) üçün də 4732/4733 istifadə olunur.",
          "Qrup açar dəstidir: kimi qrupa əlavə etsən, dəstdəki bütün açarları alır.",
          table=[["Qrup növü", "Əlavə", "Çıxarma", "Yaradılma", "Nümunə"],
                 ["Global", "4728", "4729", "4727", "Domain Admins, Finance-Users"],
                 ["Domain local / lokal", "4732", "4733", "4731", "BUILTIN\\Administrators, Remote Desktop Users"],
                 ["Universal", "4756", "4757", "4754", "Enterprise Admins, Schema Admins"]],
          note="Qrupun dəyişməsi (ad, təsvir) 4737/4735/4755, silinməsi 4730/4734/4758 ilə yazılır.", kind="tip"),
        S("İmtiyazlı qruplar",
          "Bu qruplara əlavə həmişə dərhal yoxlanmalıdır. Bəziləri ilk baxışda zərərsiz görünür, amma domeni ələ keçirməyə imkan verir:",
          "Bəzi açarlar birbaşa seyfi açır, bəziləri isə seyfin açarının saxlandığı otağı.",
          table=[["Qrup", "Niyə həssasdır"],
                 ["Domain Admins, Enterprise Admins, Schema Admins", "Domenin / meşənin tam idarəsi"],
                 ["BUILTIN\\Administrators (DC-də)", "DC-lərin idarəsi = domenin idarəsi"],
                 ["Account Operators", "Əksər hesab və qrupları idarə edə bilər"],
                 ["Backup Operators", "DC-dən NTDS.dit (bütün parol hash-ləri) nüsxəsini çıxara bilər"],
                 ["Server Operators", "DC-lərdə servisləri dəyişə bilər"],
                 ["DnsAdmins", "DC-də kod icra etmək imkanı (DNS servisi vasitəsilə)"],
                 ["Group Policy Creator Owners", "GPO yaradıb bütün kompüterlərə yaya bilər"],
                 ["Remote Desktop Users (serverdə)", "RDP girişi; lateral movement üçün"]]),
        S("4728-i oxumaq və yoxlamaq",
          "4728-də:\n"
          "• Subject: əlavəni kim edib (və SubjectLogonId).\n"
          "• Member: əlavə edilən hesab. AD-də Account Name sahəsi DN formatındadır: CN=adm.f.guliyev,OU=Admins,OU=CDSLab,DC=cdslab,DC=example. MemberSid daha etibarlıdır.\n"
          "• Group: hansı qrup (TargetUserName, TargetSid).\n"
          "Yoxlama siyahısı:\n"
          "1. Dəyişiklik tiketi varmı və təsdiqlənibmi?\n"
          "2. Subject bu işi görməyə səlahiyyətlidirmi və adi admin stansiyasından edibmi (SubjectLogonId → 4624 IpAddress)?\n"
          "3. Müvəqqəti üzvlük planlaşdırılıbsa, vaxtında çıxarılıbmı (4729)?\n"
          "4. Üzv əlavə ediləndən sonra hansı fəaliyyət olub?\n"
          "Əlavə və tez bir zamanda çıxarma (məs. 5 dəqiqə) hücumçu tərəfindən izləri azaltmaq üçün də edilə bilər: qısa üzvlük də yoxlanmalıdır.",
          "Kimə master açar verildiyini, kimin verdiyini, hansı sənədlə verildiyini və nə vaxt geri alındığını yoxlamaq lazımdır.",
          code="A member was added to a security-enabled global group.\n\nSubject:\n\tAccount Name:\t\tt.mammadov\n\tLogon ID:\t\t0x1C4A2E1\n\nMember:\n\tAccount Name:\t\tCN=adm.f.guliyev,OU=Admins,OU=CDSLab,DC=cdslab,DC=example\n\nGroup:\n\tGroup Name:\t\tDomain Admins\n\tGroup Domain:\t\tCDSLAB"),
    ],
    [
        Q("q1", "Hesab BUILTIN\\Administrators lokal qrupuna əlavə edilib. Hansı Event ID gözlənilir?", ["4728", "4732", "4756", "4720"], 1,
          "Lokal və domain local qruplar üçün 4732."),
        Q("q2", "Hansı qrupa əlavə ilk baxışda zərərsiz görünə bilər, amma domeni ələ keçirməyə imkan verir?",
          ["Domain Users", "Backup Operators", "Finance-Users", "Guests"], 1,
          "Backup Operators DC-dən NTDS.dit nüsxəsini çıxarıb bütün parol hash-lərini əldə edə bilər."),
        Q("q3", "Domain Admins-ə əlavə 12:05-də, çıxarma 12:47-də (yerli) olub, tiket CHG-4417 08:00–09:00 UTC patch pəncərəsi üçün təsdiqlənib. Nəticə?",
          ["Mütləq hücumdur", "Gözlənilən dəyişiklikdir: tiketlə, pəncərə daxilində, geri alınıb; Subject-in mənbəyi də yoxlanmalıdır",
           "Yoxlamağa ehtiyac yoxdur", "Hesab bloklanmalıdır"], 1,
          "Tiket, vaxt pəncərəsi və geri alma uyğundur. Tam əminlik üçün dəyişikliyin IT stansiyasından edildiyini də yoxlayın.",
          context="08:05:12 UTC  4728  Subject=t.mammadov  Member=adm.f.guliyev  Group=Domain Admins\n08:47:19 UTC  4729  Subject=t.mammadov  Member=adm.f.guliyev  Group=Domain Admins"),
        Q("q4", "4728-də üzvü müəyyən etmək üçün hansı sahə ən etibarlıdır?",
          ["Member Account Name (DN)", "MemberSid", "SubjectUserName", "Group Domain"], 1,
          "DN hesab başqa OU-ya köçəndə dəyişir, SID isə dəyişmir."),
    ],
)

# ---------------------------------------------------------------- 6. Who did it and from where

ATTRIBUTION = L(
    "attribution", "Dəyişikliyi kim və haradan edib?",
    "Hesab hadisəsinin Subject-i dəyişikliyi edən hesabı göstərir, amma haradan edildiyini göstərmir. Bunun üçün SubjectLogonId ilə eyni DC-də həmin sessiyanın 4624-ünü tapıb IpAddress-ə baxmaq lazımdır.",
    [
        S("SubjectLogonId → 4624",
          "Admin ADUC və ya PowerShell ilə uzaqdan dəyişiklik edəndə DC-də əvvəl şəbəkə sessiyası (4624, Logon Type 3) yaranır, dəyişikliklər həmin sessiyanın Logon ID-si ilə yazılır.\n"
          "Addımlar:\n"
          "1. 4728 / 4720 / 4724-də SubjectLogonId-ni götürün (məs. 0x1C4A2E1).\n"
          "2. Eyni DC-də TargetLogonId = 0x1C4A2E1 olan 4624-ü tapın.\n"
          "3. IpAddress dəyişikliyin edildiyi kompüterdir. CMDB ilə yoxlayın: admin stansiyasıdırmı?\n"
          "4. 4672 varsa, sessiya imtiyazlıdır. 4634 sessiyanın sonudur.",
          "İmza sənədin kim tərəfindən təsdiqləndiyini göstərir. Hansı ofisdə imzalandığını bilmək üçün giriş jurnalına baxmaq lazımdır.",
          code="08:04:58  4624  t.mammadov  LogonType=3  IpAddress=10.20.30.62  TargetLogonId=0x1C4A2E1\n08:04:58  4672  t.mammadov  SubjectLogonId=0x1C4A2E1\n08:05:12  4728  Subject=t.mammadov  SubjectLogonId=0x1C4A2E1  Group=Domain Admins\n08:22:47  4634  t.mammadov  TargetLogonId=0x1C4A2E1"),
        S("Subject SYSTEM və ya kompüter hesabı olanda",
          "Bəzi hallarda Subject insan deyil:\n"
          "• Subject = DC-01$ / SYSTEM: sistemin özü (4740 həmişə belədir, LAPS parol dəyişiklikləri və s.).\n"
          "• Subject = ANONYMOUS LOGON: köhnə sistemlər və ya parol dəyişməsinin bəzi yolları.\n"
          "• Lokal hesab yaradılmasında Subject: icra edən proses hansı hesabla işləyirsə (zərərli proqram SYSTEM kimi işləyirsə, SYSTEM).\n"
          "Lokal kompüterdə dəyişiklik edilibsə, həmin kompüterdə 4688 (net.exe, powershell.exe) ilə hansı prosesin etdiyini tapmaq olar: məsələn, net.exe-nin parent prosesi şübhəli fayldırsa, dəyişiklik zərərli proqramdandır.",
          "Bəzən sənədi işçi deyil, avtomatik sistem imzalayır. Onda sistemin hansı əmrlə işə düşdüyünə baxmaq lazımdır.",
          code="WS-FIN-07  4688  NewProcessName=C:\\Windows\\System32\\net.exe\n          CommandLine=net user support P@... /add\n          ParentProcessName=C:\\Users\\...\\upd_sync.exe\nWS-FIN-07  4720  Subject=SYSTEM  New Account=support"),
        S("5136 və Directory Service Changes",
          "4720–4767 hadisələri \"nə oldu\" sualına cavab verir. Bəzi dəyişikliklər isə (məs. GPO, OU, AdminSDHolder, servis hesabına SPN əlavəsi) yalnız Directory Service Changes auditi aktivdirsə 5136 ilə görünür: dəyişən atribut, köhnə və yeni dəyər.\n"
          "5136 üçün iki şərt var: DS Access → Directory Service Changes auditi aktiv olmalı və obyektin SACL-ı (audit siyahısı) qurulmalıdır.\n"
          "Bu modulda 5136 yoxdur; burada vacib olan odur ki, \"hadisə yoxdur\" həmişə \"dəyişiklik yoxdur\" demək deyil. Əvvəl audit siyasətini yoxlayın (W1).",
          "Hər otağa kamera qoyulmayıb. Kamerası olmayan otaqda heç nə görünməməsi orada heç nə olmadığını sübut etmir.",
          note="Bir neçə DC varsa, eyni sessiyanın 4624-ü və dəyişiklik hadisəsi eyni DC-də olmalıdır. Başqa DC-də axtarmaq səhv nəticəyə gətirir.", kind="warn"),
    ],
    [
        Q("q1", "4720-də Subject = t.mammadov, SubjectLogonId = 0x1C4A2E1. Hesabın haradan yaradıldığını necə tapırsınız?",
          ["4720-nin IpAddress sahəsindən", "Eyni DC-də TargetLogonId = 0x1C4A2E1 olan 4624-ün IpAddress sahəsindən", "4740-dan", "Tapmaq olmaz"], 1,
          "4720-də IP yoxdur. Sessiyanın 4624-ü mənbə IP-ni göstərir."),
        Q("q2", "WS-FIN-07-də 4720 Subject = SYSTEM, eyni saniyədə 4688 net.exe ... /add, parent upd_sync.exe. Nəticə?",
          ["IT admin hesab yaradıb", "Zərərli proqram SYSTEM hüququ ilə lokal hesab yaradıb (T1136.001)", "Windows yeniləməsi", "Normal davranış"], 1,
          "Parent proses zərərli fayldır. SYSTEM hüququ isə privilege escalation olduğunu göstərir."),
        Q("q3", "SOC-da 5136 hadisəsi heç görünmür. Bu nə deməkdir?",
          ["AD-də heç vaxt dəyişiklik olmur", "Directory Service Changes auditi və ya SACL qurulmayıb ola bilər; əvvəl audit siyasətini yoxlamaq lazımdır",
           "5136 köhnəlib", "DC söndürülüb"], 1,
          "Hadisənin olmaması audit konfiqurasiyasından asılıdır. W1-də öyrəndiyiniz kimi, əvvəl \"log nəyi görə bilir\" sualına cavab verin."),
    ],
)

# ---------------------------------------------------------------- 7. Local accounts and enumeration

LOCAL = L(
    "local-enum", "Lokal hesablar və enumeration: 4798, 4799",
    "İş stansiyalarında və serverlərdə lokal hesablar da yaradılır və lokal Administrators qrupuna əlavə edilir. 4798 və 4799 isə kiminsə hesabların və qrupların üzvlüyünü sorğuladığını göstərir: hücumçular bunu kəşfiyyat (discovery) üçün edir.",
    [
        S("Lokal hesab hadisələri",
          "Lokal hesablar üçün eyni Event ID-lər istifadə olunur, amma onlar həmin kompüterdə yazılır:\n"
          "• 4720: lokal hesab yaradıldı (Account Domain = kompüterin adı, məs. WS-FIN-07).\n"
          "• 4732: hesab lokal qrupa əlavə edildi (BUILTIN\\Administrators, Remote Desktop Users).\n"
          "• 4724 / 4738: lokal hesabın parolu / atributları dəyişdi.\n"
          "Hücumçular tez-tez lokal admin hesabı yaradır, çünki domen hesabı söndürüləndə də lokal hesab işləməyə davam edir (T1136.001 Create Account: Local Account).\n"
          "Lokal Administrators qrupuna domen hesabının əlavə edilməsi də persistence və lateral movement üçün istifadə olunur (T1098).",
          "Bina mühafizəsi mərkəzi kart sistemini bağlasa da, otaqda gizlədilmiş ehtiyat açar işləməyə davam edir.",
          table=[["Sahə", "Domen hesabı", "Lokal hesab"],
                 ["Account Domain", "CDSLAB", "WS-FIN-07"],
                 ["Hadisə harada", "DC", "Həmin kompüter"],
                 ["Qrup hadisəsi", "4728 (global)", "4732 (BUILTIN\\Administrators)"],
                 ["Mərkəzi görünüş", "DC log-ları toplanırsa", "Yalnız iş stansiyası log-ları da toplanırsa"]]),
        S("4798 və 4799: enumeration",
          "• 4798 \"A user's local group membership was enumerated\": kimsə bir hesabın hansı lokal qruplarda olduğunu sorğuladı.\n"
          "• 4799 \"A security-enabled local group membership was enumerated\": kimsə lokal qrupun (məs. Administrators) üzvlərini sorğuladı.\n"
          "Ən vacib sahə Process Information → Process Name-dir. Normal proseslər (mmc.exe, explorer.exe, svchost.exe, antivirus) bunu tez-tez edir, ona görə 4798/4799 çox \"səs-küylü\"dür. Şübhəli olanlar:\n"
          "• net.exe / net1.exe (net localgroup administrators, net user)\n"
          "• whoami.exe /groups, powershell.exe (Get-LocalGroupMember)\n"
          "• qeyri-adi yolda olan proses (AppData, Temp).\n"
          "MITRE: T1087.001 Account Discovery: Local Account, T1069.001 Permission Groups Discovery.",
          "Kiminsə işçilərin siyahısına baxması normaldır, əgər bu kadrlar şöbəsidirsə. Gecə gələn naməlum şəxs baxırsa, bu kəşfiyyatdır.",
          code="4799  Group: Administrators (BUILTIN)\n      Subject: a.karimova\n      Process Name: C:\\Windows\\System32\\net1.exe\n\n4799  Group: Administrators (BUILTIN)\n      Subject: WS-FIN-07$\n      Process Name: C:\\Windows\\System32\\svchost.exe   (normal)"),
        S("Lokal admin hesablarını idarə etmək",
          "Yaxşı praktika:\n"
          "• Built-in Administrator söndürülmüş və ya LAPS (Local Administrator Password Solution) ilə idarə olunur: hər kompüterdə fərqli, avtomatik dəyişən parol.\n"
          "• İstifadəçilər iş stansiyalarında lokal admin deyil (W2-dəki a.karimova kimi: token Limited).\n"
          "• Lokal Administrators üzvlüyü GPO ilə idarə olunur, əl ilə edilən dəyişikliklər alert yaradır.\n"
          "SOC üçün: iş stansiyasında 4720 və ya BUILTIN\\Administrators-a 4732, IT-nin standart prosesi (LAPS, GPO) xaricindədirsə, araşdırılmalıdır.",
          "Hər otağın ehtiyat açarı fərqli olmalı və mərkəzdə saxlanmalıdır, işçilərin cibində yox.",
          note="LAPS parolu dəyişəndə də 4724/4738 yarana bilər, Subject isə kompüter hesabıdır. Bunu baseline-a əlavə edin.", kind="tip"),
    ],
    [
        Q("q1", "4720-də Account Domain = WS-FIN-07. Bu nə deməkdir?",
          ["Domen hesabı yaradılıb", "WS-FIN-07-də lokal hesab yaradılıb", "Kompüter hesabı yaradılıb", "Hesab silinib"], 1,
          "Account Domain kompüter adıdırsa, hesab lokal SAM-da yaradılıb."),
        Q("q2", "Hansı 4799 ən şübhəlidir?",
          ["Process Name: mmc.exe, Subject: t.mammadov (IT admin)", "Process Name: svchost.exe, Subject: WS-FIN-07$",
           "Process Name: C:\\Users\\a.karimova\\AppData\\Roaming\\UpdSync\\upd_sync.exe", "Process Name: explorer.exe"], 2,
          "AppData-dan işləyən naməlum proses lokal Administrators qrupunu sorğulayır: zərərli proqramın kəşfiyyatı."),
        Q("q3", "Hücumçu niyə domen hesabı ilə yanaşı lokal admin hesabı da yaradır?",
          ["Lokal hesab daha sürətlidir", "Domen hesabı söndürüləndə və ya parol dəyişəndə də lokal hesabla girişi saxlamaq üçün", "DC lokal hesabları tələb edir", "Səbəb yoxdur"], 1,
          "Lokal hesab persistence üsuludur (T1136.001) və domen tərəfindən görünmür."),
    ],
)

# ---------------------------------------------------------------- 8. Attacker use of accounts

ATTACKS = L(
    "account-attacks", "Hücumçular hesablardan necə istifadə edir?",
    "Hesablar hücumun bir neçə mərhələsində istifadə olunur: oğurlanmış hesabla giriş (T1078), yeni hesab yaratmaq (T1136), hesabı dəyişdirmək və qruplara əlavə etmək (T1098), sahibləri çıxarmaq (T1531).",
    [
        S("MITRE ATT&CK texnikaları",
          "Hesab hadisələrinin MITRE ilə əlaqəsi:",
          "Hesablar binaya giriş kartlarıdır: hücumçu ya kart oğurlayır, ya yenisini çap edir, ya da mövcud kartın icazələrini artırır.",
          table=[["Texnika", "Ad", "Log-da"],
                 ["T1078.002 / .003", "Valid Accounts: Domain / Local", "Oğurlanmış hesabla 4624 (W2)"],
                 ["T1136.001 / .002", "Create Account: Local / Domain", "4720 (+ 4722, 4732/4728)"],
                 ["T1098", "Account Manipulation", "4728/4732/4756, 4738, 4724"],
                 ["T1531", "Account Access Removal", "4725, 4726, 4723/4724, çoxlu 4740"],
                 ["T1110", "Brute Force", "4625, 4771, 4776 → 4740"],
                 ["T1087 / T1069", "Account / Group Discovery", "4798, 4799, 4661"],
                 ["T1484", "Domain Policy Modification", "5136 (GPO)"]]),
        S("Tipik nümunələr",
          "Real insidentlərdə tez-tez görünən ardıcıllıqlar:\n"
          "• Gecə saatlarında yeni hesab (4720) → dərhal Domain Admins-ə əlavə (4728) → yeni hesabla bir neçə serverə giriş (4624 type 3/10).\n"
          "• Uzun müddət istifadə olunmayan (dormant) hesabın açılması (4722) və parolunun reset edilməsi (4724).\n"
          "• Admin olmayan hesabın imtiyazlı qrupa qısa müddətə əlavə edilib çıxarılması (iz azaltmaq).\n"
          "• Ransomware-dən əvvəl çoxlu hesabın söndürülməsi və ya parollarının dəyişdirilməsi: adminlər bərpa edə bilməsin deyə (T1531).\n"
          "• Adı sistem hesabına bənzəyən hesab: \"svc_update\", \"HelpDesk$\", \"Administrat0r\".\n"
          "Bu modulun ssenarisində hücumçunun hesabı (r.aliyev) adi istifadəçidir və hesab yarada bilmir. Ona görə burada vacib bacarıq odur ki, bütün hesab dəyişikliklərini tiketlərlə və sessiyalarla yoxlayıb hücumçuya aid olmadığını sübut edəsiniz.",
          "Oğru içəri girdikdən sonra ya öz açarını düzəldir, ya da kilidləri dəyişib sahibi çölə qoyur.",
          note="\"Heç bir şübhəli hesab dəyişikliyi yoxdur\" nəticəsi də sübut tələb edir: hər dəyişikliyin kim tərəfindən, haradan və hansı tiketlə edildiyini göstərin.", kind="soc"),
        S("Aşkarlama qaydaları",
          "SIEM-də hesab hadisələri üçün tipik qaydalar:\n"
          "• İmtiyazlı qrupa hər əlavə (4728/4732/4756, TargetSid -512, -518, -519, -544, -548, -549, -551): yüksək prioritet.\n"
          "• İş saatlarından kənar 4720 və ya 4724.\n"
          "• Yaradılıb 1 saat ərzində imtiyazlı qrupa əlavə edilən hesab.\n"
          "• Qısa müddətdə 2+ hesabın bloklanması (4740), xüsusən eyni mənbədən.\n"
          "• Söndürülmüş hesabın yenidən aktivləşdirilməsi (4722) və ardınca giriş.\n"
          "• 4738-də 'Don't Require Preauth', 'Trusted For Delegation', 'Password Not Required' flag-ları.\n"
          "• Built-in Administrator (RID 500) ilə hər uğursuz və uğurlu giriş.",
          "Ən vacib qapılara ayrıca kamera qoyulur və hər açılış mühafizəçiyə bildirilir.",
          code="Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4728,4732,4756} | Where-Object {\n  $_.Properties[4].Value -match '-(512|518|519|544)$'   # TargetSid\n} | Select-Object TimeCreated, Id, @{n='Subject';e={$_.Properties[6].Value}}, @{n='Member';e={$_.Properties[0].Value}}"),
    ],
    [
        Q("q1", "Gecə 02:14-də yeni hesab \"svc_update\" yaradılıb, 2 dəqiqə sonra Domain Admins-ə əlavə edilib, tiket yoxdur. Hansı texnikalar?",
          ["T1110 və T1566", "T1136.002 və T1098", "T1053 və T1059", "T1531"], 1,
          "Domen hesabının yaradılması T1136.002, imtiyazlı qrupa əlavə T1098."),
        Q("q2", "Ransomware-dən əvvəl 20 admin hesabının parolu reset edilir və söndürülür. Məqsəd nədir?",
          ["Parol siyasətini yeniləmək", "Adminlərin müdaxilə və bərpa etməsinin qarşısını almaq (T1531)", "Lisenziya qənaəti", "Hesabları qorumaq"], 1,
          "Account Access Removal: hücumçu müdafiəçiləri sistemdən çıxarır."),
        Q("q3", "Hansı hadisə üçün SIEM-də ən yüksək prioritetli qayda olmalıdır?",
          ["Domain Users qrupuna əlavə", "Domain Admins (RID 512) qrupuna əlavə", "İstifadəçinin öz parolunu dəyişməsi", "Display Name dəyişikliyi"], 1,
          "İmtiyazlı qrupa hər əlavə dərhal yoxlanmalıdır."),
    ],
)

# ---------------------------------------------------------------- 9. Triage workflow

WORKFLOW = L(
    "account-triage", "Hesab alertlərini araşdırmaq: tiket, sessiya, kontekst",
    "Hesab alertini araşdırarkən hər dəyişiklik üçün dörd suala cavab verin: nə dəyişib, kim edib, haradan edib, və təsdiqlənmiş dəyişiklikdirmi? Sonra dəyişiklikdən sonra nə baş verdiyini yoxlayın.",
    [
        S("Dörd sual",
          "1. Nə? Event ID, Target (hesab / qrup), dəyişən atribut.\n"
          "2. Kim? Subject. Bu hesab belə dəyişiklik etməyə səlahiyyətlidirmi? Adi işi nədir?\n"
          "3. Haradan? SubjectLogonId → 4624 → IpAddress → CMDB (admin stansiyası, yoxsa istifadəçi kompüteri?).\n"
          "4. Niyə? Dəyişiklik / HR tiketi, helpdesk qeydi, təsdiq. Vaxt tiketin pəncərəsinə uyğundurmu?\n"
          "Sonra: dəyişiklikdən sonra nə oldu? Yeni hesab və ya yeni üzv harada daxil olub (4624), nə edib?",
          "Bank köçürməni yoxlayanda soruşur: nə qədər, kim imzalayıb, hansı filialdan, hansı sənəd əsasında.",
          table=[["Dəyişiklik", "Yoxlama", "Mənbə"],
                 ["4720 yeni hesab", "HR onboarding tiketi, ad standartı, OU", "HR / ITSM"],
                 ["4728 imtiyazlı qrup", "Dəyişiklik tiketi, təsdiq, müddət", "ITSM, CAB"],
                 ["4725 / 4726", "HR offboarding tiketi", "HR"],
                 ["4724 reset", "Helpdesk qeydi, istifadəçinin zəngi", "Helpdesk sistemi"],
                 ["4767 unlock", "Helpdesk qeydi, bloklanmanın səbəbi", "Helpdesk, SOC"]]),
        S("Baseline və istisnalar",
          "Hər mühitdə hesab dəyişiklikləri edən məhdud sayda hesab və stansiya olur. CDS Lab Corp-da:\n"
          "• t.mammadov (IT admin, WS-IT-02, 10.20.30.62): hesab yaradılması, qrup dəyişiklikləri, tiketlə.\n"
          "• f.guliyev (helpdesk, WS-IT-03, 10.20.30.63): parol reset və unlock (delegasiya ilə; Domain Admin deyil).\n"
          "• adm.f.guliyev: f.guliyev-in ayrıca admin hesabı, yalnız patch pəncərələrində müvəqqəti Domain Admins üzvü.\n"
          "Bu siyahıdan kənar Subject və ya stansiya dərhal sual doğurur.",
          "Yalnız kassirlər kassanı açır. Kassanı başqa birinin açması, hətta pul itməsə belə, araşdırılır."),
        S("PowerShell ilə xülasə",
          "DC-də son 24 saatın hesab hadisələrini cədvəl kimi çıxarmaq. Bu əmr yalnız oxuyur.",
          "Jurnalı vərəq-vərəq oxumaq əvəzinə cədvəl hazırlamaq kimidir.",
          code="$ids = 4720,4722,4723,4724,4725,4726,4738,4740,4767,4728,4729,4732,4733,4756,4757\n"
               "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$ids; StartTime=(Get-Date).AddDays(-1)} | ForEach-Object {\n"
               "  $x = [xml]$_.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }\n"
               "  [pscustomobject]@{ Time = $_.TimeCreated; Id = $_.Id; Subject = $d.SubjectUserName; LogonId = $d.SubjectLogonId\n"
               "                     Target = $d.TargetUserName; Member = $d.MemberName }\n"
               "} | Sort-Object Time | Format-Table -AutoSize",
          note="Nəticəni SubjectLogonId-yə görə qruplaşdırın: bir sessiyada edilən bütün dəyişiklikləri birlikdə görəcəksiniz.", kind="tip"),
    ],
    [
        Q("q1", "Hesab dəyişikliyini araşdırarkən \"haradan?\" sualına cavab necə tapılır?",
          ["Target Account-dan", "SubjectLogonId → eyni DC-də 4624 → IpAddress → CMDB", "Event ID-dən", "Keywords-dən"], 1,
          "Dəyişiklik hadisəsində mənbə IP yoxdur; sessiyanın 4624-ündən tapılır."),
        Q("q2", "f.guliyev (helpdesk) iki hesabı açıb (4767). Bunun düzgün olub-olmadığını necə qiymətləndirirsiniz?",
          ["Helpdesk açmamalıdır, həmişə səhvdir", "Helpdesk qeydinə və bloklanmanın səbəbinə baxmaqla: hücum davam edirsə, açmaq erkəndir",
           "Yoxlamaq lazım deyil", "4767 həmişə hücumdur"], 1,
          "Unlock helpdesk-in normal işidir, amma bloklanma hücumdan gəlibsə, əvvəl mənbə dayandırılmalıdır."),
        Q("q3", "Hansı halda hesab dəyişikliyi ən çox şübhəlidir?",
          ["IT admin WS-IT-02-dən tiketlə istifadəçi yaradır", "Maliyyə işçisinin hesabı maliyyə iş stansiyasından Domain Admins-ə üzv əlavə edir",
           "Helpdesk zəngdən sonra parolu reset edir", "HR tiketi ilə işdən çıxan işçinin hesabı söndürülür"], 1,
          "Subject bu işi görən hesab deyil və stansiya admin stansiyası deyil."),
    ],
)

LESSONS = (BASICS, LIFECYCLE, PASSWORDS, LOCKOUT, GROUPS, ATTRIBUTION, LOCAL, ATTACKS, WORKFLOW)

# ---------------------------------------------------------------- Lab on DC-01

LAB = (
    T("l1", "events", "DC-01-də hansı yeni istifadəçi hesabı yaradılıb? (hesab adı)",
      "4720 (12:12:40 yerli, 08:12:40 UTC): New Account = n.qasimova (Nigar Qasimova). Subject t.mammadov-dur. Ardınca 4724, 4738, 4722, 4738 və 4728 gəlir: ADUC-un normal yaradılma ardıcıllığı.",
      accept=("n.qasimova", "CDSLAB\\n.qasimova"), hint="Event IDs: 4720.", level="beginner"),
    T("l2", "events", "Neçə hesab bloklanıb (4740)?",
      "İki: s.huseynli (09:12:52 UTC) və t.mammadov (09:12:55 UTC). Administrator-a da eyni sayda cəhd edilib, amma o bloklanmayıb.",
      accept=("2", "iki"), hint="Event IDs: 4740.", level="beginner"),
    T("l3", "events", "e.rzayev hesabı ilə nə edilib?",
      "4725 (08:20:05 UTC): hesab söndürülüb, 4738-də UAC 0x10 → 0x11 (Account Disabled), sonra 4729 ilə Finance-Users qrupundan çıxarılıb. İşdən çıxma (offboarding) prosesi.",
      options=("Hesab söndürülüb və Finance-Users qrupundan çıxarılıb", "Hesab silinib", "Hesab bloklanıb", "Parolu reset edilib"),
      correct=0, hint="User xanasına yox, Find xanasına e.rzayev yazın: Subject başqa hesabdır.", level="beginner"),
    T("l4", "events", "n.qasimova hansı qrupa əlavə edilib? (qrupun adı)",
      "4728 (08:13:30 UTC): Member CN=Nigar Qasimova,OU=Finance,..., Group = Finance-Users (global qrup).",
      accept=("Finance-Users", "CDSLAB\\Finance-Users"), hint="Event IDs: 4728.", level="intermediate"),
    T("l5", "events", "Domain Admins qrupunda hansı dəyişikliklər olub?",
      "4728 08:05:12 UTC (12:05 yerli): t.mammadov adm.f.guliyev-i əlavə edib. 4729 08:47:19 UTC (12:47 yerli): t.mammadov onu çıxarıb. Müvəqqəti üzvlük, ~42 dəqiqə.",
      options=("adm.f.guliyev 12:05-də əlavə edilib, 12:47-də çıxarılıb (hər ikisini t.mammadov edib)",
               "adm.f.guliyev əlavə edilib və hələ də üzvdür", "r.aliyev Domain Admins-ə əlavə edilib", "Heç bir dəyişiklik olmayıb"),
      correct=0, hint="Event IDs: 4728,4729 və Find: Domain Admins.", level="intermediate"),
    T("l6", "events", "08:46-da (UTC) s.huseynli ilə bağlı parol hadisəsi nədir?",
      "4723: Subject və Target eynidir (s.huseynli), yəni istifadəçi öz parolunu dəyişib. 4738-də Password Last Set yenilənib. Sorğu 10.20.30.74-dən gəlib (4624, Logon ID 0x1D0B7A3).",
      options=("İstifadəçi öz parolunu dəyişib (4723)", "Admin parolu reset edib (4724)", "Hesab bloklanıb", "Uğursuz giriş"),
      correct=0, level="intermediate"),
    T("l7", "events", "Bloklanmış t.mammadov hesabını kim açıb? (hesab adı)",
      "4767 (09:21:02 UTC): Subject = f.guliyev (helpdesk), Logon ID 0x1E61C55, sessiya 10.20.30.63-dən (WS-IT-03). Bir dəqiqə sonra s.huseynli də açılıb.",
      accept=("f.guliyev", "CDSLAB\\f.guliyev"), hint="Event IDs: 4767.", level="intermediate"),
    T("l8", "events", "Domain Admins-ə əlavəni edən sessiya hansı IP ünvandan gəlib?",
      "4728-də SubjectLogonId = 0x1C4A2E1. Eyni Logon ID ilə 4624 (08:04:58 UTC): t.mammadov, Logon Type 3, IpAddress 10.20.30.62 = WS-IT-02, IT admin stansiyası. 4672 də var (imtiyazlı sessiya).",
      accept=("10.20.30.62",), level="advanced"),
    T("l9", "events", "4740-da Caller Computer Name boşdur. Bloklanmaya səbəb olan cəhdlər hansı IP ünvandan gəlib?",
      "4740-dan əvvəlki 4771 hadisələri (09:12:02–09:12:55 UTC): t.mammadov, s.huseynli və Administrator üçün 24 Kerberos pre-auth uğursuzluğu (Failure Code 0x18), Client Address ::ffff:10.20.30.47 = WS-FIN-07.",
      accept=("10.20.30.47", "::ffff:10.20.30.47"), level="advanced"),
    T("l10", "events", "Administrator hesabına da 8 səhv parol cəhdi edilib, amma 4740 yoxdur. Ən düzgün izah hansıdır?",
      "Built-in Administrator (RID 500) standart olaraq lockout-dan azaddır. Hücumçu bunu bilir və ona görə bu hesabı hədəf seçir. Bu hesab üçün güclü parol, ayrıca monitorinq və mümkünsə söndürmə lazımdır.",
      options=("Built-in Administrator (RID 500) standart olaraq bloklanmır", "Cəhdlər uğurlu olub", "Administrator hesabı söndürülüb",
               "Audit siyasəti Administrator üçün söndürülüb"),
      correct=0, level="advanced"),
)

# ---------------------------------------------------------------- SOC scenario

_ALERTS = """SIEM alert 1: Privileged group membership change
  Severity: High     Time: 2026-11-18 08:05 UTC     Host: DC-01
  Rule: 4728/4732/4756 with TargetSid *-512
  Member: adm.f.guliyev   Group: Domain Admins   Subject: t.mammadov

SIEM alert 2: Multiple account lockouts
  Severity: Medium   Time: 2026-11-18 09:13 UTC     Host: DC-01
  Rule: >= 2 x 4740 within 5 minutes
  Accounts: s.huseynli, t.mammadov   Caller Computer Name: (empty)"""

_ACCOUNT_EVENTS = """DC-01, Security, 08:00–09:25 UTC, hesab idarəsi.
Source: SubjectLogonId ilə sessiyanın 4624-ündəki IpAddress.
→ qrupa əlavə, ← qrupdan çıxarma.

UTC      Id   Subject    Source       Target
08:05:12 4728 t.mammadov 10.20.30.62  adm.f.guliyev → Domain Admins
08:12:40 4720 t.mammadov 10.20.30.62  n.qasimova
08:12:41 4722 t.mammadov 10.20.30.62  n.qasimova
08:13:30 4728 t.mammadov 10.20.30.62  n.qasimova → Finance-Users
08:20:05 4725 t.mammadov 10.20.30.62  e.rzayev
08:20:31 4729 t.mammadov 10.20.30.62  e.rzayev ← Finance-Users
08:46:17 4723 s.huseynli 10.20.30.74  s.huseynli
08:47:19 4729 t.mammadov 10.20.30.62  adm.f.guliyev ← Domain Admins
09:12:52 4740 DC-01$     -            s.huseynli
09:12:55 4740 DC-01$     -            t.mammadov
09:21:02 4767 f.guliyev  10.20.30.63  t.mammadov
09:21:30 4767 f.guliyev  10.20.30.63  s.huseynli"""

_AUTH = """DC-01, 09:12:02–09:12:55 UTC, 4771 (Kerberos pre-auth failed):

TargetUserName  Count  Status  IpAddress            First     Last
Administrator   8      0x18    ::ffff:10.20.30.47   09:12:02  09:12:50
s.huseynli      8      0x18    ::ffff:10.20.30.47   09:12:04  09:12:52
t.mammadov      8      0x18    ::ffff:10.20.30.47   09:12:06  09:12:55

09:02–09:06, 4776 (NTLM, Source Workstation WS-FIN-07):
  Administrator 2, s.huseynli 2, t.mammadov 2 uğursuz (0xC000006A)
  r.aliyev 09:06:02 uğurlu (0x0)
Uğurlu Kerberos hadisələri (4768) bu DC-də audit olunmur."""

_TICKETS = """ITSM:
  CHG-4417  Patch window SRV-FS-01 / DC-01, 2026-11-18 08:00–09:00 UTC.
            Temporary Domain Admins membership for adm.f.guliyev,
            remove at end of window. Approved: IT Manager.
            Implementer: t.mammadov
  CHG-4420  Onboarding Nigar Qasimova (Finance): n.qasimova,
            group Finance-Users.
            Approved: HR, Finance lead
  HR-0912   Leaver Elvin Rzayev (Finance), last day 2026-11-17:
            disable account, remove group access

Helpdesk (f.guliyev):
  09:15  t.mammadov zəng edir: "hesabım bloklanıb,
         parolu səhv yazmamışam"
  09:18  s.huseynli zəng edir: "giriş edə bilmirəm"
  09:21  hər iki hesab açılıb. SOC-a məlumat verilməyib.
         Parollar dəyişdirilməyib.

CMDB:
  10.20.30.62  WS-IT-02   IT admin stansiyası (t.mammadov)
  10.20.30.63  WS-IT-03   helpdesk (f.guliyev)
  10.20.30.74  WS-HR-04   s.huseynli
  10.20.30.47  WS-FIN-07  a.karimova; W1/W2: kompromis olunub
Lockout policy: 10 invalid attempts, 30 min reset.
Built-in Administrator (RID 500): not subject to lockout (default)."""

SOC = Soc(
    title="DC-01: imtiyazlı qrup dəyişikliyi və hesab bloklanmaları",
    brief="18.11.2026, 09:25 UTC. Növbənizin əvvəlində DC-01 üzrə iki alert gözləyir: Domain Admins qrupuna üzv əlavəsi (08:05) və iki hesabın bloklanması (09:13). "
          "Kontekst: WS-FIN-07 kompromis olunub (W1) və oradan SRV-FS-01-ə qarşı spraying edilib, r.aliyev-in hesabı ələ keçib (W2). "
          "Tier 2 sizdən soruşur: hücumçu domendə hesab yaradıb və ya hüquqlarını artırıbmı? Bloklanmaların səbəbi nədir və helpdesk-in addımı düzgün idimi?",
    evidence=(("SIEM alertləri", _ALERTS), ("Hesab idarəsi hadisələri", _ACCOUNT_EVENTS), ("Kerberos / NTLM uğursuzluqları", _AUTH),
              ("Tiketlər, helpdesk, CMDB, siyasət", _TICKETS)),
    tasks=(
        T("s1", "evidence", "Domain Admins dəyişikliyi (alert 1) necə qiymətləndirilməlidir?",
          "CHG-4417 ilə təsdiqlənib, implementer t.mammadov-dur, sessiya WS-IT-02-dəndir (IT admin stansiyası), üzvlük 08:47-də, pəncərə daxilində çıxarılıb. Gözlənilən dəyişiklik (benign).",
          options=("Gözlənilən dəyişiklik: tiketlə, IT stansiyasından, pəncərə daxilində geri alınıb", "Hücumçu Domain Admins-ə üzv əlavə edib",
                   "Tiket olsa da, hər Domain Admins dəyişikliyi True Positive-dir", "Yoxlamaq mümkün deyil"), correct=0),
        T("s2", "evidence", "Hücumçu (WS-FIN-07 / r.aliyev) domendə hesab yaradıb, dəyişdirib və ya qrupa əlavə edibmi?",
          "Xeyr. Bütün hesab idarəsi hadisələrinin Subject-i t.mammadov, s.huseynli (öz parolu) və f.guliyev-dir; sessiyalar WS-IT-02, WS-HR-04 və WS-IT-03-dəndir və tiketlərə uyğundur. r.aliyev və WS-FIN-07 heç bir hesab dəyişikliyində yoxdur.",
          options=("Xeyr: bütün dəyişikliklər IT/helpdesk sessiyalarından və tiketlərə uyğundur; r.aliyev və WS-FIN-07 heç birində yoxdur",
                   "Bəli: n.qasimova hücumçunun hesabıdır", "Bəli: e.rzayev hücumçu tərəfindən söndürülüb", "Müəyyən etmək mümkün deyil"), correct=0),
        T("s3", "evidence", "Bloklanmaların mənbəyi olan IP ünvanını yazın.",
          "4740-da Caller Computer Name boşdur (Kerberos), amma 4771-lərin hamısı ::ffff:10.20.30.47 = WS-FIN-07-dəndir.",
          accept=("10.20.30.47", "::ffff:10.20.30.47", "WS-FIN-07")),
        T("s4", "evidence", "09:12-dəki fəaliyyət hansı MITRE ATT&CK alt texnikasıdır?",
          "Bir dəqiqədə üç hesaba 8-ər parol: T1110.001 Brute Force: Password Guessing (W2-dəki spraying T1110.003-dən fərqli olaraq, hər hesaba çoxlu parol).",
          accept=("T1110.001",)),
        T("s5", "evidence", "Administrator hesabı niyə bloklanmayıb və bu nə deməkdir?",
          "RID 500 lockout-dan azaddır. Hücumçu limitsiz parol yoxlaya bilər: hesabın parolunun gücü, son uğurlu girişlər və hesabın söndürülməsi/monitorinqi yoxlanmalıdır.",
          options=("RID 500 bloklanmır: hücumçu limitsiz cəhd edə bilər, parol və girişlər yoxlanmalıdır", "Cəhdlər uğurlu olub",
                   "Administrator hesabı mövcud deyil", "Lockout siyasəti söndürülüb"), correct=0),
        T("s6", "evidence", "Helpdesk-in 09:21-də hesabları açması düzgün idimi?",
          "Unlock özü zərərli deyil və parollar ələ keçməyib (bütün cəhdlər uğursuz). Amma mənbə (WS-FIN-07) hələ təcrid olunmamışdı və SOC-a məlumat verilmədi: hesablar yenidən bloklana və ya parol tapıla bilərdi. Düzgün addım: SOC-a eskalasiya, əvvəl mənbənin təcridi.",
          options=("Tam düzgün deyil: mənbə hələ aktiv idi və SOC-a xəbər verilmədi; əvvəl təcrid, sonra unlock",
                   "Tamamilə düzgün idi, heç nə etmək lazım deyil", "f.guliyev hücumçudur", "Hesablar silinməli idi"), correct=0),
        T("s7", "evidence", "Alert 2 (bloklanmalar) üçün verdict nədir?",
          "True Positive: kompromis olunmuş WS-FIN-07-dən davam edən kredensial hücumu (brute force). Alert 1 isə gözlənilən dəyişiklikdir (benign positive).",
          options=("True Positive: WS-FIN-07-dən brute force; alert 1 isə benign", "False Positive: istifadəçilər parolu unudub",
                   "Benign: helpdesk hesabları açıb, problem həll olunub", "Hər iki alert hücumçunun hesab yaratmasıdır"), correct=0),
        T("s8", "evidence", "İlk tədbirlər üçün ən düzgün seçim hansıdır?",
          "WS-FIN-07-ni təcrid etmək (mənbə), Administrator (RID 500) hesabının girişlərini və parolunu yoxlamaq, Kerberos uğurlu hadisələrinin auditini (4768) aktivləşdirmək, helpdesk-ə \"2+ bloklanma → SOC\" qaydasını xatırlatmaq. Alert 1-i tiket istinadı ilə bağlamaq.",
          options=("WS-FIN-07-ni təcrid etmək, Administrator hesabını yoxlamaq, 4768 auditini aktivləşdirmək, helpdesk prosedurunu düzəltmək; alert 1-i tiketlə bağlamaq",
                   "adm.f.guliyev və n.qasimova hesablarını silmək", "Lockout siyasətini söndürmək ki, istifadəçilər bloklanmasın",
                   "Bütün istifadəçilərin parolunu dərhal reset etmək və DC-ni yenidən başlatmaq"), correct=0),
    ),
    conclusion="Qısa qeyd yazın: hər iki alert üzrə nəticə, hesab dəyişikliklərinin hücumçuya aid olub-olmaması və bunu necə yoxladığınız, bloklanmaların mənbəyi və MITRE, Administrator riski, helpdesk addımının qiymətləndirilməsi və tədbirlər.",
    model_answer="Alert 1 (Domain Admins, 08:05 UTC): benign positive. t.mammadov adm.f.guliyev-i CHG-4417 (patch pəncərəsi 08:00–09:00, IT Manager təsdiqi) çərçivəsində əlavə edib və 08:47-də çıxarıb; "
                 "sessiya 0x1C4A2E1 / 0x1D2F004 WS-IT-02-dəndir (10.20.30.62).\n"
                 "Digər hesab dəyişiklikləri də tiketlərə uyğundur: n.qasimova (CHG-4420: 4720, 4724, 4722, 4728 Finance-Users), e.rzayev (HR-0912: 4725, 4729), s.huseynli öz parolunu dəyişib (4723, WS-HR-04). "
                 "Hücumçunun (r.aliyev / WS-FIN-07) heç bir hesab idarəsi hadisəsi yoxdur: domendə hesab yaradılması və ya hüquq artırılması aşkar edilməyib.\n"
                 "Alert 2 (09:13): True Positive. 09:12:02–09:12:55 WS-FIN-07-dən (::ffff:10.20.30.47) Kerberos pre-auth brute force: Administrator, s.huseynli, t.mammadov, hər birinə 8 parol (4771, 0x18), T1110.001. "
                 "s.huseynli və t.mammadov bloklanıb (4740, Caller Computer Name boş: Kerberos); built-in Administrator (RID 500) lockout-dan azad olduğu üçün bloklanmayıb.\n"
                 "Helpdesk 09:21-də hər iki hesabı açıb (4767, f.guliyev, WS-IT-03) — mənbə hələ təcrid olunmamışdı və SOC-a məlumat verilməmişdi.\n"
                 "Tədbirlər: WS-FIN-07-nin təcridi; Administrator hesabının son girişlərini və parolunu yoxlamaq; Kerberos uğurlu hadisələrinin (4768) auditini aktivləşdirmək ki, uğurlu təxmin görünsün; "
                 "helpdesk üçün \"2+ bloklanma → SOC\" qaydası; alert 1-i CHG-4417 istinadı ilə bağlamaq.",
    key_points=(
        "Alert 1 tiket, sessiyanın mənbəyi (SubjectLogonId → 4624 → WS-IT-02) və geri alma ilə yoxlanıb.",
        "Bütün hesab dəyişikliklərinin hücumçuya aid olmadığı sübutla göstərilib.",
        "Bloklanmaların mənbəyi 4771-lərdən tapılıb (Caller Computer Name boşdur) və MITRE T1110.001 göstərilib.",
        "Built-in Administrator-un lockout-dan azad olması və onun riski izah olunub.",
        "Helpdesk-in unlock addımı kontekstdə qiymətləndirilib.",
        "Konkret tədbirlər: təcrid, Administrator yoxlaması, audit boşluğu (4768), proses düzəlişi.",
    ),
    level="intermediate",
    solution=(
        ("Yanaşma", "İki alerti ayrı-ayrılıqda, amma eyni sualla araşdırırıq: hesab dəyişikliyi kim tərəfindən, haradan və hansı əsasla edilib? "
                    "Hesab hadisəsinin özündə mənbə yoxdur, ona görə SubjectLogonId ilə sessiyanın 4624-ünü tapırıq. Bloklanmalar üçün isə 4740-dan geri, uğursuz autentifikasiyalara (4771/4776) gedirik."),
        ("Sübutların oxunması", "• Hesab hadisələri cədvəlində Subject-lər yalnız üçdür: t.mammadov (WS-IT-02), s.huseynli (öz parolu, WS-HR-04), f.guliyev (WS-IT-03). Hər biri baseline-a və tiketlərə uyğundur.\n"
                                "• Domain Admins: əlavə 08:05, çıxarma 08:47, CHG-4417-nin pəncərəsi 08:00–09:00.\n"
                                "• 4740-larda Caller Computer Name boşdur; 4771-lərin hamısı 10.20.30.47-dəndir, 53 saniyədə 24 cəhd.\n"
                                "• Bloklanma həddi 10: hər iki hesab üçün spraying-dən 2 + brute force-dan 8 = 10 səhv. Administrator-da da 10 səhv var, amma RID 500 bloklanmır.\n"
                                "• Helpdesk qeydi: SOC-a məlumat yoxdur, parollar dəyişdirilməyib (lazım da deyildi: parollar tapılmayıb)."),
        ("Tapıntılar", "1. Domendə hücumçu tərəfindən hesab yaradılması və ya imtiyaz artırılması yoxdur.\n"
                       "2. WS-FIN-07-dən spraying (W2) ilə yanaşı Kerberos brute force (T1110.001) davam edib.\n"
                       "3. Administrator hesabı limitsiz təxmin hədəfidir; uğurlu Kerberos auditinin olmaması uğurlu təxmini görünməz edir.\n"
                       "4. Helpdesk ilə SOC arasında eskalasiya prosesi işləməyib."),
        ("Tez-tez edilən səhvlər", "• Domain Admins alertini tiketə baxmadan True Positive elan etmək, və ya əksinə, mənbəni yoxlamadan bağlamaq.\n"
                                   "• Subject ilə Target / Member-i qarışdırmaq (n.qasimova-nı dəyişikliyi edən hesab saymaq).\n"
                                   "• Caller Computer Name boş olduğu üçün mənbənin tapılmadığını düşünmək.\n"
                                   "• Administrator-un bloklanmamasını \"cəhdlər uğurlu oldu\" kimi şərh etmək (4771 uğursuzluqdur).\n"
                                   "• \"Hesab dəyişikliyi yoxdur\" demək, amma bunu sübutla göstərməmək."),
        ("Alternativ izahlar", "• t.mammadov-un özü səhv parol yazıb: 53 saniyədə 8 cəhd, başqa IP-dən (WS-FIN-07) və eyni anda üç hesab — insan səhvi deyil.\n"
                               "• Tiketlər saxtadır və ya t.mammadov-un hesabı ələ keçib: sessiyalar onun adi stansiyasındandır, dəyişikliklər təsdiqlənmiş tiketlərə uyğundur və brute force onun hesabına qarşı edilib (yəni hücumçu onun parolunu bilmirdi)."),
        ("Tövsiyə olunan nəticə", "Alert 1: benign positive, CHG-4417 ilə bağlanır. Alert 2: True Positive (Medium → High, çünki mənbə kompromis olunmuş host-dur və Administrator hədəfdədir), mövcud WS-FIN-07 insidentinə əlavə edilir. "
                                  "Dərhal: WS-FIN-07 təcridi, Administrator yoxlaması, 4768 audit boşluğunun aradan qaldırılması, helpdesk prosedurunun düzəldilməsi."),
    ),
)

# ---------------------------------------------------------------- Real-tool tasks

EXT = (
    X("x1", "Event Viewer", "Lokal test hesabı yaradın, qrupa əlavə edin, söndürün və silin",
      ("Yalnız öz kompüteriniz (test və ya virtual maşın daha yaxşıdır). Administrator kimi açılmış Command Prompt.",
       "İş kompüterində bunu etməyin: hesab yaradılması orada alert yarada bilər."),
      (("cmd", "net user cds.test Lab-Test#2026 /add"),
       ("cmd", "net localgroup \"Remote Desktop Users\" cds.test /add"),
       ("cmd", "net user cds.test /active:no"),
       ("cmd", "net user cds.test /delete"),
       ("do", "Event Viewer → Security → Filter Current Log → Event IDs: 4720,4722,4724,4725,4726,4732,4733,4738 → Last hour."),
       ("look", "4720-də Account Domain kompüterinizin adıdır (lokal hesab). Subject sizin hesabınızdır."),
       ("look", "4732-də Group: Remote Desktop Users (Builtin). 4726-dan əvvəl 4733 (qrupdan avtomatik çıxarma) görünürmü?"),
       ("look", "Process ilə əlaqəni tapmaq üçün eyni saniyədə 4688 (net.exe / net1.exe) varmı? (Process Creation auditi aktivdirsə)")),
      "4720, 4722, 4738, 4732, 4725, 4733 və 4726 hadisələri görünür. Hamısında Subject sizin hesabınızdır, Target cds.test-dir.",
      ("Hesab yaradılmasını (4720) tapdım", "Qrupa əlavəni (4732) tapdım", "Söndürmə və silmə hadisələrini tapdım", "Test hesabını sildim"),
      "Windows Home versiyalarında \"net localgroup\" eyni işləyir, amma auditpol ilə User Account Management-in aktiv olduğunu yoxlayın: auditpol /get /subcategory:\"User Account Management\". Sonda test hesabının silindiyindən əmin olun: net user."),
    X("x2", "PowerShell", "Lokal Administrators qrupunun üzvlərini və enumeration hadisələrini yoxlayın",
      ("PowerShell \"Run as administrator\".",),
      (("cmd", "Get-LocalGroupMember -Group Administrators"),
       ("cmd", "Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, SID"),
       ("look", "Built-in Administrator (SID ...-500) aktivdirmi? Tanımadığınız hesab varmı?"),
       ("cmd", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4798,4799; StartTime=(Get-Date).AddHours(-1)} -MaxEvents 20 | ForEach-Object { $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data | % { $d[$_.Name]=$_.'#text' }; [pscustomobject]@{Time=$_.TimeCreated; Id=$_.Id; Target=$d.TargetUserName; Process=$d.CallerProcessName} }"),
       ("look", "Get-LocalGroupMember əmriniz 4799 yaradıbmı? Process sahəsində powershell.exe görünürmü? Başqa hansı proseslər qrupları sorğulayır?")),
      "Lokal hesabların və adminlərin siyahısı; 4798/4799 hadisələrində sizin powershell.exe prosesiniz və sistem prosesləri (svchost.exe, mmc.exe və s.).",
      ("Lokal adminləri yoxladım", "RID 500 hesabının vəziyyətini gördüm", "4799 hadisəsində öz prosesimi tapdım"),
      "4798/4799 Windows 10 / Server 2016 və sonrakı versiyalarda var. Görünmürsə: auditpol /get /subcategory:\"Security Group Management\"."),
    X("x3", "PowerShell", "Öz hesabınızın parol və bloklanma siyasətini oxuyun",
      ("Adi PowerShell (admin tələb olunmur).",),
      (("cmd", "net accounts"),
       ("look", "Lockout threshold, Lockout duration və Lockout observation window dəyərləri nədir? Never / 0 isə bloklanma söndürülüb."),
       ("cmd", "whoami /user"),
       ("cmd", "whoami /groups | Select-String 'S-1-5-32-544|Administrators'"),
       ("look", "SID-inizin son hissəsi (RID) nədir? Administrators qrupunun üzvüsünüzmü və necə (Group used for deny only = UAC məhdud token)?")),
      "Parol və bloklanma siyasətini, öz SID / RID-inizi və admin üzvlüyünüzün UAC ilə necə məhdudlaşdırıldığını görürsünüz.",
      ("net accounts nəticəsini oxudum", "Öz SID və RID-imi tapdım", "Administrators üzvlüyümü yoxladım"),
      "Domen kompüterində net accounts domen siyasətini, ev kompüterində lokal siyasəti göstərir.", required=False),
)

FAQ = (
    ("Hesab idarəsi hadisələrini niyə DC-də, istifadəçinin kompüterində yox, axtarıram?",
     "Domen hesabları AD-də saxlanılır və dəyişikliyi emal edən DC hadisəni yazır. Lokal hesablar isə həmin kompüterdə."),
    ("4740-da Caller Computer Name niyə boşdur?",
     "Səhv parollar Kerberos ilə gəlibsə, bu sahə çox vaxt boş olur. Mənbəni 4771 (Client Address) və 4776 (Source Workstation) hadisələrindən tapın."),
    ("Built-in Administrator niyə bloklanmır?",
     "Standart olaraq RID 500 hesabı lockout-dan azaddır ki, admin heç vaxt sistemdən tam kənarda qalmasın. Ona görə bu hesab güclü parol, monitorinq və mümkünsə söndürmə tələb edir."),
    ("Hər Domain Admins dəyişikliyi insidentdir?",
     "Xeyr, amma hər biri yoxlanmalıdır: tiket, Subject, sessiyanın mənbəyi və müddət. Yoxlamadan bağlamaq da, yoxlamadan eskalasiya etmək də səhvdir."),
    ("4723 ilə 4724 arasında fərq nədir?",
     "4723: istifadəçi öz parolunu dəyişir (köhnəni bilir). 4724: başqası (admin, helpdesk) parolu reset edir."),
    ("4768 və 4769 bu modulda niyə yoxdur?",
     "DC-01-də uğurlu Kerberos hadisələri audit olunmur (yalnız uğursuzluqlar). Bu, real mühitlərdə tez-tez rast gəlinən boşluqdur. Kerberos hadisələri W4-də ətraflı öyrənilir."),
)

MODULE = TrackModule(
    key="win-accounts", num=3, category="basics",
    title="Account Management Events", title_az="Hesabların idarəsi eventləri", icon="👤",
    summary="4720–4726, 4738, 4740, 4767, 4728/4732/4756, 4798/4799: hesab dəyişiklikləri, bloklanmalar, imtiyazlı qruplar və şübhəli hesab fəaliyyəti.",
    lessons=LESSONS, faq=FAQ, lab=LAB, soc=SOC, ext=EXT, events=DC_01,
    real_tools=(
        ("Event Viewer", "Security → Filter: 4720,4722,4724,4725,4726,4738,4740,4767,4728,4732", "Hesab və qrup dəyişiklikləri"),
        ("PowerShell (admin)", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4740} -MaxEvents 20", "Bloklanmalar"),
        ("PowerShell", "Get-LocalGroupMember -Group Administrators", "Lokal adminlər"),
        ("CMD", "net accounts", "Parol və lockout siyasəti"),
        ("CMD (admin)", "auditpol /get /category:\"Account Management\"", "Hesab idarəsinin auditi"),
    ),
    platform=(("Log Explorer: hesab hadisələri", "/logs"), ("Alert Queue", "/alerts")),
)

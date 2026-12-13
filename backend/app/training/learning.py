"""Learning Center content: twelve topics in Azerbaijani with English technical terms kept.

Each topic links back to the platform (rules, scenarios, pages) so theory and practice meet, and
ends with a short knowledge check. Correct answers and their explanations stay on the server and
are returned only after the analyst submits the check.
"""
from __future__ import annotations

from dataclasses import dataclass, replace

from app.training import learning_plain

PASS_RATIO = 3 / 5
XP_PER_TOPIC = 20


@dataclass(frozen=True)
class Question:
    id: str
    text: str
    options: tuple[str, ...]
    correct: int
    explanation: str


@dataclass(frozen=True)
class Topic:
    key: str
    title: str          # English term
    title_az: str
    summary: str
    sections: tuple[tuple[str, str], ...]
    terms: tuple[tuple[str, str], ...]
    examples: tuple[tuple[str, str, str], ...]  # (label, description, platform path)
    questions: tuple[Question, ...]


Q = Question
TOPICS: tuple[Topic, ...] = (
    Topic(
        "soc-fundamentals", "SOC Fundamentals", "SOC-un əsasları",
        "Security Operations Center-in məqsədi, komanda strukturu və Junior SOC Analyst-in gündəlik işi.",
        (("SOC nədir?",
          "Security Operations Center (SOC) təşkilatın informasiya sistemlərini 7/24 izləyən, təhlükəsizlik hadisələrini aşkar edən, "
          "araşdıran və onlara cavab verən komandadır. SOC-un əsas məqsədi hücumu mümkün qədər tez aşkar etmək (MTTD – Mean Time to "
          "Detect) və ona tez cavab verməkdir (MTTR – Mean Time to Respond)."),
         ("Tier strukturu",
          "Tier 1 (Junior SOC Analyst) alertləri qəbul edir, triage edir, ilkin araşdırma aparır və qərar verir: bağlamaq, yoxsa "
          "eskalasiya etmək. Tier 2 (Senior Analyst / Incident Responder) dərin araşdırma və cavab tədbirlərini idarə edir. Tier 3 və "
          "Detection Engineering komandası qaydaları yaradır, threat hunting edir. SOC Manager prosesləri və SLA-ları idarə edir."),
         ("Junior analitikin iş axını",
          "Raw Log → Normalized Event → Detection Rule → Alert → Investigation → Incident → Case → Report. Bu platformada hər mərhələ "
          "ayrıca səhifədir: Log Explorer, Detection Rules, Alert Queue, Investigations, Incidents, Cases və SOC Reports.")),
        (("Alert", "Detection qaydasının yaratdığı xəbərdarlıq; hələ təsdiqlənmiş hadisə deyil."),
         ("Incident", "Təsdiqlənmiş və cavab tədbiri tələb edən təhlükəsizlik hadisəsi."),
         ("Escalation", "Hadisənin daha yüksək səviyyəli komandaya ötürülməsi."),
         ("SLA", "Service Level Agreement – alertə nə qədər müddətdə reaksiya verilməli olduğu.")),
        (("Alert Queue", "Prioritet və SLA vaxtı ilə sıralanmış alertlər – Tier 1-in əsas iş yeri.", "/alerts"),
         ("Shift Management", "Növbənin başlanması və təhvil-təslim qeydləri.", "/shifts")),
        (Q("q1", "Junior SOC Analyst (Tier 1) üçün əsas vəzifə hansıdır?",
           ("Detection qaydalarını sıfırdan yazmaq", "Alertləri triage edib araşdırmaq və lazım olduqda eskalasiya etmək",
            "Firewall konfiqurasiyasını dəyişmək", "Zərərli proqramı analiz etmək üçün işə salmaq"), 1,
           "Tier 1 alertləri qəbul edir, triage edir, sübut toplayır və qərar verir. Qayda yazmaq Detection Engineering-in, "
           "zərərli proqram analizi isə ixtisaslaşmış komandaların işidir; zərərli kod heç vaxt işə salınmır."),
         Q("q2", "Alert ilə Incident arasındakı fərq nədir?",
           ("Fərq yoxdur", "Alert təsdiqlənmiş hücumdur, incident isə ehtimaldır",
            "Alert qaydanın xəbərdarlığıdır; incident araşdırma ilə təsdiqlənmiş, cavab tələb edən hadisədir",
            "Incident yalnız SIEM tərəfindən avtomatik yaradılır"), 2,
           "Alert yalnız ehtimaldır və False Positive ola bilər. Incident araşdırmadan sonra təsdiqlənir və cavab tədbiri tələb edir."),
         Q("q3", "MTTD nəyi ölçür?",
           ("Hadisəni aşkar etməyə qədər keçən orta vaxtı", "Hadisəni bağlamağa qədər keçən vaxtı",
            "Gündə yaranan alert sayını", "Analitikin növbə müddətini"), 0,
           "MTTD – Mean Time to Detect: fəaliyyətin başlamasından aşkarlanmasına qədər keçən orta vaxt.")),
    ),
    Topic(
        "siem", "SIEM", "SIEM sistemləri",
        "Security Information and Event Management: logların toplanması, normallaşdırılması, korrelyasiyası və alert yaradılması.",
        (("SIEM nə edir?",
          "SIEM müxtəlif mənbələrdən (Windows, Linux, firewall, şəbəkə, veb server, tətbiqlər) logları toplayır, onları vahid "
          "formata gətirir (normalization), saxlayır və detection qaydaları ilə yoxlayır. Qayda şərti ödənəndə alert yaranır."),
         ("Normalization",
          "Hər mənbə fərqli sahə adlarından istifadə edir: Windows 'IpAddress', firewall 'srcip', Zeek 'id.orig_h'. Normalization "
          "bunları vahid 'source_ip' sahəsinə çevirir ki, bir qayda və ya axtarış bütün mənbələrdə işləsin. Platformada Log Explorer-də "
          "hər eventin həm normallaşdırılmış sahələrini, həm də raw log-unu görə bilərsən."),
         ("Correlation",
          "Korrelyasiya fərqli eventləri ortaq atribut (istifadəçi, host, IP) və vaxt pəncərəsi ilə birləşdirir. Məsələn, uğursuz "
          "girişlərdən sonra eyni IP-dən uğurlu giriş – tək-tək eventlər zərərsiz görünür, birlikdə isə kompromisi göstərir.")),
        (("Log source", "Log göndərən sistem (məs. domain controller, firewall)."),
         ("Normalization", "Fərqli log formatlarını vahid sxemə gətirmək."),
         ("Correlation", "Əlaqəli eventləri birləşdirərək mənzərə qurmaq."),
         ("Retention", "Logların nə qədər müddət saxlanması.")),
        (("Log Explorer", "Normallaşdırılmış eventlər, filtrlər və raw log görünüşü.", "/logs"),
         ("Event Correlation", "İnvestigation workspace-də istifadəçi, host və IP üzrə pivot.", "/investigations")),
        (Q("q1", "Normalization nə üçün lazımdır?",
           ("Logların ölçüsünü artırmaq üçün", "Fərqli mənbələrin sahələrini vahid sxemə gətirib eyni qayda ilə yoxlamaq üçün",
            "Logları şifrələmək üçün", "Köhnə logları silmək üçün"), 1,
           "Normalization sayəsində 'source_ip' kimi bir sahə bütün mənbələrdə eyni mənanı daşıyır və qaydalar mənbədən asılı olmur."),
         Q("q2", "Hansı nümunə korrelyasiyaya aiddir?",
           ("Bir eventin raw mətnini oxumaq", "Eyni IP-dən uğursuz girişlərdən sonra uğurlu girişi birləşdirmək",
            "Log faylını yükləmək", "Alertin statusunu dəyişmək"), 1,
           "Korrelyasiya ortaq atribut və vaxt əsasında ayrı-ayrı eventləri bir hekayəyə çevirir."),
         Q("q3", "SIEM alert yaradanda bu nə deməkdir?",
           ("Hücum mütləq baş verib", "Qayda şərti ödənib və araşdırma lazımdır", "Log mənbəyi işləmir", "Sistem yenidən başlayıb"), 1,
           "Alert yalnız qaydanın şərtinin ödəndiyini göstərir; nəticəni analitik araşdırma ilə müəyyən edir.")),
    ),
    Topic(
        "log-analysis", "Log Analysis", "Log analizi",
        "Logları necə oxumaq, filtrləmək və onlardan sübut çıxarmaq.",
        (("Beş sual",
          "Hər eventə baxanda beş suala cavab axtar: Kim (username)? Nə (event_type, action)? Harada (hostname)? Haradan (source_ip)? "
          "Nə vaxt (timestamp, UTC)? Bu suallar sonradan justification yazanda da əsas olur."),
         ("Baseline",
          "Normalın nə olduğunu bilmədən anomaliyanı görmək mümkün deyil. Məsələn, bir istifadəçinin səhər bir dəfə parolu səhv "
          "yazması normaldır; 10 dəqiqədə 12 uğursuz cəhd isə yox. Platformadakı lab generatoru real ofisin gündəlik ritmini "
          "(iş saatlarında daha çox fəaliyyət) təqlid edir."),
         ("Vaxt zonaları",
          "Platforma bütün vaxtları UTC-də saxlayır. Fərqli mənbələrin logunu müqayisə edəndə vaxt zonasını nəzərə al – əks halda "
          "eventlərin ardıcıllığı səhv görünə bilər.")),
        (("Baseline", "Normal fəaliyyətin təsviri; anomaliyanı müəyyən etmək üçün istinad."),
         ("Pivot", "Bir atributdan (məs. IP) digər eventlərə keçərək axtarışı genişləndirmək."),
         ("Raw log", "Mənbənin yazdığı orijinal, dəyişdirilməmiş log sətri."),
         ("UTC", "Koordinasiya edilmiş universal vaxt – logların vahid vaxt standartı.")),
        (("Log Explorer", "Filtrlər: kateqoriya, istifadəçi, host, IP, vaxt aralığı.", "/logs"),
         ("SCN-01", "Uğursuz giriş alertini Windows logları ilə araşdır.", "/learning/scenarios/SCN-01")),
        (Q("q1", "Bir eventi təhlil edərkən ilk növbədə hansı suallar cavablandırılmalıdır?",
           ("Kim, nə, harada, haradan, nə vaxt", "Yalnız event ID", "Yalnız log faylının adı", "Eventin ölçüsü"), 0,
           "Bu beş sual hər eventin kontekstini müəyyən edir və justification üçün əsas olur."),
         Q("q2", "Baseline nə üçün vacibdir?",
           ("Logları sıxışdırmaq üçün", "Normal fəaliyyəti bilmədən anomaliyanı müəyyən etmək mümkün olmadığı üçün",
            "Alertləri avtomatik bağlamaq üçün", "Parolları saxlamaq üçün"), 1,
           "Baseline olmadan hər şey şübhəli və ya hər şey normal görünə bilər."),
         Q("q3", "Pivot etmək nə deməkdir?",
           ("Alerti silmək", "Bir atribut (məs. IP və ya istifadəçi) üzərindən əlaqəli digər eventləri axtarmaq",
            "Logu başqa formata çevirmək", "Qaydanı söndürmək"), 1,
           "Pivot alertin özündən kənara çıxıb, eyni istifadəçi, host və ya IP ilə bağlı digər fəaliyyəti tapmaqdır.")),
    ),
    Topic(
        "windows-logs", "Windows Event Logs", "Windows Event Log-ları",
        "SOC üçün ən vacib Windows Security event ID-ləri və onların mənası.",
        (("Autentifikasiya eventləri",
          "4624 – uğurlu giriş, 4625 – uğursuz giriş, 4634 – çıxış, 4648 – açıq kredensialla giriş. LogonType sahəsi girişin növünü "
          "göstərir: 2 – interaktiv (klaviatura), 3 – şəbəkə, 5 – xidmət, 10 – RemoteInteractive (RDP)."),
         ("Hesab idarəetməsi",
          "4720 – istifadəçi yaradıldı, 4724 – parol sıfırlandı, 4728/4732/4756 – qrupa üzv əlavə edildi, 4740 – hesab bloklandı, "
          "4767 – blok açıldı. 4672 – xüsusi imtiyazlar təyin edildi (admin girişi)."),
         ("Proses və iz silmə",
          "4688 – yeni proses yaradıldı (NewProcessName, CommandLine, ParentProcessName). 4104 – PowerShell script block. "
          "1102 – Security log təmizləndi: bu, demək olar ki, həmişə ciddi xəbərdarlıqdır.")),
        (("Event ID", "Windows eventinin növünü bildirən rəqəm (məs. 4625)."),
         ("LogonType", "Girişin növü: interaktiv, şəbəkə, xidmət, RDP və s."),
         ("SubjectUserName", "Hərəkəti edən hesab."),
         ("TargetUserName", "Hərəkətin yönəldiyi hesab (və ya qrup).")),
        (("CDS-DR-001", "4625 əsasında Multiple Failed Login Attempts qaydası.", "/detection-rules/CDS-DR-001"),
         ("SCN-06", "Qrup üzvlüyü dəyişikliyi alertini Windows eventləri ilə araşdır.", "/learning/scenarios/SCN-06")),
        (Q("q1", "Windows-da uğursuz giriş hansı Event ID ilə qeyd olunur?", ("4624", "4625", "4688", "1102"), 1,
           "4625 – An account failed to log on. 4624 uğurlu giriş, 4688 proses yaradılması, 1102 log təmizlənməsidir."),
         Q("q2", "LogonType 10 nəyi bildirir?", ("Xidmət girişi", "Şəbəkə girişi", "RDP (RemoteInteractive) girişi", "Ekran kilidinin açılması"), 2,
           "LogonType 10 – Remote Desktop ilə giriş. İmtiyazlı serverlərə gözlənilməz RDP girişləri diqqətlə yoxlanılmalıdır."),
         Q("q3", "4732 eventində hərəkəti kim edib?", ("TargetUserName", "SubjectUserName", "MemberName", "Computer"), 1,
           "Qrup dəyişikliyi eventlərində TargetUserName qrupun adıdır; dəyişikliyi edən SubjectUserName, əlavə olunan isə MemberName-dir.")),
    ),
    Topic(
        "linux-logs", "Linux Authentication Logs", "Linux autentifikasiya logları",
        "auth.log / secure fayllarında sshd, sudo və PAM qeydlərinin oxunması.",
        (("sshd qeydləri",
          "'Failed password for root from 203.0.113.19 port 51022 ssh2' – uğursuz SSH girişi. 'Accepted publickey for deploy' – "
          "uğurlu giriş. 'Invalid user admin' – mövcud olmayan istifadəçi ilə cəhd; avtomatik skanerlərin tipik əlamətidir."),
         ("sudo və PAM",
          "sudo qeydləri kimin hansı əmri hansı istifadəçi adından icra etdiyini göstərir (USER=root ; COMMAND=...). "
          "'3 incorrect password attempts' sudo parolunun səhv yazıldığını bildirir. PAM 'authentication failure' və 'session opened' "
          "qeydləri də giriş fəaliyyətini izləməyə kömək edir."),
         ("Nəyə diqqət etməli",
          "İnternetdən gələn və uğursuz olan SSH cəhdləri çox yayılmışdır və adətən uğursuzdur. Əsas sual: eyni mənbədən uğurlu giriş "
          "(Accepted) olubmu? Olmayıbsa, mənbəni bloklamaq kifayətdir; olubsa, kompromis ehtimalı var.")),
        (("sshd", "SSH server prosesi; giriş cəhdlərini auth.log-a yazır."),
         ("sudo", "Başqa istifadəçi (adətən root) adından əmr icra etmək."),
         ("PAM", "Pluggable Authentication Modules – Linux autentifikasiya çərçivəsi."),
         ("auth.log", "Debian/Ubuntu-da autentifikasiya logu (RHEL-də /var/log/secure).")),
        (("CDS-DR-010", "SSH Brute Force Against Linux Host qaydası.", "/detection-rules/CDS-DR-010"),
         ("Log Explorer", "linux_auth kateqoriyası üzrə filtr.", "/logs")),
        (Q("q1", "'Invalid user admin from 203.0.113.19' qeydi nəyi göstərir?",
           ("Uğurlu giriş", "Mövcud olmayan istifadəçi adı ilə giriş cəhdi", "sudo əmri", "Sessiyanın bağlanması"), 1,
           "Invalid user – sistemdə belə istifadəçi yoxdur; avtomatik skanerlər tez-tez standart adları sınayır."),
         Q("q2", "SSH brute force alertində ən vacib yoxlama hansıdır?",
           ("Mənbə ölkəsinin bayrağı", "Eyni mənbədən uğurlu giriş (Accepted) olub-olmadığı", "Port nömrəsinin cüt olub-olmadığı", "Log faylının ölçüsü"), 1,
           "Uğurlu giriş yoxdursa hücum uğursuz olub; varsa, hesab kompromis ola bilər və eskalasiya lazımdır."),
         Q("q3", "sudo logunda 'USER=root ; COMMAND=/usr/bin/systemctl restart nginx' nə deməkdir?",
           ("root istifadəçisi sistemə daxil olub", "İstifadəçi əmri root adından icra edib", "nginx silinib", "Parol dəyişdirilib"), 1,
           "sudo qeydi əmri icra edən istifadəçini, hədəf istifadəçini (USER) və əmri (COMMAND) göstərir.")),
    ),
    Topic(
        "alert-triage", "Alert Triage", "Alert triage",
        "Alertləri prioritetə görə sıralamaq, ilkin qiymətləndirmə və qərar vermək.",
        (("Triage nədir?",
          "Triage – hər alertə qısa müddətdə baxıb onun nə qədər təcili və ciddi olduğunu müəyyən etməkdir. Məqsəd bütün alertləri "
          "dərindən araşdırmaq deyil, düzgün ardıcıllıqla işləmək və vacibini qaçırmamaqdır."),
         ("Prioritet amilləri",
          "Platformada prioritet balı şəffafdır: severity, detection confidence, asset-in vacibliyi (məs. domain controller), kontekst "
          "(imtiyazlı hesab, xarici mənbə, əlaqəli açıq alertlər) və biznes təsiri (MITRE taktikası). Alert səhifəsində hər amilin "
          "neçə bal verdiyini görə bilərsən."),
         ("Dörd nəticə",
          "True Positive – həqiqi zərərli fəaliyyət. False Positive – qayda səhvən işləyib, zərərli fəaliyyət yoxdur. Benign Positive – "
          "qayda düzgün işləyib, amma fəaliyyət icazəlidir. Inconclusive – mövcud sübutla qərar vermək mümkün deyil.")),
        (("Triage", "Alertlərin təciliyyət və ciddiliyə görə ilkin qiymətləndirilməsi."),
         ("True Positive", "Həqiqi zərərli fəaliyyət."),
         ("Benign Positive", "Qayda düzgün işləyib, amma fəaliyyət icazəlidir."),
         ("Priority", "Alertin nə qədər tez işlənməli olduğu (P1–P4).")),
        (("Alert Queue", "Prioritet, SLA və 'needs attention' göstəriciləri.", "/alerts"),
         ("SCN-09", "Serverlərdə PowerShell alerti: kontekstə əsasən təsnif et.", "/learning/scenarios/SCN-09")),
        (Q("q1", "Qayda düzgün işləyib, amma fəaliyyət təsdiqlənmiş dəyişiklik çərçivəsindədir. Bu hansı nəticədir?",
           ("True Positive", "False Positive", "Benign Positive", "Inconclusive"), 2,
           "Benign Positive – davranış qaydanın təsvirinə uyğundur, amma icazəlidir (məs. change ticket var)."),
         Q("q2", "Hansı amil alertin prioritetini artırır?",
           ("Alertin adının uzunluğu", "Kritik asset-in (məs. domain controller) iştirakı", "Alertin gecə yaranması", "Analitikin növbəsinin bitməsi"), 1,
           "Asset-in vacibliyi prioritet hesablamasının əsas amillərindəndir."),
         Q("q3", "Inconclusive nəticəsi nə vaxt seçilməlidir?",
           ("Araşdırmaya vaxt olmayanda", "Mövcud sübut qərar üçün kifayət etmədikdə; səbəb və növbəti addımlar qeyd olunmaqla",
            "Həmişə, təhlükəsizlik üçün", "Heç vaxt"), 1,
           "Inconclusive vaxta qənaət üçün deyil; sübut çatışmadıqda, nəyin çatışmadığını yazmaqla seçilir.")),
    ),
    Topic(
        "incident-response", "Incident Response", "Incident Response",
        "Hadisəyə cavab prosesi: hazırlıq, aşkarlama, containment, aradan qaldırma, bərpa və nəticələr.",
        (("NIST mərhələləri",
          "1) Preparation – hazırlıq; 2) Detection & Analysis – aşkarlama və təhlil; 3) Containment, Eradication & Recovery – yayılmanın "
          "qarşısını almaq, təhlükəni aradan qaldırmaq və bərpa; 4) Post-Incident Activity – nəticələrdən dərs çıxarmaq."),
         ("Tier 1-in rolu",
          "Junior analitik ilkin aşkarlama və təhlili edir, sübut toplayır və eskalasiya qərarını əsaslandırır. Containment (məs. hostun "
          "izolyasiyası, hesabın bloklanması) adətən Tier 2 tərəfindən təsdiqlənir. Platformada containment addımlarını yalnız "
          "incidents:manage icazəsi olan shift lead qeyd edə bilər."),
         ("Eskalasiya meyarları",
          "Kompromis olunmuş hesab, zərərli proqramın icrası, məlumat sızması, imtiyazlı hesabdan sui-istifadə – bunlar adətən "
          "eskalasiya tələb edir. Uğursuz skan cəhdi isə adətən tələb etmir. Lazımsız eskalasiya da xətadır: IR komandasının vaxtını alır.")),
        (("Containment", "Hadisənin yayılmasının qarşısını almaq (izolyasiya, bloklama)."),
         ("Eradication", "Təhlükənin mənbəyinin aradan qaldırılması."),
         ("Recovery", "Sistemlərin normal işə qaytarılması."),
         ("Lessons learned", "Hadisədən sonra prosesin təkmilləşdirilməsi.")),
        (("Incidents", "Eskalasiya olunmuş investigation-lardan yaranan incident-lər.", "/incidents"),
         ("SCN-07", "Veb serverə qeyri-adi sorğular: mütənasib cavabı müəyyən et.", "/learning/scenarios/SCN-07")),
        (Q("q1", "Hostun şəbəkədən izolyasiyası hansı mərhələyə aiddir?", ("Preparation", "Containment", "Post-Incident Activity", "Detection"), 1,
           "Containment – təhlükənin yayılmasını dayandırmaq üçün görülən tədbirlər."),
         Q("q2", "Uğursuz qalmış veb skan cəhdi (bütün sorğular 404/403) adətən nə tələb edir?",
           ("Təcili eskalasiya", "Mənbəni bloklamaq və qeyd etmək; eskalasiya tələb olunmur", "Serverin söndürülməsi", "Bütün parolların sıfırlanması"), 1,
           "Hücum cəhdi real olsa da uğursuz olub; mütənasib cavab bloklama və sənədləşdirmədir."),
         Q("q3", "Lazımsız eskalasiya niyə problemdir?",
           ("Problem deyil", "IR komandasının məhdud vaxtını alır və həqiqi hadisələri gecikdirə bilər", "Alertləri silir", "SLA-nı ləğv edir"), 1,
           "Eskalasiya qərarı da qiymətləndirilir: həm buraxılmış, həm də lazımsız eskalasiya xətadır.")),
    ),
    Topic(
        "mitre-attack", "MITRE ATT&CK", "MITRE ATT&CK",
        "Hücumçu davranışlarının taktika və texnika üzrə təsnifatı – müdafiə məqsədli istinad.",
        (("Taktika və texnika",
          "Tactic – hücumçunun məqsədi (məs. Credential Access – kredensial əldə etmək). Technique – bu məqsədə necə çatdığı (məs. "
          "T1110 Brute Force). Sub-technique daha konkret variantdır (T1110.003 Password Spraying)."),
         ("SOC-da istifadəsi",
          "ATT&CK alertləri təsnif etmək, qaydaların hansı davranışları əhatə etdiyini görmək və araşdırmada nəyə baxmaq lazım "
          "olduğunu müəyyən etmək üçün istifadə olunur. Platformada hər qayda və alert ATT&CK texnikalarına bağlıdır; investigation "
          "workspace-də MITRE panelində müşahidə etdiyin texnikaları seçirsən."),
         ("Müdafiə yönümü",
          "Bu platforma ATT&CK-dan yalnız təsnifat və araşdırma istinadı kimi istifadə edir: hər texnika üçün log-da necə görünməsi və "
          "necə araşdırılması göstərilir. Hücumun necə həyata keçirilməsinə dair təlimat verilmir.")),
        (("Tactic", "Hücumçunun məqsədi (niyə)."),
         ("Technique", "Məqsədə çatma üsulu (necə); T-nömrəsi ilə işarələnir."),
         ("Sub-technique", "Texnikanın konkret variantı (məs. T1059.001 PowerShell)."),
         ("Coverage", "Qaydaların hansı texnikaları aşkar edə bildiyi.")),
        (("MITRE ATT&CK", "Texnikalar, əlaqəli qaydalar və alertlər.", "/mitre"),
         ("SCN-03", "PowerShell alertini araşdır və ATT&CK texnikası ilə təsnif et.", "/learning/scenarios/SCN-03")),
        (Q("q1", "Credential Access nədir?", ("Technique", "Tactic", "Event ID", "Log mənbəyi"), 1,
           "Credential Access taktikadır (TA0006) – hücumçunun məqsədi. Brute Force (T1110) isə texnikadır."),
         Q("q2", "T1110.003 nəyi bildirir?", ("PowerShell", "Password Spraying", "Scheduled Task", "Data exfiltration"), 1,
           "T1110 Brute Force texnikasının .003 sub-texnikası Password Spraying-dir."),
         Q("q3", "SOC-da MITRE ATT&CK nə üçün istifadə olunur?",
           ("Hücum alətləri yaratmaq üçün", "Alertləri təsnif etmək, qayda əhatəsini görmək və araşdırmanı istiqamətləndirmək üçün",
            "Parolları yoxlamaq üçün", "Logları silmək üçün"), 1,
           "ATT&CK müdafiəçilər üçün ümumi dildir: təsnifat, əhatə və araşdırma istinadı.")),
    ),
    Topic(
        "detection-engineering", "Detection Engineering", "Detection Engineering",
        "Detection qaydalarının yazılması, test edilməsi və tənzimlənməsi (tuning).",
        (("Qaydanın quruluşu",
          "Bu platformada qaydalar Sigma-ya bənzər formatdadır: logsource (hansı loglar), detection (selection – hansı sahə hansı dəyərə "
          "uyğun olmalıdır), condition (məntiq və aggregation, məs. 'count() by TargetUserName >= 5') və timeframe (vaxt pəncərəsi)."),
         ("Threshold və timeframe",
          "Həddi aşağı salmaq daha çox hücumu tutur (recall artır), amma daha çox səhv alert yaradır (precision azalır). Həddi qaldırmaq "
          "isə əksinə. Tuning – bu balansı real məlumat üzərində tapmaqdır."),
         ("Test",
          "Qaydanı istehsala buraxmadan əvvəl etiketlənmiş məlumat üzərində sınamaq lazımdır. Detection Rule Testing Lab bunu edir: "
          "sintetik datasetdə hansı eventlərin TP, FP, FN, TN olduğunu və precision/recall-u göstərir. Tuning parametrləri yalnız test "
          "üçündür; saxlanmış qayda dəyişmir.")),
        (("Selection", "Eventin uyğun gəlməli olduğu sahə-dəyər şərtləri."),
         ("Aggregation", "Eventlərin sayılması və qruplaşdırılması (count, distinct count, sum)."),
         ("Threshold", "Alertin yaranması üçün lazım olan minimum dəyər."),
         ("Tuning", "Qaydanın FP-ni azaltmaq və ya əhatəsini artırmaq üçün tənzimlənməsi.")),
        (("Detection Rule Testing Lab", "Qaydanı etiketlənmiş datasetdə sınamaq.", "/detection-rules/lab"),
         ("Detection Rules", "Bütün qaydalar, onların məntiqi və FP qeydləri.", "/detection-rules")),
        (Q("q1", "Brute force qaydasında həddi 5-dən 20-yə qaldırsaq, nə baş verə bilər?",
           ("Recall artar", "Daha az FP, amma qısa hücumlar qaçırıla bilər (recall azalar)", "Heç nə dəyişməz", "Qayda söndürülər"), 1,
           "Yüksək hədd səs-küyü azaldır, amma daha az cəhd edən hücumları aşkar etmir."),
         Q("q2", "'count(TargetUserName) by IpAddress >= 5' nəyi sayır?",
           ("Bir hesaba edilən cəhdləri", "Bir IP-dən cəhd edilən fərqli hesabların sayını", "Uğurlu girişləri", "Bütün eventləri"), 1,
           "Bu, distinct count-dur: bir mənbədən neçə fərqli hesabın hədəfə alındığı – password spraying əlaməti."),
         Q("q3", "Qaydanı istehsala buraxmadan əvvəl nə etmək lazımdır?",
           ("Heç nə", "Etiketlənmiş məlumat üzərində sınayıb precision və recall-u qiymətləndirmək", "Bütün alertləri bağlamaq", "Qaydanı gizlətmək"), 1,
           "Test olunmamış qayda ya çox səs-küy yaradır, ya da hücumları qaçırır.")),
    ),
    Topic(
        "false-positives", "False Positives and False Negatives", "False Positive və False Negative",
        "Confusion matrix, precision və recall – qaydanın keyfiyyətini ölçmək.",
        (("Confusion matrix",
          "TP – qayda zərərli fəaliyyətdə işləyib. FP – qayda zərərsiz fəaliyyətdə işləyib. FN – zərərli fəaliyyət olub, qayda işləməyib. "
          "TN – zərərsiz fəaliyyət, qayda işləməyib. FN ən təhlükəlisidir: görmədiyin hücumu araşdıra bilməzsən."),
         ("Precision və recall",
          "Precision = TP / (TP + FP): qaydanın alertlərinin neçə faizi həqiqidir. Recall = TP / (TP + FN): həqiqi fəaliyyətin neçə "
          "faizini tutur. Çox FP alert yorğunluğuna (alert fatigue) səbəb olur; aşağı recall isə hücumların qaçırılmasıdır."),
         ("Platformadan nümunə",
          "Testing Lab-da CDS-DR-001 qaydasını sına: brute force hücumunu tutur, amma köhnə parolla təkrar cəhd edən xidmət hesabı "
          "da eyni qaydanı işə sala bilər – bu, FP-dir. CDS-DR-008-də isə planlı backup ötürülməsi FP yaradır.")),
        (("False Positive", "Zərərli fəaliyyət olmadan yaranan alert."),
         ("False Negative", "Aşkar edilməyən zərərli fəaliyyət."),
         ("Precision", "Alertlərin həqiqi olan hissəsi."),
         ("Recall", "Həqiqi fəaliyyətin aşkar edilən hissəsi."),
         ("Alert fatigue", "Çox sayda səhv alert səbəbindən diqqətin azalması.")),
        (("Detection Rule Testing Lab", "TP/FP/FN/TN, precision və recall.", "/detection-rules/lab"),
         ("SCN-10", "Xidmət hesabının bloklanması: səbəbi tap və təsnif et.", "/learning/scenarios/SCN-10")),
        (Q("q1", "Qayda 8 TP və 2 FP verib. Precision neçədir?", ("20%", "80%", "100%", "Hesablamaq olmaz"), 1,
           "Precision = 8 / (8 + 2) = 0.8 = 80%."),
         Q("q2", "Hansı nəticə ən təhlükəlidir?", ("True Negative", "False Positive", "False Negative", "True Positive"), 2,
           "False Negative – hücum baş verib, amma alert yoxdur; SOC onu görmür."),
         Q("q3", "Çox sayda FP-nin əsas riski nədir?",
           ("Disk dolur", "Alert fatigue: analitiklər həqiqi alertləri gözdən qaçıra bilər", "Recall 0 olur", "Loglar silinir"), 1,
           "Səs-küy analitikin diqqətini azaldır və həqiqi hadisələrin gecikməsinə səbəb olur.")),
    ),
    Topic(
        "evidence-handling", "Evidence Handling", "Sübutların idarə edilməsi",
        "Sübut toplamaq, chain of custody və sübutun bütövlüyü.",
        (("Nə sübutdur?",
          "Sübut nəticəni dəstəkləyən konkret qeyddir: log eventi, threat intelligence nəticəsi, asset və ya identity qeydi, analitik "
          "müşahidəsi. Hər sübut üçün 'bu nəyi göstərir?' sualına cavab yaz – sübut özü deyil, onun mənası vacibdir."),
         ("Chain of custody",
          "Chain of custody – sübutu kimin, nə vaxt topladığı, yoxladığı və ya geri götürdüyünün dəyişməz qeydidir. Platformada hər "
          "sübutun SHA-256 hash-ı var; 'Verify' düyməsi sübutun toplandığı andan dəyişmədiyini yoxlayır. Sübut silinmir – səbəb "
          "göstərilməklə geri götürülür (retract) və tarixçədə qalır."),
         ("Keyfiyyət, kəmiyyət deyil",
          "Hər şeyi toplamaq yaxşı araşdırma deyil. Mentor qiymətləndirməsi əlaqəsiz sübutları mənfi qiymətləndirir. Alertin özündən "
          "kənara çıxıb (pivot) həlledici eventləri tapmaq isə müsbət qiymətləndirilir.")),
        (("Chain of custody", "Sübutun toplanması və istifadəsinin ardıcıl, dəyişməz qeydi."),
         ("Integrity", "Sübutun dəyişdirilmədiyinin təminatı (hash ilə)."),
         ("SHA-256", "Məlumatın unikal barmaq izi; ən kiçik dəyişiklik hash-ı tam dəyişir."),
         ("Retraction", "Sübutun səbəb göstərilməklə istifadədən çıxarılması.")),
        (("Investigations", "Evidence paneli: toplama, yoxlama, geri götürmə.", "/investigations"),
         ("Case Management", "Sübutların case-ə bağlanması.", "/cases")),
        (Q("q1", "Chain of custody nəyi təmin edir?",
           ("Sübutun sürətlə silinməsini", "Sübutu kimin, nə vaxt topladığının və istifadə etdiyinin dəyişməz qeydini", "Logların sıxışdırılmasını", "Alertlərin avtomatik bağlanmasını"), 1,
           "Chain of custody sübutun etibarlılığını və izlənilə bilənliyini təmin edir."),
         Q("q2", "Səhv toplanmış sübutla nə etmək lazımdır?",
           ("Silmək", "Səbəb göstərərək geri götürmək (retract); qeyd tarixçədə qalır", "Gizlətmək", "Başqa investigation-a köçürmək"), 1,
           "Sübut silinmir; geri götürülür və səbəb qeyd olunur ki, tarixçə tam qalsın."),
         Q("q3", "Sübutun hash-ı nə üçün saxlanılır?",
           ("Ölçüsünü azaltmaq üçün", "Sonradan dəyişdirilmədiyini yoxlamaq üçün", "Şifrələmək üçün", "Axtarışı sürətləndirmək üçün"), 1,
           "Hash bütövlük yoxlamasıdır: eyni məzmun həmişə eyni hash verir.")),
    ),
    Topic(
        "reporting", "SOC Reporting", "SOC hesabatları",
        "Peşəkar araşdırma hesabatının strukturu və yazı qaydaları.",
        (("Hesabatın bölmələri",
          "Executive summary (rəhbərlik üçün qısa nəticə), incident overview, detection details, timeline, evidence, analysis, MITRE "
          "mapping, impact, verdict və recommended actions. Platformadakı SOC Reports redaktoru bu bölmələri case-in faktları ilə "
          "doldurmağa kömək edir və keyfiyyət balını hesablayır."),
         ("Yazı qaydaları",
          "Faktları fərziyyədən ayır ('müşahidə edildi' vs 'ehtimal olunur'). Hər iddiaya sübut ID-si ilə istinad et (EVD-…, EVT-…). "
          "Vaxtları UTC-də göstər. Executive summary-də texniki jarqondan qaç: nə oldu, təsir nədir, nə edilməlidir."),
         ("Recommended actions",
          "Tövsiyələr konkret və icra edilə bilən olmalıdır: 'j.smith hesabının parolunu sıfırla və MFA-nı aktivləşdir', 'WS-014-ü "
          "izolyasiya et'. Ümumi tövsiyələr ('təhlükəsizliyi artırın') faydasızdır.")),
        (("Executive summary", "Rəhbərlik üçün qısa, texniki olmayan nəticə."),
         ("Timeline", "Hadisələrin xronoloji ardıcıllığı (UTC)."),
         ("Impact", "Hadisənin biznesə təsiri."),
         ("Recommendation", "Konkret, icra edilə bilən növbəti addım.")),
        (("SOC Reports", "Hesabat redaktoru, keyfiyyət balı və PDF ixracı.", "/reports"),
         ("Case Management", "Hesabatın mənbəyi olan case-lər.", "/cases")),
        (Q("q1", "Executive summary kimin üçün yazılır?",
           ("Yalnız Tier 1 analitiklər üçün", "Rəhbərlik və texniki olmayan oxucular üçün", "Hücumçu üçün", "Log mənbəyi üçün"), 1,
           "Executive summary qısa olmalı və nə baş verdiyini, təsirini və tələb olunan qərarı izah etməlidir."),
         Q("q2", "Hansı tövsiyə daha yaxşıdır?",
           ("Təhlükəsizliyi artırın", "WS-014-ü şəbəkədən izolyasiya edin və j.smith-in parolunu sıfırlayın", "Daha diqqətli olun", "Hər şeyi yenidən quraşdırın"), 1,
           "Yaxşı tövsiyə konkret obyekt və hərəkət göstərir."),
         Q("q3", "Hesabatda iddianı necə əsaslandırmaq lazımdır?",
           ("Şəxsi fikirlə", "Sübut ID-sinə (EVD-/EVT-) istinadla", "Heç əsaslandırmamaq", "Ümumi statistika ilə"), 1,
           "Sübut istinadı oxucuya hər iddianı yoxlamağa imkan verir.")),
    ),
)



def _with_beginner_layer(t: Topic) -> Topic:
    extra = tuple(Question(*q) for q in learning_plain.EXTRA_QUESTIONS[t.key])
    return replace(t, questions=t.questions + extra)


TOPICS = tuple(_with_beginner_layer(t) for t in TOPICS)
BY_KEY = {t.key: t for t in TOPICS}


def public(t: Topic) -> dict:
    """Topic content without correct answers or answer explanations."""
    return {
        "key": t.key, "title": t.title, "title_az": t.title_az, "summary": t.summary,
        "sections": [{"heading": h, "body": b, "simple": p.simple, "example": p.example}
                     for (h, b), p in zip(t.sections, learning_plain.PLAIN[t.key], strict=True)],
        "terms": [{"term": a, "definition": b} for a, b in t.terms],
        "examples": [{"label": a, "description": b, "path": c} for a, b, c in t.examples],
        "questions": [{"id": q.id, "text": q.text, "options": list(q.options)} for q in t.questions],
        "written": [{"id": w.id, "text": w.text} for w in learning_plain.WRITTEN[t.key]],
    }


def written_question(t: Topic, qid: str) -> learning_plain.Written | None:
    return next((w for w in learning_plain.WRITTEN[t.key] if w.id == qid), None)


def grade(t: Topic, answers: dict[str, int]) -> dict:
    results, correct = [], 0
    for q in t.questions:
        chosen = answers.get(q.id)
        ok = chosen == q.correct
        correct += ok
        results.append({"id": q.id, "chosen": chosen, "correct_option": q.correct, "is_correct": ok, "explanation": q.explanation})
    total = len(t.questions)
    return {"correct": correct, "total": total, "passed": correct / total >= PASS_RATIO, "results": results}


# Topic -> scenarios where the topic is practised on real (synthetic) alerts. Every key is checked by tests.
PRACTICE: dict[str, tuple[str, ...]] = {
    "soc-fundamentals": ("SCN-01", "SCN-07"),
    "siem": ("SCN-12", "SCN-02"),
    "log-analysis": ("SCN-01", "SCN-03"),
    "windows-logs": ("SCN-11", "SCN-06", "SCN-10"),
    "linux-logs": ("SCN-01", "SCN-02"),
    "alert-triage": ("SCN-09", "SCN-10"),
    "incident-response": ("SCN-05", "SCN-12"),
    "mitre-attack": ("SCN-03", "SCN-04"),
    "detection-engineering": ("SCN-09", "SCN-02"),
    "false-positives": ("SCN-09", "SCN-10"),
    "evidence-handling": ("SCN-04", "SCN-08"),
    "reporting": ("SCN-06", "SCN-12"),
}


def glossary() -> list[dict]:
    """Every key term from every topic, merged by term, with the topics it appears in."""
    merged: dict[str, dict] = {}
    for t in TOPICS:
        for term, definition in t.terms:
            e = merged.setdefault(term.lower(), {"term": term, "definitions": [], "topics": []})
            if definition not in e["definitions"]:
                e["definitions"].append(definition)
            e["topics"].append({"key": t.key, "title": t.title})
    return sorted(merged.values(), key=lambda e: e["term"].lower())

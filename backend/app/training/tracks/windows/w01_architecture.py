"""Windows Event Logs, module 1: Windows Logging Architecture (pilot module of the track)."""
from __future__ import annotations

from app.training.tracks.build import L, Q, S, T, X
from app.training.tracks.engine import Soc, TrackModule
from app.training.tracks.windows.hostdata import WS_FIN_07

# ---------------------------------------------------------------- 1. Why Windows logs matter

WHY = L(
    "why-logs", "Windows logları SOC üçün niyə vacibdir",
    "Windows kompüteri vacib hadisələri event (hadisə) kimi qeyd edir. SOC analitiki üçün bu qeydlər sübutdur: kim, nə, nə vaxt, harada və necə etdi.",
    [
        S("Event və log nədir?",
          "Event (hadisə) Windows-un və ya proqramın qeyd etdiyi bir faktdır: istifadəçi daxil oldu, proses başladı, servis dayandı, proqram çökdü. "
          "Log isə bu hadisələrin ardıcıl siyahısıdır. Windows-da log-lar kanallara (channel) bölünür: Security, System, Application və yüzlərlə xüsusi kanal.\n"
          "Hər event-in standart sahələri var: vaxt, kompüter adı, Event ID, mənbə (provider), səviyyə. Hadisəyə aid xüsusi məlumat isə ayrıca saxlanır: istifadəçi adı, IP ünvanı, proses yolu və s. "
          "Bu sahələri 4-cü mövzuda ətraflı öyrənəcəyik.",
          "Log kompüterin gündəliyidir: hər səhifədə \"saat neçədə, kim, nə etdi\" yazılıb.",
          "Binanın giriş qapısındakı jurnal: hər gələn adını, saatını və hansı otağa getdiyini yazır. Nəsə itəndə ilk baxılan yer həmin jurnaldır.",
          note="SOC-da \"log\" və \"event\" sözləri tez-tez bir-birinin yerinə işlənir. Dəqiq desək: event bir qeyddir, log isə qeydlər toplusu (fayl və ya kanal).", kind="tip"),
        S("SOC Windows loglarından hansı suallara cavab tapır?",
          "Araşdırma həmişə suallarla başlayır. Windows log-ları bu sualların çoxuna cavab verir, amma hər sual üçün baxılacaq yer fərqlidir. "
          "Aşağıdakı cədvəl bu trekin xəritəsidir: hər sətir sonrakı modullardan birinin mövzusudur.",
          "Hər sualın öz \"qovluğu\" var. Hansı sualın harada olduğunu bilmək araşdırmanı saatlarla qısaldır.",
          "Mühasibatlıqda pul itəndə əvvəlcə bank çıxarışına, sonra kassa jurnalına, sonra müqavilələrə baxırlar. Hər sənəd sualın bir hissəsinə cavab verir.",
          table=[["Sual", "Harada baxılır (kanal → Event ID)", "Modul"],
                 ["Kim daxil oldu, kim ala bilmədi?", "Security → 4624, 4625, 4634", "W2"],
                 ["Hesab yaradıldı, qrupa əlavə olundu?", "Security → 4720, 4728, 4732, 4740", "W3"],
                 ["Kerberos/NTLM ilə nə baş verdi?", "Security (DC) → 4768, 4769, 4776", "W4"],
                 ["Hansı proqram işə düşdü və kim başlatdı?", "Security → 4688; Sysmon → 1", "W5, W7"],
                 ["PowerShell nə icra etdi?", "PowerShell/Operational → 4103, 4104", "W6"],
                 ["Şəbəkə bağlantısı, fayl, registry dəyişikliyi?", "Sysmon → 3, 11, 13, 22", "W7"],
                 ["Servis və ya scheduled task quraşdırıldı?", "System → 7045; Security → 4698", "W8"],
                 ["Log silindi, audit siyasəti dəyişdi?", "Security → 1102, 4719; System → 104", "W9"],
                 ["Kompüter nə vaxt yenidən başladı?", "System → 1074, 6005, 6006, 6008", "W1"]]),
        S("Log sübut kimi: güclü və zəif tərəfləri",
          "Güclü tərəflər:\n"
          "• Avtomatik yazılır, istifadəçinin yaddaşından asılı deyil.\n"
          "• Dəqiq vaxtı (millisaniyəyə qədər) və kompüter adını göstərir.\n"
          "• Müxtəlif mənbələri vaxta görə birləşdirib hadisənin ardıcıllığını qurmaq olur.\n"
          "Zəif tərəflər:\n"
          "• Yalnız konfiqurasiya olunan şey yazılır. Audit siyasəti söndürülübsə, hadisə baş versə də log-da görünməyəcək.\n"
          "• Log faylının ölçüsü məhduddur: dolanda köhnə hadisələrin üzərinə yazılır.\n"
          "• Admin hüququ olan hücumçu log-u silə bilər (bunun özü də iz qoyur: 1102, 104).\n"
          "• Vaxt zonası və saat fərqi səhv nəticəyə apara bilər.",
          "Log güclü şahiddir, amma yalnız gördüyünü danışır və hər şeyi görmür.",
          "Təhlükəsizlik kamerası yalnız çəkdiyi bucağı göstərir. Kamera başqa tərəfə baxırdısa, görüntünün olmaması \"heç nə olmayıb\" demək deyil.",
          note="Qızıl qayda: log-da olmayan hadisə baş verməyib demək deyil. Əvvəlcə yoxlayın: bu hadisə ümumiyyətlə yazılmalı idimi (audit siyasəti, kanal açıqdırmı, log üzərinə yazılıbmı)?", kind="soc"),
        S("CDS Lab Corp: bu trekin şirkəti",
          "Bu trekdə bütün laboratoriyalar bir sintetik şirkətin, CDS Lab Corp-un məlumatları ilə qurulub. Şirkət Bakıdadır (UTC+04:00), domeni CDSLAB-dır. "
          "Əsas kompüter: WS-FIN-07, Maliyyə şöbəsindən Aynur Karimovanın (a.karimova) iş stansiyası, Windows 11 23H2.\n"
          "Hər modulda bu kompüterin və şirkətin başqa sistemlərinin log-larına baxacaqsınız. Hər modul hadisəyə başqa tərəfdən baxır, sonunda Capstone-da bütün şəkli birləşdirəcəksiniz.\n"
          "Bütün məlumatlar uydurmadır: IP ünvanları sənədləşmə üçün ayrılmış diapazonlardandır (10.20.x.x daxili, 198.51.100.x və 203.0.113.x xarici), domenlər .example ilə bitir və heç bir real sistemlə əlaqəli deyil.",
          "Bütün tapşırıqlar eyni \"şirkətin\" eyni gününü fərqli tərəflərdən göstərir.",
          table=[["Ad", "Rol", "IP"],
                 ["WS-FIN-07", "Maliyyə iş stansiyası (a.karimova)", "10.20.30.47"],
                 ["DC-01", "Domain controller, DNS, vaxt mənbəyi", "10.20.10.10"],
                 ["WS-IT-02", "IT admin stansiyası (t.mammadov)", "10.20.30.62"],
                 ["proxy-01", "Web proxy", "10.20.10.30"]]),
    ],
    [
        Q("q1", "SOC analitiki üçün Windows log-unun əsas dəyəri nədir?",
          ["Kompüterin sürətini artırır", "Hadisənin kim, nə, nə vaxt və harada baş verdiyini göstərən sübutdur",
           "Virusları avtomatik silir", "İstifadəçi parollarını saxlayır"], 1,
          "Log sübutdur: araşdırmanın suallarına (kim, nə, nə vaxt, harada, necə) cavab verir. Log heç nəyi bloklamır və silmir."),
        Q("q2", "Analitik WS-FIN-07-də 4688 (proses yaradılması) hadisələrini axtarır, amma heç birini tapmır. Ən düzgün ilk addım hansıdır?",
          ["Heç bir proses işə düşməyib deyə nəticə çıxarmaq",
           "Process Creation auditinin bu kompüterdə açıq olub-olmadığını və log-un üzərinə yazılıb-yazılmadığını yoxlamaq",
           "Kompüteri dərhal yenidən başlatmaq", "Bütün Security log-unu silib yenidən yığmaq"], 1,
          "Log-da olmayan hadisə baş verməyib demək deyil. Əvvəlcə yoxlanılır: audit siyasəti bu hadisəni yazırmı və log-un ölçüsü kifayət edirmi?"),
        Q("q3", "\"Kompüter nə vaxt yenidən başladı?\" sualına cavab üçün hansı kanala baxmaq lazımdır?",
          ["Application", "System (1074, 6005, 6006)", "Microsoft-Windows-PowerShell/Operational", "Forwarded Events"], 1,
          "Yenidən başlatma System kanalındadır: 1074 kimin və niyə başlatdığını, 6006 log servisinin dayanmasını, 6005 isə yenidən işə düşməsini göstərir."),
    ],
)

# ---------------------------------------------------------------- 2. Event Log service and EVTX files

EVTX = L(
    "evtx", "Event Log servisi və EVTX faylları",
    "Hadisələri \"Windows Event Log\" servisi qəbul edib .evtx fayllarına yazır. Hər log-un maksimum ölçüsü və dolanda nə edəcəyini bildirən saxlama rejimi var.",
    [
        S("Hadisə hardan gəlir, hara yazılır?",
          "Hadisəni yaradan komponentə provider deyilir: Security auditi üçün LSASS (Microsoft-Windows-Security-Auditing), servislər üçün Service Control Manager, Sysmon, PowerShell və s. "
          "Provider hadisəni ETW (Event Tracing for Windows) mexanizmi ilə göndərir. \"Windows Event Log\" servisi (servis adı EventLog, svchost.exe daxilində işləyir) onu qəbul edir və uyğun kanalın faylına yazır.\n"
          "Zəncir belədir: provider → kanal → .evtx faylı → (istəyə görə) agent və ya WEF ilə SIEM-ə.\n"
          "EventLog servisi dayananda yeni hadisələr yazılmır. Buna görə servisin dayanması (Security 1100, System 6006) və başlaması (System 6005) özü də vacib hadisədir.",
          "Provider hadisəni \"danışır\", EventLog servisi \"katib\" kimi onu düzgün dəftərə (kanala) yazır.",
          "Ofisdə hər şöbə öz məktubunu katibə verir, katib də onu şöbənin qovluğuna tikir. Katib işdə deyilsə, məktublar heç yerə yazılmır.",
          code="Provider (məs. Microsoft-Windows-Security-Auditing)\n   │  ETW\n   ▼\nWindows Event Log servisi (EventLog)\n   │\n   ▼\nKanal: Security  →  %SystemRoot%\\System32\\winevt\\Logs\\Security.evtx\n   │  (agent / Windows Event Forwarding)\n   ▼\nSIEM"),
        S("EVTX faylları harada saxlanır?",
          "Windows Vista-dan bəri log-lar EVTX formatındadır (köhnə .evt formatı tarixdə qalıb). Fayllar bu qovluqdadır: %SystemRoot%\\System32\\winevt\\Logs.\n"
          "Kanal adındakı \"/\" fayl adında \"%4\" ilə əvəzlənir: Microsoft-Windows-Sysmon/Operational kanalı Microsoft-Windows-Sysmon%4Operational.evtx faylıdır.\n"
          "EVTX ikili (binary) formatdır: Notepad-də açılmır. Onu Event Viewer (Open Saved Log), Get-WinEvent -Path və ya wevtutil ilə oxuyursunuz. "
          "İşləyən sistemdə fayl EventLog servisi tərəfindən kilidlənib; araşdırma üçün surəti wevtutil epl əmri ilə ixrac olunur.",
          "Hər kanal ayrıca bir fayldır, hamısı bir qovluqda durur.",
          "Kitabxanada hər mövzunun öz rəfi var, amma bütün rəflər eyni otaqdadır.",
          table=[["Kanal", "Fayl"],
                 ["Security", "Security.evtx"],
                 ["System", "System.evtx"],
                 ["Application", "Application.evtx"],
                 ["Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell%4Operational.evtx"],
                 ["Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon%4Operational.evtx"]],
          code="REM Admin CMD: qovluğa baxmaq\ndir %SystemRoot%\\System32\\winevt\\Logs\n\nREM Security log-un surətini ixrac etmək (araşdırma üçün)\nwevtutil epl Security C:\\IR\\WS-FIN-07_Security.evtx",
          note="Canlı sistemdə .evtx faylını sadə \"copy\" ilə köçürmək çox vaxt alınmır (fayl kilidlidir). wevtutil epl və ya Get-WinEvent ilə ixrac edin və surətin hash-ini qeyd edin.", kind="soc"),
        S("Log ölçüsü və saxlama rejimləri (retention)",
          "Hər log-un \"Maximum log size\" dəyəri var. Müasir Windows-da Application, System və Security üçün standart 20 480 KB-dır (20 MB). "
          "Log dolanda nə baş verəcəyini saxlama rejimi müəyyən edir:\n"
          "• Overwrite events as needed (oldest events first): standart rejim. Ən köhnə hadisələr silinir, yeniləri yazılır.\n"
          "• Archive the log when full, do not overwrite events: dolan fayl arxivə köçürülür (Archive-Security-....evtx), yeni fayl başlayır. Disk dolmasına diqqət edilməlidir.\n"
          "• Do not overwrite events (Clear logs manually): log dolanda yeni hadisələr yazılmır. Security log-u dolanda Windows 1104 (\"The security log is now full\") yazır.\n"
          "Praktik nəticə: 20 MB Security log-u aktiv iş stansiyasında bir neçə gün, yüklü serverdə isə cəmi bir neçə saat hadisə saxlaya bilər.",
          "Log faylı ölçüsü məhdud dəftərdir. Dəftər dolanda ya köhnə səhifələri silirsən, ya yeni dəftər açırsan, ya da yazmağı dayandırırsan.",
          "Videomüşahidə qeydiyyatçısının diski 7 günə çatır. 8-ci gün ən köhnə görüntü silinir. Oğurluq 10 gün əvvəl olubsa, görüntü artıq yoxdur.",
          table=[["Event Viewer seçimi", "wevtutil gl çıxışı", "Log dolanda"],
                 ["Overwrite events as needed", "retention: false, autoBackup: false", "Ən köhnə hadisələr silinir"],
                 ["Archive the log when full", "retention: true, autoBackup: true", "Fayl arxivlənir, yenisi başlayır"],
                 ["Do not overwrite events", "retention: true, autoBackup: false", "Yeni hadisələr yazılmır (Security: 1104)"]],
          note="Araşdırmada hər log üçün \"ən köhnə hadisə nə vaxtdır?\" sualını verin. Bu tarixdən əvvəlki fəaliyyəti yerli log-da tapa bilməzsiniz: SIEM-ə göndərilmiş surətə baxmaq lazımdır.", kind="warn"),
    ],
    [
        Q("q1", "Microsoft-Windows-PowerShell/Operational kanalının faylının adı nədir?",
          ["PowerShell.evt", "Microsoft-Windows-PowerShell%4Operational.evtx", "Microsoft-Windows-PowerShell/Operational.log", "PowerShell_Operational.txt"], 1,
          "Kanal adındakı \"/\" fayl adında \"%4\" olur və fayl .evtx uzantılıdır."),
        Q("q2", "Security log-un saxlama rejimi \"Overwrite events as needed\"-dir və log doludur. Bu nə deməkdir?",
          ["Yeni hadisələr yazılmır", "Ən köhnə hadisələr silinir və yeniləri yazılır", "Kompüter dayanır", "Log avtomatik SIEM-ə göndərilir"], 1,
          "Standart rejimdə ən köhnə hadisələr yenilərinə yer açmaq üçün silinir. Buna görə log-un saxladığı tarix aralığı məhduddur."),
        Q("q3", "wevtutil gl Security çıxışında \"retention: true\" və \"autoBackup: false\" görünür. Hansı rejimdir?",
          ["Overwrite events as needed", "Archive the log when full", "Do not overwrite events (Clear logs manually)", "Log söndürülüb"], 2,
          "retention true + autoBackup false = \"Do not overwrite events\". Log dolanda yeni hadisələr itir; Security üçün 1104 yazılır.",
          context="name: Security\nenabled: true\nlogging:\n  logFileName: %SystemRoot%\\System32\\Winevt\\Logs\\Security.evtx\n  retention: true\n  autoBackup: false\n  maxSize: 20971520"),
        Q("q4", "Canlı sistemdən Security log-unun surətini araşdırma üçün almağın düzgün yolu hansıdır?",
          ["Security.evtx faylını Notepad-də açıb mətnini kopyalamaq", "wevtutil epl Security C:\\IR\\Security.evtx",
           "Log-u Clear edib sonra yenidən yığmaq", "Kompüteri söndürüb faylı silmək"], 1,
          "wevtutil epl (export-log) faylı kilidə baxmadan ixrac edir. Clear etmək sübutu məhv edir."),
    ],
)

# ---------------------------------------------------------------- 3. Channels

CHANNELS = L(
    "channels", "Log kanalları: Windows Logs və Applications and Services Logs",
    "Event Viewer-də iki böyük qrup var: Windows Logs (Application, Security, Setup, System, Forwarded Events) və Applications and Services Logs (hər komponentin öz kanalı). Bəzi vacib kanallar standart olaraq söndürülüb.",
    [
        S("Windows Logs: beş əsas kanal",
          "Event Viewer-in sol panelində \"Windows Logs\" qovluğunda beş kanal var. Hər birinin öz məqsədi və öz giriş hüquqları var.",
          "Windows Logs kompüterin \"əsas jurnallarıdır\": təhlükəsizlik, sistem və proqramlar.",
          "Xəstəxanada qəbul jurnalı, əməliyyat jurnalı və dərman jurnalı ayrı saxlanılır: hər birinə ayrı adam yazır.",
          table=[["Kanal", "Nə yazılır", "Kim yaza bilir / oxuya bilir"],
                 ["Security", "Audit hadisələri: girişlər, proseslər, hesab dəyişiklikləri, siyasət dəyişiklikləri", "Yalnız Windows audit alt sistemi (LSASS) yazır; oxumaq üçün admin və ya \"Manage auditing and security log\" hüququ lazımdır"],
                 ["System", "Windows komponentləri: servislər, drayverlər, yenidən başlatma, vaxt sinxronizasiyası", "Sistem komponentləri; istifadəçilər oxuya bilir"],
                 ["Application", "Proqramlar: xətalar, çökmələr, quraşdırmalar, antivirus", "İstənilən proqram yaza bilir"],
                 ["Setup", "Windows yeniləmələri və rol/komponent quraşdırmaları", "Sistem"],
                 ["Forwarded Events", "Başqa kompüterlərdən WEF ilə toplanan hadisələr", "Yalnız kolleksiya serverində (WEC) dolu olur"]],
          note="Application kanalına istənilən proqram yaza bilir. Ona görə orada gördüyünüz mesajın mənbəyinə (Source) həmişə diqqət edin.", kind="warn"),
        S("Applications and Services Logs",
          "Bu qrupda hər komponentin öz kanalı var. Kanal adı adətən Provider/Növ formasındadır, məsələn Microsoft-Windows-PowerShell/Operational. "
          "Kanalın növləri:\n"
          "• Admin: administrator üçün nəzərdə tutulmuş, problem və həll göstərən hadisələr.\n"
          "• Operational: komponentin iş axını, araşdırma üçün ən faydalısı.\n"
          "• Analytic və Debug: çox detallı, adətən söndürülü və gizlidir (View → Show Analytic and Debug Logs).\n"
          "SOC üçün vacib kanallar aşağıdakı cədvəldədir. Onların bir neçəsi standart olaraq söndürülüb və ya ayrıca quraşdırma tələb edir.",
          "Windows Logs ümumi jurnallardırsa, bu qrup hər şöbənin öz dəftəridir.",
          table=[["Kanal", "Nə üçün vacibdir", "Standart vəziyyət"],
                 ["Microsoft-Windows-PowerShell/Operational", "4103 modul, 4104 script block (W6)", "Açıq; 4104-ün tam yazılması üçün Script Block Logging siyasəti lazımdır"],
                 ["Windows PowerShell (klassik)", "400/403 sessiya başlanğıcı/sonu, 800 pipeline", "Açıq"],
                 ["Microsoft-Windows-Sysmon/Operational", "Proses, şəbəkə, fayl, registry, DNS (W7)", "Yalnız Sysmon quraşdırılanda yaranır"],
                 ["Microsoft-Windows-TaskScheduler/Operational", "Task qeydiyyatı (106), işə düşmə (200, 201)", "Çox sistemdə söndürülü"],
                 ["Microsoft-Windows-Windows Defender/Operational", "Aşkarlamalar (1116, 1117), qorumanın söndürülməsi (5001)", "Açıq"],
                 ["Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "RDP sessiyaları (21, 24, 25)", "Açıq"],
                 ["Microsoft-Windows-WMI-Activity/Operational", "WMI fəaliyyəti və persistence (5861)", "Açıq"],
                 ["Microsoft-Windows-DNS-Client/Operational", "Hər DNS sorğusu", "Söndürülü"]]),
        S("Kanalın açıq olub-olmadığını yoxlamaq",
          "Söndürülü kanal heç nə yazmır. Araşdırmada \"TaskScheduler/Operational boşdur\" görəndə əvvəlcə kanalın açıq olub-olmadığını yoxlayın.\n"
          "Event Viewer-də kanalın üzərində sağ klik → Properties → \"Enable logging\" işarəsi. PowerShell və wevtutil ilə də yoxlanılır. "
          "Kanalı açmaq (wevtutil sl ... /e:true) konfiqurasiya dəyişikliyidir: iş kompüterində yalnız icazə ilə edilir.",
          "Söndürülü kanal açılmamış dəftərdir: hadisə baş versə də heç kim yazmır.",
          code="PS> Get-WinEvent -ListLog Microsoft-Windows-TaskScheduler/Operational | Format-List LogName, IsEnabled, RecordCount, MaximumSizeInBytes, LogMode\n\nREM CMD (admin): kanalın xassələri\nwevtutil gl Microsoft-Windows-TaskScheduler/Operational\n\nREM Kanalı açmaq (yalnız icazə ilə!)\nwevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true",
          note="TaskScheduler/Operational söndürülü olsa da, task yaradılması Security log-unda 4698 kimi yazıla bilər (\"Other Object Access Events\" auditi açıqdırsa). Bir mənbə yoxdursa, eyni faktı başqa mənbədə axtarın.", kind="soc"),
    ],
    [
        Q("q1", "Hansı kanala yalnız Windows audit alt sistemi yaza bilir və onu oxumaq üçün xüsusi hüquq lazımdır?",
          ["Application", "System", "Security", "Setup"], 2,
          "Security kanalına yalnız audit alt sistemi (LSASS) yazır. Oxumaq üçün admin və ya \"Manage auditing and security log\" (SeSecurityPrivilege) hüququ lazımdır."),
        Q("q2", "WS-FIN-07-də Forwarded Events boşdur. Bu nəyi göstərir?",
          ["Kompüter sındırılıb", "Bu kompüter WEF kolleksiya serveri deyil, bu normaldır",
           "Security log silinib", "Sysmon işləmir"], 1,
          "Forwarded Events yalnız başqa kompüterlərdən hadisə toplayan WEC serverində dolu olur. Adi iş stansiyasında boş olması normaldır."),
        Q("q3", "Analitik Microsoft-Windows-TaskScheduler/Operational kanalında heç bir hadisə tapmır. Ən düzgün izah hansıdır?",
          ["Kompüterdə heç vaxt scheduled task yaradılmayıb", "Kanal çox güman ki söndürülüb; task yaradılmasını Security 4698-də axtarmaq lazımdır",
           "Task Scheduler servisi silinib", "Kanal yalnız serverlərdə olur"], 1,
          "Bu kanal çox sistemdə standart olaraq söndürülüdür. Eyni fakt Security log-unda 4698 kimi görünə bilər.",
          context="PS> Get-WinEvent -ListLog Microsoft-Windows-TaskScheduler/Operational | fl LogName, IsEnabled, RecordCount\n\nLogName     : Microsoft-Windows-TaskScheduler/Operational\nIsEnabled   : False\nRecordCount : 0"),
        Q("q4", "Sysmon hadisələri hansı kanalda yazılır?",
          ["Security", "System", "Microsoft-Windows-Sysmon/Operational", "Application"], 2,
          "Sysmon öz kanalına yazır: Applications and Services Logs → Microsoft → Windows → Sysmon → Operational. Kanal Sysmon quraşdırılanda yaranır."),
    ],
)

# ---------------------------------------------------------------- 4. Anatomy of an event

ANATOMY = L(
    "anatomy", "Event-in quruluşu: General, Details və XML",
    "Hər event-in iki hissəsi var: System bloku (vaxt, Event ID, provider, kompüter, record ID) və EventData (hadisəyə aid sahələr). Event Viewer-in mətn mesajı bu sahələrdən yaradılır.",
    [
        S("General tabındakı sahələr",
          "Event Viewer-də hadisəni seçəndə aşağıda \"General\" tabı açılır. Yuxarıda mesaj mətni, aşağıda isə standart sahələr olur.",
          "General tabı hadisənin \"pasportudur\": kim yazıb, nə vaxt, hansı nömrə ilə.",
          table=[["Sahə", "Mənası", "SOC üçün qeyd"],
                 ["Log Name", "Kanal (Security, System ...)", "Hansı mənbədən gəldiyini göstərir"],
                 ["Source", "Provider-in qısa adı", "Event ID yalnız provider ilə birlikdə mənalıdır"],
                 ["Event ID", "Hadisənin növ nömrəsi", "4624, 4688, 7045 ..."],
                 ["Level", "Information, Warning, Error ...", "Təhlükə dərəcəsi demək deyil (5-ci mövzu)"],
                 ["User", "Hadisəni yazan kontekstin istifadəçisi", "Security hadisələrində çox vaxt N/A olur; real istifadəçi EventData-dadır"],
                 ["OpCode", "Əməliyyat növü (Info, Start, Stop)", "Az istifadə olunur"],
                 ["Logged", "Hadisənin vaxtı", "Event Viewer bunu YERLİ vaxtla göstərir"],
                 ["Task Category", "Hadisə kateqoriyası (Logon, Process Creation)", "Filtrləmə üçün faydalıdır"],
                 ["Keywords", "Audit Success, Audit Failure, Classic", "Security hadisələrinin nəticəsi buradadır"],
                 ["Computer", "Hadisəni yazan kompüter (FQDN)", "Toplanmış log-larda vacibdir"]],
          note="Security hadisələrində \"User: N/A\" görmək normaldır. Kimin daxil olduğunu və ya prosesi kimin başlatdığını EventData-dakı SubjectUserName / TargetUserName sahələrindən oxuyun.", kind="soc"),
        S("XML görünüşü: System və EventData",
          "Details tabında \"XML View\" seçəndə hadisənin əsl quruluşu görünür. İki blok var:\n"
          "• <System>: bütün hadisələrdə eyni sahələr. Provider, EventID, Version, Level, Task, Keywords, TimeCreated SystemTime (UTC), EventRecordID, Execution ProcessID/ThreadID, Channel, Computer, Security UserID.\n"
          "• <EventData> (bəzən <UserData>): bu hadisə növünə aid adlı sahələr, məsələn TargetUserName, LogonType, IpAddress.\n"
          "EventRecordID kanal daxilində ardıcıl nömrədir: eyni saniyədə olan hadisələrin sırasını ondan bilmək olar. "
          "Execution ProcessID hadisəni YAZAN prosesin ID-sidir (Security üçün adətən lsass.exe), hadisənin aid olduğu proses deyil.",
          "System bloku zərfin üstündəki yazılardır (kimdən, nə vaxt, nömrə), EventData isə zərfin içindəki məktubdur.",
          "Poçt bağlamasının etiketi (göndərən, tarix, izləmə nömrəsi) və bağlamanın içindəkilərin siyahısı.",
          code='<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n  <System>\n    <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}" />\n    <EventID>4624</EventID>\n    <Version>2</Version>\n    <Level>0</Level>\n    <Task>12544</Task>\n    <Keywords>0x8020000000000000</Keywords>\n    <TimeCreated SystemTime="2026-11-18T08:38:05.6300000Z" />\n    <EventRecordID>52098</EventRecordID>\n    <Execution ProcessID="812" ThreadID="1460" />\n    <Channel>Security</Channel>\n    <Computer>WS-FIN-07.cdslab.example</Computer>\n    <Security />\n  </System>\n  <EventData>\n    <Data Name="TargetUserName">a.karimova</Data>\n    <Data Name="TargetDomainName">CDSLAB</Data>\n    <Data Name="LogonType">2</Data>\n    <Data Name="IpAddress">127.0.0.1</Data>\n    ...\n  </EventData>\n</Event>'),
        S("Mesaj mətni və xam sahələr",
          "General tabındakı mətn hazır yazılmır: provider-in mesaj şablonu EventData sahələri ilə doldurulur. Buna görə:\n"
          "• Başqa kompüterdə provider quraşdırılmayıbsa, \"The description for Event ID X from source Y cannot be found\" görünə bilər. Sahələr isə yerindədir.\n"
          "• Bəzi dəyərlər kod kimi saxlanılır: %%1938 mesajda \"TokenElevationTypeLimited (3)\", %%2313 isə \"Unknown user name or bad password\" kimi göstərilir.\n"
          "• SIEM və skriptlər mesaj mətnini deyil, adlı sahələri (TargetUserName, LogonType ...) oxumalıdır: mətnin forması Windows versiyasına və dilə görə dəyişə bilər.",
          "Mesaj hazır blankdır, boşluqları EventData doldurur. Analiz üçün blank yox, boşluqlardakı dəyərlər vacibdir.",
          "Bank qəbzində \"Ödəyən: ___, Məbləğ: ___\" sətirləri var. Hesabat hazırlayanda mətnə yox, xanalardakı rəqəmlərə baxırsan.",
          table=[["XML-də", "General tabında"],
                 ["<Data Name=\"TokenElevationType\">%%1938</Data>", "Token Elevation Type: TokenElevationTypeLimited (3)"],
                 ["<Data Name=\"FailureReason\">%%2313</Data>", "Failure Reason: Unknown user name or bad password."],
                 ["<Data Name=\"LogonType\">2</Data>", "Logon Type: 2"],
                 ["<TimeCreated SystemTime=\"...08:38:05Z\"/>", "Logged: 18.11.2026 12:38:05 (yerli vaxt)"]]),
    ],
    [
        Q("q1", "Bu 4624 hadisəsində kim daxil olub?",
          ["SYSTEM", "a.karimova", "WS-FIN-07$", "N/A"], 1,
          "Daxil olan hesab EventData-dakı TargetUserName sahəsidir: a.karimova. SubjectUserName (WS-FIN-07$) girişi qeyd edən tərəfdir; General tabındakı \"User: N/A\" isə Security hadisələri üçün normaldır.",
          context='<Data Name="SubjectUserName">WS-FIN-07$</Data>\n<Data Name="TargetUserName">a.karimova</Data>\n<Data Name="TargetDomainName">CDSLAB</Data>\n<Data Name="LogonType">2</Data>'),
        Q("q2", "<Execution ProcessID=\"812\"> Security hadisəsində nəyi göstərir?",
          ["Daxil olan istifadəçinin prosesini", "Hadisəni yazan prosesi (adətən lsass.exe)", "Yeni yaradılan prosesi", "Kompüterin ID-sini"], 1,
          "Execution ProcessID hadisəni yazan prosesdir. Yeni proses 4688-də NewProcessId sahəsindədir."),
        Q("q3", "Hadisənin hansı sahəsi kanal daxilində ardıcıl nömrədir və eyni saniyəli hadisələri sıralamağa kömək edir?",
          ["Event ID", "EventRecordID", "Task", "Version"], 1,
          "EventRecordID hər kanalda ardıcıl artır. Event ID isə hadisənin növüdür, sıra nömrəsi deyil."),
        Q("q4", "SIEM qaydası yazarkən hansı daha etibarlıdır?",
          ["General tabındakı mesaj mətnində söz axtarmaq", "EventData-dakı adlı sahələri (məs. LogonType, TargetUserName) yoxlamaq",
           "Yalnız Level sahəsinə baxmaq", "Yalnız Computer sahəsinə baxmaq"], 1,
          "Mesaj mətni Windows versiyasına və dilinə görə dəyişə bilər. Adlı sahələr sabitdir və dəqiq filtrlənir."),
    ],
)

# ---------------------------------------------------------------- 5. Levels and keywords

LEVELS = L(
    "levels", "Level və Keywords: \"Error\" həmişə təhlükəli deyil",
    "Level (Critical, Error, Warning, Information, Verbose) komponentin öz vəziyyətini göstərir, SOC üçün təhlükə dərəcəsini yox. Security hadisələrinin nəticəsi Keywords sahəsindədir: Audit Success və ya Audit Failure.",
    [
        S("Level dəyərləri",
          "XML-də Level rəqəmdir, Event Viewer isə onu sözlə göstərir. Security audit hadisələrinin çoxu Level 0 (LogAlways) ilə yazılır və Event Viewer onu \"Information\" kimi göstərir.",
          "Level hadisəni yazan proqramın \"əhvalıdır\": hər şey qaydasındadırmı, yoxsa nəsə alınmadı.",
          table=[["XML Level", "Event Viewer", "Nümunə"],
                 ["0", "Information (LogAlways)", "Security audit hadisələri: 4624, 4625, 4688"],
                 ["1", "Critical", "41 Kernel-Power: kompüter gözlənilmədən söndü"],
                 ["2", "Error", "7000: servis başlamadı; 1000: proqram çökdü"],
                 ["3", "Warning", "1014 DNS: ad həll olunmadı; şübhəli 4104 script block"],
                 ["4", "Information", "7036: servis işə düşdü"],
                 ["5", "Verbose", "Detallı 4104 script block-ları"]],
          note="Get-WinEvent -FilterHashtable @{LogName='Security'; Level=4} Security hadisələrini tapmır, çünki onlar Level 0-dır. Event Viewer-də \"Information\" seçəndə arxada \"Level=4 or Level=0\" sorğusu qurulur.", kind="warn"),
        S("Keywords: Audit Success və Audit Failure",
          "Security log-unda hadisənin uğurlu və ya uğursuz olduğunu Level yox, Keywords göstərir:\n"
          "• Audit Success (0x8020000000000000): əməliyyat icazə verildi və ya uğurla baş tutdu (4624, 4688, 4720).\n"
          "• Audit Failure (0x8010000000000000): cəhd rədd edildi (4625 uğursuz giriş, 4656 rədd edilmiş giriş cəhdi).\n"
          "Digər kanallarda \"Classic\" (0x80000000000000) və ya provider-in öz açar sözləri olur.",
          "Keywords \"qapı açıldı\" və ya \"qapı açılmadı\" işarəsidir.",
          "Turniketdə yaşıl işıq (keçdi) və qırmızı işıq (keçmədi). İkisi də jurnalda adi qeyddir, amma qırmızıların sayı birdən artırsa, diqqət lazımdır.",
          table=[["Event ID", "Keywords", "Level"],
                 ["4624 Uğurlu giriş", "Audit Success", "0 (Information)"],
                 ["4625 Uğursuz giriş", "Audit Failure", "0 (Information)"],
                 ["4688 Proses yaradıldı", "Audit Success", "0 (Information)"]]),
        S("Level ≠ SOC təhlükə dərəcəsi",
          "Ən çox rast gəlinən başlanğıc səhvi \"yalnız Error və Critical-lara baxım\" yanaşmasıdır. Bir neçə misal:\n"
          "• Uğursuz parol (4625) Information-dır, amma yüzlərlə 4625 brute-force əlamətidir.\n"
          "• Yeni servis quraşdırılması (7045) Information-dır, amma persistence ola bilər.\n"
          "• 7000 \"servis başlamadı\" Error-dur, amma çox vaxt sadə konfiqurasiya problemidir.\n"
          "• PowerShell 4104-ü Windows şübhəli sözlər görəndə avtomatik Warning səviyyəsində yazır. Bu faydalı siqnaldır, amma nə zərərli olduğunu sübut edir, nə də olmamasını.",
          "Level texniki işçinin qeydidir, təhlükəsizlik qiyməti deyil.",
          note="SOC-da hadisənin vacibliyi kontekstlə ölçülür: Event ID, kim, harada, nə vaxt, hansı ardıcıllıqla. Level yalnız köməkçi məlumatdır.", kind="soc"),
    ],
    [
        Q("q1", "Security log-unda 4625 (uğursuz giriş) hadisəsinin Level və Keywords dəyəri adətən necədir?",
          ["Level Error, Keywords Classic", "Level 0 (Information), Keywords Audit Failure", "Level Warning, Keywords Audit Success", "Level Critical, Keywords Audit Failure"], 1,
          "Security audit hadisələri Level 0 ilə yazılır (Information kimi görünür). Uğursuzluq Keywords sahəsində Audit Failure kimi göstərilir."),
        Q("q2", "Bu sorğu Security log-unda niyə heç nə qaytarmır?",
          ["Security log-u boşdur", "Security audit hadisələri Level 0-dır, Level=4 onları tutmur", "Level parametri mövcud deyil", "LogName səhv yazılıb"], 1,
          "Security hadisələri Level 0 (LogAlways) ilə yazılır. Level=0,4 yazmaq və ya Level filtrindən imtina etmək lazımdır.",
          context="PS> Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; Level=4}\nGet-WinEvent : No events were found that match the specified selection criteria."),
        Q("q3", "Hansı fikir doğrudur?",
          ["Error səviyyəli hər hadisə hücumdur", "Information səviyyəli hadisələr SOC üçün maraqsızdır",
           "Level komponentin vəziyyətini göstərir; təhlükə kontekstlə qiymətləndirilir", "Warning yalnız antivirus tərəfindən yazılır"], 2,
          "Level texniki vəziyyətdir. 4625, 4688, 7045 kimi vacib hadisələr Information-dır; Error isə çox vaxt adi xətadır."),
    ],
)

# ---------------------------------------------------------------- 6. Providers and Event IDs

PROVIDERS = L(
    "providers", "Provider və Event ID: nömrə tək başına kifayət deyil",
    "Event ID yalnız provider (Source) və kanalla birlikdə mənalıdır: Sysmon-da Event ID 1 proses yaradılmasıdır, başqa provider-də isə tamam fərqli hadisədir. SOC üçün əsas Event ID-ləri bilmək lazımdır.",
    [
        S("Eyni nömrə, fərqli məna",
          "Event ID-ləri hər provider özü təyin edir. Ona görə eyni nömrə müxtəlif provider-lərdə fərqli hadisədir:\n"
          "• Microsoft-Windows-Sysmon, Event ID 1 → Process Create.\n"
          "• Microsoft-Windows-Kernel-General, Event ID 1 → sistem vaxtı dəyişdi.\n"
          "• Microsoft-Windows-Security-Auditing, Event ID 4624 → uğurlu giriş.\n"
          "Filtr yazanda və hesabatda həmişə kanal/provider ilə Event ID-ni birlikdə göstərin: \"Sysmon 1\", \"Security 4688\".",
          "Event ID mənzil nömrəsidir: \"5 nömrəli mənzil\" deməklə ünvan tam olmur, hansı binada olduğunu da demək lazımdır.",
          "Futbol formasındakı 10 nömrəsi hər komandada başqa oyunçudur.",
          note="Hesabatda \"Event ID 1 tapıldı\" yazmayın. \"Sysmon Event ID 1 (Process Create)\" yazın.", kind="tip"),
        S("SOC üçün əsas Event ID-lər (qısa siyahı)",
          "Bu cədvəl trekin qalan modulları üçün bələdçidir. İndi əzbərləmək lazım deyil: hər biri öz modulunda ətraflı öyrəniləcək.",
          "Ən çox lazım olan nömrələrin \"telefon kitabçası\".",
          table=[["Kanal / Provider", "Event ID", "Hadisə"],
                 ["Security", "4624 / 4625", "Uğurlu / uğursuz giriş"],
                 ["Security", "4634 / 4647", "Çıxış (logoff) / istifadəçi çıxışı başlatdı"],
                 ["Security", "4648", "Açıq kredensiallarla giriş (runas və s.)"],
                 ["Security", "4672", "Yeni girişə xüsusi (admin) hüquqlar verildi"],
                 ["Security", "4688", "Yeni proses yaradıldı"],
                 ["Security", "4698", "Scheduled task yaradıldı"],
                 ["Security", "4720 / 4732", "Hesab yaradıldı / lokal qrupa üzv əlavə edildi"],
                 ["Security", "4719 / 1102", "Audit siyasəti dəyişdi / Security log silindi"],
                 ["System", "7045 / 7036", "Servis quraşdırıldı / servis vəziyyəti dəyişdi"],
                 ["System", "104", "Log silindi (System və digər kanallar)"],
                 ["System", "6005 / 6006 / 1074", "Log servisi başladı / dayandı / yenidən başlatma"],
                 ["PowerShell/Operational", "4103 / 4104", "Modul logu / script block"],
                 ["Sysmon/Operational", "1 / 3 / 11 / 13 / 22", "Proses / şəbəkə / fayl / registry / DNS"]]),
        S("Event versiyaları",
          "Eyni Event ID-nin bir neçə versiyası ola bilər: Windows yeniləndikcə hadisəyə yeni sahələr əlavə olunur. XML-də <Version> sahəsində görünür.\n"
          "• 4688 Version 2 (Windows 10 / Server 2016+): ParentProcessName və MandatoryLabel sahələri əlavə olunub.\n"
          "• 4624 Version 2: ElevatedToken, VirtualAccount və TargetLinkedLogonId sahələri var.\n"
          "Köhnə sistemlərdən gələn hadisələrdə bu sahələr olmaya bilər, ona görə SIEM qaydası onların yoxluğuna hazır olmalıdır.",
          "Eyni formanın yeni nəşrində bir-iki xana artıq olur.",
          code="<EventID>4688</EventID>\n<Version>2</Version>\n...\n<Data Name=\"ParentProcessName\">C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE</Data>"),
    ],
    [
        Q("q1", "Analitik \"Event ID 1\" ilə filtr edir və həm proses yaradılmalarını, həm də vaxt dəyişikliyi hadisələrini görür. Səbəb nədir?",
          ["Sysmon səhv işləyir", "Event ID-ni provider/kanal göstərmədən filtr edib; nömrə fərqli provider-lərdə fərqli hadisədir",
           "Vaxt dəyişikliyi proses yaradır", "Event Viewer-in xətasıdır"], 1,
          "Event ID provider-ə məxsusdur. Sysmon 1 = Process Create, Kernel-General 1 = vaxt dəyişikliyi. Filtrə kanalı (və ya provider-i) əlavə etmək lazımdır."),
        Q("q2", "Hansı hadisə Security log-unun silindiyini göstərir?",
          ["Security 4624", "Security 1102", "System 7036", "Sysmon 3"], 1,
          "Security log silinəndə 1102 (\"The audit log was cleared\") yazılır. Digər kanallar üçün System 104 yazılır."),
        Q("q3", "4688 hadisəsində ParentProcessName sahəsi yoxdur. Ən ehtimal olunan səbəb?",
          ["Proses ana prosessiz yaranıb", "Hadisə köhnə sistemdən gəlib (Version 0/1), bu sahə Version 2-də əlavə olunub",
           "Hücumçu sahəni silib", "Sysmon quraşdırılmayıb"], 1,
          "ParentProcessName 4688-in 2-ci versiyasında (Windows 10 / Server 2016+) əlavə olunub."),
    ],
)

# ---------------------------------------------------------------- 7. Audit policy

AUDIT = L(
    "audit", "Audit siyasəti: Security log-a nə yazılacağını kim müəyyən edir",
    "Security log yalnız audit siyasətinin açdığı hadisələri yazır. Advanced Audit Policy alt kateqoriyalarla idarə olunur və auditpol ilə yoxlanılır. Command line, Script Block Logging və Sysmon ayrıca açılır.",
    [
        S("Basic və Advanced Audit Policy",
          "Windows-da iki audit siyasəti sistemi var:\n"
          "• Basic (köhnə): 9 kateqoriya, məsələn \"Audit logon events\".\n"
          "• Advanced Audit Policy Configuration: 10 kateqoriya və 50-dən çox alt kateqoriya (Logon, Process Creation, Other Object Access Events ...). Daha dəqiqdir və müasir mühitlərdə bu istifadə olunur.\n"
          "İkisi birlikdə tətbiq olunanda qarışıqlıq yaranmasın deyə \"Audit: Force audit policy subcategory settings ... to override audit policy category settings\" siyasəti açılır.\n"
          "Hər alt kateqoriya üçün Success, Failure, hər ikisi və ya No Auditing seçilir.",
          "Audit siyasəti kameraların siyahısıdır: hansı qapıya kamera qoyulub, hansına yox.",
          "Mağazada kassaya kamera qoyulub, anbara yox. Anbarda nəsə olsa, görüntü olmayacaq.",
          code="C:\\> auditpol /get /category:*\nSystem audit policy\nCategory/Subcategory                      Setting\nLogon/Logoff\n  Logon                                   Success and Failure\n  Logoff                                  Success\n  Special Logon                           Success\nDetailed Tracking\n  Process Creation                        Success\nPolicy Change\n  Audit Policy Change                     Success\n..."),
        S("Security log-dan kənar vacib parametrlər",
          "Bəzi vacib məlumatlar yalnız ayrıca parametr açılanda yazılır. Bunlar araşdırmada ən çox \"niyə bu sahə boşdur?\" sualının cavabıdır.",
          "Kamera qoyulub, amma səs yazılmırsa, kimin nə dediyini bilməyəcəksiniz. Səsi ayrıca açmaq lazımdır.",
          table=[["Nə lazımdır", "Hansı parametr", "Açılmayanda nə görünür"],
                 ["4688-də tam əmr sətri", "GPO: Administrative Templates → System → Audit Process Creation → \"Include command line in process creation events\" (registry: ProcessCreationIncludeCmdLine_Enabled = 1)", "\"Process Command Line\" sahəsi boş olur"],
                 ["4688 özü", "Advanced Audit: Detailed Tracking → Process Creation (Success)", "4688 hadisəsi ümumiyyətlə olmur"],
                 ["PowerShell kodunun mətni", "GPO: Windows PowerShell → \"Turn on PowerShell Script Block Logging\"", "Yalnız şübhəli görünən blokların bir hissəsi Warning kimi yazılır"],
                 ["4698 (task yaradılması)", "Advanced Audit: Object Access → Other Object Access Events", "Task yaradılır, amma Security-də iz qalmır"],
                 ["Fayl/qovluq girişləri (4663)", "Object Access → File System + obyektin SACL-ı", "Giriş hadisələri olmur"],
                 ["Proses, şəbəkə, fayl detalları", "Sysmon quraşdırılması və konfiqurasiyası", "Sysmon kanalı yoxdur"]],
          note="Konfiqurasiya boşluğu tapmaq da SOC tapıntısıdır. Hesabatda yazın: \"4688-də command line yoxdur, çünki siyasət açılmayıb; tövsiyə: GPO ilə açmaq\".", kind="soc"),
        S("Audit siyasətini necə yoxlamaq olar",
          "Yoxlama yalnız oxumaq deməkdir və təhlükəsizdir (admin hüququ lazımdır):\n"
          "• auditpol /get /category:* : bütün alt kateqoriyaların vəziyyəti.\n"
          "• gpresult /h C:\\IR\\gpo.html : hansı GPO-ların tətbiq olunduğu.\n"
          "• reg query ilə command line və Script Block Logging parametrləri.\n"
          "Dəyişiklik (auditpol /set, GPO redaktəsi) isə yalnız icazə ilə və dəyişiklik prosesi ilə edilir. Audit siyasətinin dəyişməsi Security 4719 kimi yazılır, əgər \"Audit Policy Change\" auditi açıqdırsa.",
          "Baxmaq olar, dəyişmək üçün icazə lazımdır.",
          code="REM command line parametri\nreg query HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit /v ProcessCreationIncludeCmdLine_Enabled\n\nREM Script Block Logging\nreg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging /v EnableScriptBlockLogging",
          note="Hücumçular izlərini gizlətmək üçün audit siyasətini söndürə bilər. \"Audit Policy Change\" auditi söndürülübsə, bu dəyişiklik heç yerdə görünməyəcək. Bu barədə W9-da.", kind="warn"),
    ],
    [
        Q("q1", "4688 hadisəsində \"Process Command Line\" sahəsi boşdur. Ən ehtimal olunan səbəb?",
          ["Hücumçu sahəni silib", "\"Include command line in process creation events\" siyasəti açılmayıb", "Proses parametrsiz işə düşməyib", "Sysmon söndürülüb"], 1,
          "Command line 4688-də yalnız bu siyasət açılanda yazılır. Söndürülü olanda sahə var, amma boşdur.",
          context="Process Information:\n\tNew Process Name:\tC:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n\tCreator Process Name:\tC:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE\n\tProcess Command Line:\t"),
        Q("q2", "auditpol çıxışında \"Other Object Access Events: No Auditing\" görünür. Bu hansı hadisəyə təsir edir?",
          ["4624 uğurlu giriş", "4698 scheduled task yaradılması", "7036 servis vəziyyəti", "Sysmon 1"], 1,
          "4698 \"Other Object Access Events\" alt kateqoriyasına aiddir. Söndürülübsə, task yaradılması Security-də yazılmır."),
        Q("q3", "Analitik audit siyasətini yoxlamalıdır. Hansı əmr sistemdə heç nə dəyişmir?",
          ["auditpol /set /subcategory:\"Process Creation\" /success:enable", "auditpol /get /category:*", "auditpol /clear", "wevtutil cl Security"], 1,
          "auditpol /get yalnız oxuyur. /set və /clear siyasəti dəyişir, wevtutil cl isə log-u silir: bunlar icazəsiz edilmir."),
        Q("q4", "Hansı fikir doğrudur?",
          ["Security log hər şeyi standart olaraq yazır", "Security log-a nəyin yazılacağını audit siyasəti müəyyən edir",
           "Audit siyasəti yalnız serverlərdə var", "Sysmon audit siyasətinin bir hissəsidir"], 1,
          "Security log-un məzmunu audit siyasətindən asılıdır. Sysmon ayrıca quraşdırılan alətdir və öz kanalına yazır."),
    ],
)

# ---------------------------------------------------------------- 8. Time

TIME = L(
    "time", "Vaxt: UTC, yerli vaxt və saatın etibarlılığı",
    "Windows hadisənin vaxtını UTC ilə saxlayır (SystemTime), Event Viewer isə yerli vaxtla göstərir. Korrelyasiyada bütün mənbələri bir vaxt zonasına gətirmək və saatın sinxron olduğunu yoxlamaq lazımdır.",
    [
        S("SystemTime UTC-dir, ekran yerli vaxtdır",
          "XML-də <TimeCreated SystemTime=\"2026-11-18T08:51:02.1480000Z\"/> görünür. Sondakı \"Z\" UTC deməkdir.\n"
          "Event Viewer \"Logged\" sütununda isə bu vaxtı kompüterin vaxt zonasına çevirib göstərir. Bakı UTC+04:00-dır, ona görə 08:51:02 UTC ekranda 12:51:02 kimi görünür.\n"
          "Get-WinEvent-in TimeCreated xassəsi də yerli vaxtdır (DateTime). SIEM-lər isə adətən UTC saxlayır və istifadəçinin vaxt zonasında göstərir.",
          "UTC hamı üçün ortaq saatdır. Hər ölkə ona öz fərqini əlavə edir.",
          "Bakıdan saat 13:00-da Londona zəng edəndə orada 09:00-dır. Görüşü yazanda hansı saatı nəzərdə tutduğunuzu demək lazımdır.",
          table=[["Mənbə", "Necə göstərir", "Nümunə"],
                 ["XML SystemTime", "UTC (Z)", "2026-11-18T08:51:02.148Z"],
                 ["Event Viewer \"Logged\"", "Kompüterin yerli vaxtı", "18.11.2026 12:51:02"],
                 ["Get-WinEvent TimeCreated", "Skripti işlədən kompüterin yerli vaxtı", "18.11.2026 12:51:02"],
                 ["Sysmon UtcTime sahəsi", "UTC", "2026-11-18 08:51:02.152"],
                 ["İstifadəçinin sözü", "Yerli vaxt, təxmini", "\"Təxminən 12:50-də açdım\""]],
          note="Hesabatda vaxtları bir zonada yazın (adətən UTC) və bunu açıq qeyd edin: \"Bütün vaxtlar UTC\".", kind="soc"),
        S("Saatın etibarlılığı və sinxronizasiya",
          "Domen kompüterləri vaxtı domain controller-dən alır (Windows Time servisi, NTP, UDP 123). Saat bir neçə dəqiqə geri və ya irəli olsa, müxtəlif kompüterlərin hadisələrini düzgün sıralamaq çətinləşir. Kerberos da 5 dəqiqədən çox fərqə dözmür.\n"
          "Yoxlamaq üçün:\n"
          "• w32tm /query /status : vaxt mənbəyi və son uğurlu sinxronizasiya.\n"
          "• System log: Microsoft-Windows-Time-Service 35 (sinxronizasiya başladı), 37 (vaxt alındı).\n"
          "• Security 4616: sistem vaxtı dəyişdirildi. Əl ilə vaxt dəyişikliyi şübhəli ola bilər: hücumçu hadisələrin sırasını qarışdırmaq istəyə bilər.",
          "Bütün saatlar eyni saatdan qurulmasa, kimin əvvəl gəldiyini müəyyən etmək olmur.",
          "İki şahid fərqli saatlara baxıb vaxt deyirsə, əvvəlcə saatların düz olub-olmadığını yoxlamaq lazımdır.",
          code="C:\\> w32tm /query /status\nLeap Indicator: 0(no warning)\nStratum: 4 (secondary reference - syncd by (S)NTP)\nLast Successful Sync Time: 18.11.2026 12:31:40\nSource: DC-01.cdslab.example\nPoll Interval: 10 (1024s)"),
        S("Hadisələri sıralamaq",
          "Bir kanal daxilində sıra EventRecordID ilə dəqiq bilinir. Müxtəlif kanalları və kompüterləri birləşdirəndə isə UTC vaxtı istifadə olunur.\n"
          "Kiçik fərqlər normaldır: eyni proses üçün Security 4688 və Sysmon 1 bir neçə millisaniyə fərqlə yazıla bilər, çünki onları fərqli komponentlər yazır.",
          "Bir dəftərdə səhifə nömrəsi sıranı göstərir, fərqli dəftərləri isə yalnız saata görə düzmək olur.",
          table=[["Kanal", "Hadisə", "SystemTime (UTC)"],
                 ["Security", "4688 powershell.exe", "08:51:02.148"],
                 ["Sysmon/Operational", "1 powershell.exe", "08:51:02.152"],
                 ["PowerShell/Operational", "40961 konsol başlayır", "08:51:02.880"]]),
    ],
    [
        Q("q1", "XML-də SystemTime=\"2026-11-18T08:51:02.148Z\" yazılıb. Bakıda (UTC+04:00) Event Viewer bunu necə göstərəcək?",
          ["08:51:02", "12:51:02", "04:51:02", "20:51:02"], 1, "UTC + 4 saat = 12:51:02 yerli vaxt."),
        Q("q2", "İstifadəçi \"fakturanı təxminən 12:50-də açdım\" deyir. Log-da WINWORD.EXE 08:50:48 UTC-də başlayıb. Nəticə?",
          ["Vaxtlar uyğun gəlmir, istifadəçi səhv deyir", "Uyğundur: 08:50:48 UTC = 12:50:48 Bakı vaxtı",
           "Log 4 saat geri qalır, saat səhvdir", "Müqayisə etmək olmaz"], 1,
          "İstifadəçi yerli vaxtla danışır, XML isə UTC-dir. Vaxt zonasını nəzərə alanda hər ikisi eyni anı göstərir."),
        Q("q3", "Hansı hadisə sistem vaxtının dəyişdirildiyini göstərir?",
          ["Security 4616", "System 6005", "Security 4624", "System 7036"], 0,
          "4616 \"The system time was changed\". Əl ilə dəyişiklik hadisələrin sırasını qarışdırmaq üçün istifadə oluna bilər."),
        Q("q4", "Müxtəlif kompüterlərin hadisələrini bir zaman xəttində birləşdirmək üçün ən düzgün yanaşma hansıdır?",
          ["Hər kompüterin Event Viewer-də göstərdiyi yerli vaxtı olduğu kimi istifadə etmək", "Hamısını UTC-yə gətirmək və saat sinxronizasiyasını yoxlamaq",
           "Yalnız EventRecordID-yə görə sıralamaq", "Vaxta baxmamaq"], 1,
          "EventRecordID yalnız bir kanal daxilində işləyir. Müxtəlif mənbələr UTC ilə, sinxron saat şərti ilə birləşdirilir."),
    ],
)

# ---------------------------------------------------------------- 9. Reading and filtering

READING = L(
    "reading", "Log-ları oxumaq və filtrləmək: Event Viewer, Get-WinEvent, wevtutil",
    "Event Viewer-də Filter Current Log və Custom View, PowerShell-də Get-WinEvent (-FilterHashtable, -FilterXPath), komanda sətrində wevtutil qe. Filtri mənbədə tətbiq etmək Where-Object-dən daha sürətlidir.",
    [
        S("Event Viewer: Filter Current Log",
          "eventvwr.msc ilə açılır. Kanalı seçib sağ paneldə \"Filter Current Log...\" basırsınız. Pəncərədə:\n"
          "• Logged: vaxt aralığı (son 1 saat, 24 saat və ya Custom range).\n"
          "• Event level: Critical, Warning, Verbose, Error, Information.\n"
          "• Event sources: provider.\n"
          "• Event IDs xanası: \"4624,4625\" (siyahı), \"4670-4672\" (aralıq), \"-4634\" (istisna). Məsələn: 4624,4625,4670-4672,-4671.\n"
          "• Keywords, User, Computer.\n"
          "Pəncərənin XML tabında Event Viewer-in qurduğu XPath sorğusunu görmək olar. \"Create Custom View\" ilə filtri yadda saxlayıb bir neçə kanala eyni anda tətbiq etmək olur.",
          "Filtr süzgəcdir: minlərlə hadisədən yalnız lazım olanları saxlayır.",
          "Telefon kontaktlarında axtarışa ad yazmaq: siyahı yalnız uyğun gələnləri göstərir.",
          code="<QueryList>\n  <Query Id=\"0\" Path=\"Security\">\n    <Select Path=\"Security\">*[System[(EventID=4624 or EventID=4625) and TimeCreated[timediff(@SystemTime) &lt;= 86400000]]]</Select>\n  </Query>\n</QueryList>",
          note="Event Viewer-in \"Find...\" funksiyası yalnız mesaj mətnində axtarır və yavaşdır. Dəqiq axtarış üçün filtr və ya XPath istifadə edin.", kind="tip"),
        S("PowerShell: Get-WinEvent",
          "Get-WinEvent həm canlı kanalları, həm də .evtx fayllarını oxuyur. Əsas istifadə formaları:\n"
          "• -ListLog * : bütün kanallar, ölçüləri, açıq/söndürülü olması.\n"
          "• -LogName System -MaxEvents 20 : son 20 hadisə.\n"
          "• -FilterHashtable @{...} : açarlar LogName, ProviderName, Id, Level, StartTime, EndTime, Data, UserID, Path.\n"
          "• -FilterXPath : Event Viewer-in XML tabındakı XPath sorğusu.\n"
          "• -Path C:\\IR\\Security.evtx : saxlanmış faylı oxumaq.\n"
          "Filtri -FilterHashtable və ya -FilterXPath ilə vermək lazımdır: bütün log-u oxuyub sonra Where-Object ilə süzmək çox yavaşdır.\n"
          "Köhnə Get-EventLog yalnız klassik log-ları (Application, System, Security) oxuyur və PowerShell 7-də yoxdur.",
          "FilterHashtable PowerShell-ə \"anbardan yalnız bunları gətir\" deməkdir. Where-Object isə hər şeyi gətirib sonra seçməkdir.",
          code="# son 5 uğursuz giriş\nGet-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 5\n\n# vaxt aralığı ilə\nGet-WinEvent -FilterHashtable @{LogName='System'; Id=6005,6006,1074; StartTime='2026-11-18 12:00'; EndTime='2026-11-18 13:00'}\n\n# EventData sahəsinə görə (XPath)\nGet-WinEvent -LogName Security -FilterXPath \"*[System[EventID=4624] and EventData[Data[@Name='TargetUserName']='a.karimova']]\"\n\n# sahələri oxumaq\n(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 1).ToXml()",
          note="Security kanalını oxumaq üçün PowerShell-i administrator kimi açmaq lazımdır.", kind="warn"),
        S("wevtutil: komanda sətrində",
          "wevtutil Windows-un daxili alətidir:\n"
          "• wevtutil el : bütün kanalların siyahısı.\n"
          "• wevtutil gl <kanal> : kanalın xassələri (ölçü, retention, açıq/söndürülü).\n"
          "• wevtutil qe <kanal> /q:\"XPath\" /c:5 /rd:true /f:text : sorğu (rd:true ən yenidən başlayır).\n"
          "• wevtutil epl <kanal> <fayl> : ixrac.\n"
          "• wevtutil cl <kanal> : log-u SİLİR. Araşdırmada heç vaxt istifadə edilmir; hücumçunun log-da gördüyünüz bu əmri izləri silmək cəhdidir.",
          "wevtutil Event Viewer-in komanda sətri versiyasıdır.",
          code="wevtutil qe Security /q:\"*[System[(EventID=4625)]]\" /c:5 /rd:true /f:text",
          note="Hücum zəncirində \"wevtutil cl Security\" əmrini (məs. Sysmon 1-də) görsəniz, bu log silmə cəhdidir və Security 1102 ilə birlikdə yoxlanılır.", kind="soc"),
    ],
    [
        Q("q1", "Event Viewer filtrində \"4624,4625,-4634\" yazılıb. Nə göstəriləcək?",
          ["Yalnız 4634", "4624 və 4625; 4634 istisna olunur", "4624-dən 4634-ə qədər bütün ID-lər", "Heç nə: sintaksis səhvdir"], 1,
          "Vergül siyahını, \"-\" işarəsi isə istisnanı bildirir. Aralıq \"4670-4672\" kimi yazılır."),
        Q("q2", "Hansı sorğu böyük log-da ən sürətli işləyir?",
          ["Get-WinEvent -LogName Security | Where-Object Id -eq 4625", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625}",
           "Get-EventLog -LogName Security | Where-Object EventID -eq 4625", "Hamısı eyni sürətdədir"], 1,
          "FilterHashtable filtri Windows-un özünə ötürür, yalnız uyğun hadisələr qaytarılır. Where-Object əvvəlcə bütün log-u oxuyur."),
        Q("q3", "Saxlanmış C:\\IR\\Security.evtx faylını PowerShell-də necə oxumaq olar?",
          ["Get-Content C:\\IR\\Security.evtx", "Get-WinEvent -Path C:\\IR\\Security.evtx", "Get-EventLog -Path C:\\IR\\Security.evtx", "notepad C:\\IR\\Security.evtx"], 1,
          "Get-WinEvent -Path .evtx faylını oxuyur. EVTX ikili formatdır, Get-Content və Notepad onu oxuya bilmir. Get-EventLog-un -Path parametri yoxdur."),
        Q("q4", "Araşdırma zamanı hansı wevtutil əmri İSTİFADƏ EDİLMƏMƏLİDİR?",
          ["wevtutil gl Security", "wevtutil qe Security /c:5 /rd:true /f:text", "wevtutil cl Security", "wevtutil epl Security C:\\IR\\Security.evtx"], 2,
          "wevtutil cl log-u silir və sübutu məhv edir. Digərləri yalnız oxuyur və ya surət çıxarır."),
    ],
)

# ---------------------------------------------------------------- 10. Central collection

COLLECTION = L(
    "collection", "Log-ların mərkəzləşdirilməsi: WEF, agentlər və SIEM",
    "Yerli log məhduddur: üzərinə yazılır, silinə bilər və başqa kompüterlərlə müqayisə olunmur. Ona görə hadisələr Windows Event Forwarding və ya agentlərlə mərkəzi SIEM-ə göndərilir.",
    [
        S("Niyə yerli log kifayət deyil?",
          "• Ölçü: 20 MB Security log-u bir neçə gündən sonra üzərinə yazılır.\n"
          "• Bütövlük: admin hüququ qazanan hücumçu yerli log-u silə bilər. Mərkəzdəki surət isə qalır.\n"
          "• Korrelyasiya: hücum bir kompüterdə başlayıb başqasına keçir. Bunu görmək üçün bütün mənbələr bir yerdə olmalıdır.\n"
          "• Sürət: SOC yüzlərlə kompüterə bir-bir qoşula bilməz.",
          "Hər evin öz jurnalı var, amma polis hamısını bir mərkəzdə görmək istəyir.",
          "Bankın hər filialı əməliyyatları gün sonunda mərkəzi ofisə göndərir: filialda kağız itsə də, mərkəzdə surət qalır."),
        S("Windows Event Forwarding (WEF) və agentlər",
          "Hadisələri toplamağın iki əsas yolu var:\n"
          "• Windows Event Forwarding (WEF): Windows-un daxili mexanizmi. Kompüterlər (source) seçilmiş hadisələri WinRM (HTTP 5985 / HTTPS 5986) ilə kolleksiya serverinə (WEC) göndərir, orada Forwarded Events kanalına yazılır. Abunələr (subscription) GPO ilə idarə olunur, əlavə proqram tələb etmir.\n"
          "• Agentlər: Splunk Universal Forwarder, Azure Monitor Agent (Microsoft Sentinel), Elastic Agent / Winlogbeat, Wazuh agent və s. Agent kanalları oxuyur, hadisələri SIEM-in formatına çevirib göndərir.\n"
          "İki yanaşma tez-tez birlikdə işlədilir: WEF hadisələri WEC-də toplayır, agent isə WEC-dən SIEM-ə göndərir.",
          "WEF poçt qutusuna məktub atmaqdır, agent isə məktubu evdən götürən kuryerdir.",
          table=[["Yanaşma", "Üstünlük", "Diqqət"],
                 ["WEF / WEC", "Windows-a daxildir, əlavə proqram yoxdur", "WEC serverinin ölçüsü və abunə filtrləri planlanmalıdır"],
                 ["SIEM agenti", "Zəngin parsing, birbaşa SIEM-ə, mərkəzi idarə", "Hər kompüterə quraşdırılır və yenilənməlidir"],
                 ["Yalnız yerli log", "Heç nə qurmaq lazım deyil", "Silinə və üzərinə yazıla bilər, korrelyasiya yoxdur"]]),
        S("Nəyi toplamaq lazımdır?",
          "Hər şeyi toplamaq baha və səs-küylüdür. Adətən prioritetlə başlanır:\n"
          "1. Security: autentifikasiya, proses, hesab və siyasət dəyişiklikləri.\n"
          "2. Sysmon/Operational: proses, şəbəkə, fayl, registry.\n"
          "3. PowerShell/Operational: 4103, 4104.\n"
          "4. System: servislər (7045), log silinməsi (104), yenidən başlatma.\n"
          "5. Defender/Operational, TaskScheduler/Operational, RDP kanalları.\n"
          "Domain controller-lər, serverlər və admin stansiyaları birinci növbədə əhatə olunur.\n"
          "Log-un gəlməsinin dayanması da siqnaldır: kompüter söndürülüb, agent işləmir və ya kimsə qəsdən dayandırıb.",
          "Əvvəlcə ən vacib qapılara kamera qoyulur, sonra qalanlarına.",
          note="SIEM-də \"son 24 saatda log göndərməyən kompüterlər\" yoxlaması sadə, amma çox faydalı monitorinqdir.", kind="soc"),
    ],
    [
        Q("q1", "WEF ilə toplanan hadisələr kolleksiya serverində hansı kanalda görünür?",
          ["Security", "Forwarded Events", "Application", "Setup"], 1,
          "WEC serverində toplanan hadisələr standart olaraq Forwarded Events kanalına yazılır."),
        Q("q2", "Hücumçu WS-FIN-07-də Security log-unu sildi (1102). Bu kompüterin hadisələri SIEM agenti ilə göndərilirdisə, nə olar?",
          ["Bütün sübut itib", "Silinmədən əvvəl göndərilmiş hadisələr SIEM-də qalır, 1102 hadisəsinin özü də göndərilə bilər",
           "SIEM-dəki surət də avtomatik silinir", "Agent hücumçunu bloklayır"], 1,
          "Mərkəzi toplamanın əsas üstünlüklərindən biri budur: yerli silmə mərkəzdəki surətə təsir etmir."),
        Q("q3", "WEF hadisələri hansı protokolla göndərir?",
          ["SMB 445", "WinRM (HTTP 5985 / HTTPS 5986)", "RDP 3389", "Syslog UDP 514"], 1,
          "Windows Event Forwarding WinRM üzərindən işləyir: HTTP 5985 və ya HTTPS 5986."),
    ],
)

LESSONS = (WHY, EVTX, CHANNELS, ANATOMY, LEVELS, PROVIDERS, AUDIT, TIME, READING, COLLECTION)

# ---------------------------------------------------------------- Lab: Event Viewer simulator on WS-FIN-07

LAB = (
    T("l1", "events", "Security log-da neçə uğursuz giriş (Event ID 4625) var? Rəqəm yazın.",
      "Security → Event IDs: 4625 filtri 3 hadisə göstərir: 12:37:40 və 12:37:52 (yerli vaxt; Logon Type 2, səhv parol, sonra uğurlu giriş) və 12:59:14 (Logon Type 7, ekran kilidini açarkən səhv parol). "
      "Hər üçü Keywords = Audit Failure, Level = Information-dır.",
      accept=("3", "üç", "uc"), hint="Sol paneldə Security-ni seçin, Event IDs xanasına 4625 yazın.", level="beginner"),
    T("l2", "events", "System log-unda Level = Error olan hadisə hansıdır?",
      "System → Level: Error filtri tək hadisə göstərir: Service Control Manager 7000, \"CDS PrintAgent\" servisi başlamadı. "
      "Bu Error-dur, amma təhlükəsizlik hadisəsi deyil: proqramın faylı yoxdur. Level təhlükə dərəcəsi demək deyil.",
      options=("Service Control Manager 7000: CDS PrintAgent servisi başlamadı", "EventLog 6006: log servisi dayandı",
               "DNS Client 1014: wpad.cdslab.example həll olunmadı", "User32 1074: yenidən başlatma"),
      correct=0, hint="System-i seçin və Level siyahısında yalnız Error-u işarələyin.", level="beginner"),
    T("l3", "events", "Sysmon hadisələri hansı kanalda yazılıb? Kanalın tam adını yazın.",
      "Sysmon öz kanalına yazır: Microsoft-Windows-Sysmon/Operational. Fayl adı Microsoft-Windows-Sysmon%4Operational.evtx-dir (Properties-də görünür).",
      accept=("Microsoft-Windows-Sysmon/Operational",), hint="Sol paneldə Applications and Services Logs qrupuna baxın.", level="beginner"),
    T("l4", "events", "Security-də powershell.exe-nin yaradıldığı 4688 hadisəsini tapın (Record ID 52103). XML-dəki SystemTime-ın saatını UTC ilə HH:MM:SS formatında yazın.",
      "Siyahı 12:51:02 göstərir, çünki Event Viewer yerli vaxtla (UTC+04:00, Bakı) işləyir. XML-də isə SystemTime=\"2026-11-18T08:51:02.148Z\": UTC 08:51:02.",
      accept=("08:51:02", "8:51:02", "08:51:02.148", "08:51:02 utc"), hint="Hadisəni seçin və Details → XML View-a keçin; \"Z\" UTC deməkdir.",
      level="intermediate"),
    T("l5", "events", "Həmin 4688 hadisəsində \"Process Command Line\" boşdur. Ən düzgün izah hansıdır?",
      "4688-də command line yalnız \"Include command line in process creation events\" siyasəti açılanda yazılır. Sahə var, amma boşdur: bu konfiqurasiya boşluğudur, silinmə əlaməti deyil. "
      "Eyni prosesin tam əmr sətrini Sysmon 1 göstərir.",
      options=("Hücumçu sahəni log-dan silib", "Bu kompüterdə \"Include command line in process creation events\" siyasəti açılmayıb",
               "PowerShell heç vaxt parametrlə işə düşmür", "Security log dolduğu üçün sahə yazılmayıb"),
      correct=1, hint="7-ci mövzu: audit siyasəti və əlavə parametrlər.", level="intermediate"),
    T("l6", "events", "Eyni powershell.exe-nin tam əmr sətri hansı kanalın hansı Event ID-sində görünür? Event ID-ni yazın.",
      "Microsoft-Windows-Sysmon/Operational, Event ID 1 (Process Create), Record 7723: CommandLine sahəsində \"powershell.exe -NoP -W Hidden -EncodedCommand ...\" görünür, ParentImage isə WINWORD.EXE-dir. "
      "Bir mənbədə olmayan məlumatı başqa mənbədə axtarmaq bu modulun əsas vərdişidir. -EncodedCommand-ın necə açıldığı W6-da öyrənilir.",
      accept=("1", "sysmon 1", "event id 1", "sysmon event id 1"), hint="Sysmon kanalında Event ID 1 və powershell sözü ilə axtarın.",
      level="intermediate"),
    T("l7", "events", "Security log-un xassələrinə baxın (Log properties). Bu kompüterdə yerli Security log neçə günlük tarixçə saxlayır?",
      "Security: Maximum 20 480 KB, Size 20 480 KB (dolu), rejim \"Overwrite events as needed\". Ən köhnə hadisə 16.11.2026 17:04 UTC-dir, yəni təxminən 1,5–2 gün. "
      "Bundan əvvəlki fəaliyyət yerli log-da artıq yoxdur: yalnız SIEM-ə göndərilmiş surətdə ola bilər.",
      options=("Təxminən 1,5–2 gün (16 noyabr axşamından)", "Təxminən 2 ay (sentyabrdan)", "Limitsiz: Security heç vaxt silinmir", "Yalnız son 30 dəqiqə"),
      correct=0, hint="Security üzərində \"Properties\" düyməsi: ölçü, rejim və ən köhnə hadisə.", level="intermediate"),
    T("l8", "events", "\\UpdSyncTask scheduled task-ının yaradılması hansı kanalda qeydə alınıb? (TaskScheduler/Operational-a da baxın.)",
      "Microsoft-Windows-TaskScheduler/Operational söndürülüdür (Properties: Enabled = No, 0 hadisə). Task yaradılması Security log-unda 4698 kimi yazılıb (Record 52105), "
      "çünki \"Other Object Access Events\" auditi açıqdır. Bir mənbə söndürülü olanda eyni fakt başqa mənbədə ola bilər.",
      accept=("Security", "security log", "security 4698"), level="advanced"),
    T("l9", "events", "Hansı sorğu WS-FIN-07-dəki bütün uğursuz giriş hadisələrini qaytarır?",
      "Security hadisələri Level 0-dır, ona görə Level=2 heç nə tapmaz. 4625 System-də yox, Security-dədir. Get-EventLog Sysmon kimi yeni kanalları oxumur və 4625 orada yoxdur. "
      "Düzgün: Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625}. Simulyatorda filtr qurduqca aşağıda uyğun Get-WinEvent sorğusu göstərilir.",
      options=("Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625}",
               "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; Level=2}",
               "Get-WinEvent -FilterHashtable @{LogName='System'; Id=4625}",
               "Get-EventLog -LogName 'Microsoft-Windows-Sysmon/Operational' -InstanceId 4625"),
      correct=0, level="advanced"),
)

# ---------------------------------------------------------------- SOC scenario

_AUDITPOL = """C:\\> auditpol /get /category:*
System audit policy
Category/Subcategory                      Setting
System
  Security State Change                   Success
  System Integrity                        Success and Failure
Logon/Logoff
  Logon                                   Success and Failure
  Logoff                                  Success
  Special Logon                           Success
  Other Logon/Logoff Events               No Auditing
Object Access
  File System                             No Auditing
  Other Object Access Events              Success and Failure
Detailed Tracking
  Process Creation                        Success
  Process Termination                     No Auditing
Policy Change
  Audit Policy Change                     No Auditing
  Authentication Policy Change            Success
Account Management
  User Account Management                 Success and Failure
  Security Group Management               Success"""

_REG = """C:\\> reg query HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit /v ProcessCreationIncludeCmdLine_Enabled
ERROR: The system was unable to find the specified registry key or value.

C:\\> reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging /v EnableScriptBlockLogging
    EnableScriptBlockLogging    REG_DWORD    0x1"""

_WEVTUTIL = """C:\\> wevtutil gl Security
name: Security
enabled: true
type: Admin
logging:
  logFileName: %SystemRoot%\\System32\\Winevt\\Logs\\Security.evtx
  retention: false
  autoBackup: false
  maxSize: 20971520

C:\\> wevtutil gl Microsoft-Windows-TaskScheduler/Operational
name: Microsoft-Windows-TaskScheduler/Operational
enabled: false
type: Operational

PS> (Get-WinEvent -LogName Security -MaxEvents 1 -Oldest).TimeCreated
16 noyabr 2026 21:04:12"""

_EVENT = """PS> (Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} | ? { $_.Properties[5].Value -like '*powershell.exe' }).ToXml()
<Event ...>
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" ... />
    <EventID>4688</EventID>
    <Version>2</Version>
    <TimeCreated SystemTime="2026-11-18T08:51:02.1480000Z" />
    <EventRecordID>52103</EventRecordID>
    <Channel>Security</Channel>
    <Computer>WS-FIN-07.cdslab.example</Computer>
  </System>
  <EventData>
    <Data Name="SubjectUserName">a.karimova</Data>
    <Data Name="NewProcessName">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
    <Data Name="CommandLine"></Data>
    <Data Name="ParentProcessName">C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE</Data>
  </EventData>
</Event>

Sysmon/Operational, Event ID 1, Record 7723:
UtcTime: 2026-11-18 08:51:02.152
Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe
CommandLine: powershell.exe -NoP -W Hidden -EncodedCommand JABkACAAPQAgAEoAbwBpAG4ALQBQAGEAdABoACAA...
ParentImage: C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"""

_TIME = """C:\\> w32tm /query /status
Leap Indicator: 0(no warning)
Stratum: 4 (secondary reference - syncd by (S)NTP)
ReferenceId: 0x0A140A0A (source IP:  10.20.10.10)
Last Successful Sync Time: 18.11.2026 12:31:40
Source: DC-01.cdslab.example
Poll Interval: 10 (1024s)

C:\\> tzutil /g
Azerbaijan Standard Time"""

SOC = Soc(
    title="WS-FIN-07: araşdırmadan əvvəl log hazırlığının yoxlanması",
    brief="18.11.2026, 09:05 UTC. Firewall alerti: WS-FIN-07 (10.20.30.47) 08:55 UTC-dən bəri hər ~60 saniyədən bir 198.51.100.23:443 ünvanına qoşulur. "
          "Tier 2 analitiki tam araşdırmadan əvvəl sizdən qısa yoxlama istəyir: bu kompüterin log-ları nəyi göstərə bilir, harada boşluq var və vaxtlar etibarlıdırmı?\n"
          "İstifadəçi (a.karimova) telefonda deyir: \"Təxminən 12:50-də e-poçtdakı fakturanı açdım, ekran bir anlıq qaraldı.\"\n"
          "Aşağıda IT-nin uzaqdan topladığı çıxışlar var. Bu modulda məqsəd hücumu tam araşdırmaq deyil (o, sonrakı modullardadır): mənbələri, boşluqları və vaxtı düzgün qiymətləndirmək.",
    evidence=(
        ("Audit siyasəti (auditpol)", _AUDITPOL),
        ("Registry: command line və Script Block Logging", _REG),
        ("Log xassələri (wevtutil, Get-WinEvent)", _WEVTUTIL),
        ("powershell.exe: Security 4688 və Sysmon 1", _EVENT),
        ("Vaxt sinxronizasiyası", _TIME),
    ),
    tasks=(
        T("s1", "evidence", "İstifadəçi \"12:50 civarı\" deyir, 4688 isə SystemTime 08:51:02Z göstərir. Bu vaxtlar barədə ən düzgün nəticə hansıdır?",
          "Kompüter Bakı vaxtındadır (Azerbaijan Standard Time, UTC+04:00). 08:51:02 UTC = 12:51:02 yerli: istifadəçinin sözü ilə uyğundur. Vaxtlar ziddiyyət təşkil etmir.",
          options=("Uyğundur: 08:51 UTC Bakıda 12:51-dir", "Uyğun deyil: istifadəçi 4 saat səhv deyir",
                   "Kompüterin saatı 4 saat geri qalır", "SystemTime yerli vaxtdır, ona görə müqayisə olunmur"),
          correct=0),
        T("s2", "evidence", "4688-də CommandLine boşdur. Sübutlara görə səbəb nədir?",
          "reg query ProcessCreationIncludeCmdLine_Enabled dəyərini tapmır: siyasət heç vaxt açılmayıb. Bu konfiqurasiya boşluğudur, log-un dəyişdirilməsi deyil.",
          options=("Hücumçu log-u redaktə edib", "ProcessCreationIncludeCmdLine_Enabled parametri təyin olunmayıb",
                   "Process Creation auditi söndürülüb", "Security log doludur"),
          correct=1),
        T("s3", "evidence", "Əmr sətrini hansı mənbədən almaq olar? Kanal və Event ID-ni yazın (məs. \"Sysmon 1\").",
          "Sysmon/Operational Event ID 1 (Record 7723) CommandLine sahəsini göstərir. Script Block Logging də açıqdır (EnableScriptBlockLogging = 1), yəni PowerShell/Operational 4104-də kodun mətni olacaq.",
          accept=("Sysmon 1", "Sysmon Event ID 1", "Microsoft-Windows-Sysmon/Operational 1", "Sysmon/Operational 1", "Sysmon EID 1")),
        T("s4", "evidence", "Security log: 20 MB, \"Overwrite events as needed\", ən köhnə hadisə 16.11.2026 21:04 (yerli). Hücumun ilk izi 10 noyabra aid olsaydı, yerli Security log-da onu tapmaq olardımı?",
          "retention: false + autoBackup: false = Overwrite. Ən köhnə hadisə 16 noyabrdır, ondan əvvəlki hadisələrin üzərinə yazılıb. 10 noyabr fəaliyyəti yalnız SIEM-ə göndərilmiş surətdə ola bilər.",
          options=("Xeyr: o tarix üzərinə yazılıb, yalnız mərkəzi surətdə (SIEM) ola bilər", "Bəli: Security heç vaxt silinmir",
                   "Bəli, amma yalnız Forwarded Events kanalında", "Xeyr, çünki Security log söndürülüb"),
          correct=0),
        T("s5", "evidence", "auditpol-a görə hansı alt kateqoriya söndürülüb ki, audit siyasətinin dəyişdirilməsi (4719) heç yerdə görünməyəcək? Alt kateqoriyanın adını yazın.",
          "\"Audit Policy Change: No Auditing\". Hücumçu audit siyasətini dəyişsə, bu kompüterdə 4719 yazılmayacaq. Bu, tövsiyə siyahısına daxil edilməlidir (W9).",
          accept=("Audit Policy Change",)),
        T("s6", "evidence", "TaskScheduler/Operational söndürülüdür. Scheduled task yaradılmasını hansı Security Event ID ilə axtaracaqsınız?",
          "\"Other Object Access Events: Success and Failure\" açıqdır, ona görə task yaradılması Security 4698 kimi yazılır. Bir mənbənin yoxluğu faktın yoxluğu demək deyil.",
          accept=("4698", "Security 4698", "Event ID 4698")),
        T("s7", "evidence", "Bu kompüterin saatına etibar etmək olarmı?",
          "w32tm: mənbə DC-01.cdslab.example, son uğurlu sinxronizasiya 12:31:40 (yerli), Stratum 4, xəbərdarlıq yoxdur. System log-da da Time-Service 35 var. Saat domenlə sinxrondur.",
          options=("Bəli: domain controller ilə sinxronlaşıb, son sinxronizasiya bu gündür", "Xeyr: Stratum 4 saatın səhv olduğunu göstərir",
                   "Xeyr: vaxt zonası UTC deyil", "Yoxlamaq mümkün deyil"),
          correct=0),
    ),
    conclusion="Qısa analitik qeydi yazın: hansı mənbələr işləyir və nəyi göstərir, hansı boşluqlar var (nə yazılmır və niyə), vaxtlar etibarlıdırmı, və 3–4 konkret tövsiyə.",
    model_answer="WS-FIN-07 log hazırlığı (bütün vaxtlar UTC; kompüter UTC+04:00-dadır).\n"
                 "İşləyən mənbələr: Security (Logon, Process Creation, Other Object Access Events açıqdır), Sysmon/Operational (proses əmr sətri, şəbəkə, fayl), "
                 "PowerShell/Operational (Script Block Logging açıqdır, 4104-də kodun mətni olacaq), System.\n"
                 "Boşluqlar: 4688-də command line yoxdur (ProcessCreationIncludeCmdLine_Enabled təyin olunmayıb), əvəzində Sysmon 1 istifadə olunur. "
                 "Audit Policy Change söndürülüb: 4719 yazılmır. TaskScheduler/Operational söndürülüb: task yaradılması üçün Security 4698-ə baxılacaq. "
                 "Security log 20 MB və overwrite rejimindədir: yerli tarixçə 16.11 21:04 (yerli) tarixindən başlayır, ondan əvvəlki hadisələr yalnız SIEM-də ola bilər.\n"
                 "Vaxt: saat DC-01 ilə sinxrondur (son sinxronizasiya 08:31:40 UTC). İstifadəçinin \"12:50\" sözü 08:50–08:51 UTC hadisələri ilə uyğundur (WINWORD 08:50:48, powershell 08:51:02).\n"
                 "Tövsiyələr: 1) GPO ilə 4688 command line-ı açmaq; 2) Audit Policy Change (Success) auditini açmaq; 3) Security log ölçüsünü artırmaq (məs. 512 MB–1 GB) və hadisələrin SIEM-ə göndərildiyini yoxlamaq; "
                 "4) TaskScheduler/Operational kanalını açmaq; 5) araşdırma üçün Security, Sysmon və PowerShell log-larını wevtutil epl ilə ixrac edib hash-lərini qeyd etmək. "
                 "Növbəti addım: WINWORD.EXE → powershell.exe zəncirini və 198.51.100.23 bağlantılarını araşdırmaq (W5–W8).",
    key_points=(
        "Vaxtlar UTC-yə gətirilib və vaxt zonası açıq yazılıb (UTC+04:00).",
        "4688 command line boşluğu konfiqurasiya səbəbi ilə izah olunub, alternativ mənbə (Sysmon 1) göstərilib.",
        "Söndürülü audit (Audit Policy Change) və söndürülü kanal (TaskScheduler/Operational) qeyd olunub.",
        "Security log-un saxlama müddəti (təxminən 1,5–2 gün) və SIEM-in rolu qeyd olunub.",
        "Saat sinxronizasiyası yoxlanılıb.",
        "Ən azı 3 konkret tövsiyə verilib.",
    ),
    level="beginner",
    solution=(
        ("Yanaşma", "Bu ssenaridə sual \"hücum olubmu?\" deyil, \"bu kompüterin log-larına nə qədər etibar edə bilərəm və nəyi orada tapa bilərəm?\" sualıdır. "
                    "Təcrübəli analitik araşdırmaya başlamazdan əvvəl beş şeyi yoxlayır: hansı audit açıqdır, hansı kanallar işləyir, log nə qədər geriyə gedir, vaxt zonası və saat düzgündürmü, hansı əlavə mənbələr var (Sysmon, PowerShell)."),
        ("Sübutların oxunması", "• auditpol: Logon, Process Creation və Other Object Access Events açıqdır; Audit Policy Change, File System və Process Termination söndürülüb.\n"
                                "• reg query: command line parametri yoxdur, Script Block Logging = 1.\n"
                                "• wevtutil gl Security: retention false, autoBackup false, maxSize 20971520 (20 MB) → Overwrite rejimi. Ən köhnə hadisə 16.11 21:04 yerli.\n"
                                "• TaskScheduler/Operational: enabled false.\n"
                                "• 4688 və Sysmon 1 eyni prosesi göstərir: 08:51:02.148 və 08:51:02.152 UTC. Birində command line yoxdur, digərində var.\n"
                                "• w32tm: mənbə DC-01, bu gün sinxronlaşıb; tzutil: Azerbaijan Standard Time (UTC+04:00)."),
        ("Tapıntılar", "1. Vaxtlar ardıcıl və etibarlıdır; istifadəçinin sözü log-la uyğundur.\n"
                       "2. Command line boşluğu var, amma Sysmon bunu kompensasiya edir.\n"
                       "3. Audit siyasəti dəyişiklikləri görünməz qalır (Audit Policy Change söndürülüb).\n"
                       "4. Task Scheduler-in öz log-u yoxdur, Security 4698 isə var.\n"
                       "5. Yerli Security tarixçəsi qısadır (≈1,5–2 gün): uzun müddətli araşdırma SIEM-ə əsaslanmalıdır."),
        ("Tez-tez edilən səhvlər", "• 08:51 UTC ilə 12:50 yerli vaxtı ziddiyyət saymaq və istifadəçinin yalan dediyini düşünmək.\n"
                                   "• Boş CommandLine-ı \"hücumçu sildi\" kimi şərh etmək: əvvəlcə konfiqurasiyanı yoxlayın.\n"
                                   "• TaskScheduler/Operational boş olduğuna görə \"task yaradılmayıb\" demək.\n"
                                   "• Log-u \"təmizləyib yenidən yığmaq\" və ya Clear etmək: bu sübutu məhv edir."),
        ("Alternativ izahlar", "• Command line boşdursa və registry parametri təyin olunubsa, onda sahənin boş olması daha ciddi sual doğurardı (məs. siyasət sonradan dəyişdirilib). Burada isə parametr ümumiyyətlə yoxdur.\n"
                               "• Saat sinxron olmasaydı (məs. son sinxronizasiya həftələr əvvəl), bütün vaxtlara fərq düzəlişi tətbiq etmək lazım gələrdi."),
        ("Tövsiyə olunan nəticə", "Log mənbələri araşdırma üçün kifayətdir (Security + Sysmon + PowerShell), vaxtlar etibarlıdır (UTC+04:00, DC-01 ilə sinxron). "
                                  "Boşluqlar: 4688 command line, Audit Policy Change, TaskScheduler/Operational, qısa Security tarixçəsi. "
                                  "Tövsiyə: command line və Audit Policy Change auditini açmaq, Security ölçüsünü artırmaq, SIEM-ə göndərilməni yoxlamaq, log-ları ixrac edib hash-ləmək. "
                                  "Araşdırma WINWORD → powershell zənciri ilə davam etməlidir."),
    ),
)

# ---------------------------------------------------------------- Real-tool tasks (own Windows computer, self-reported, no XP)

EXT = (
    X("x1", "Event Viewer", "Event Viewer ilə tanışlıq: kanallar, xassələr, filtr və XML",
      ("Windows 10/11 kompüteri. Windows yoxdursa, Microsoft-un pulsuz Windows 11 qiymətləndirmə virtual maşınından (developer evaluation VM) istifadə edə bilərsiniz.",
       "Security log-u görmək üçün administrator hüququ lazımdır. İş kompüterində yalnız IT-nin icazəsi ilə işləyin."),
      (("do", "Win + R → eventvwr.msc → Enter."),
       ("look", "Sol paneldə Windows Logs qovluğunu açın: Application, Security, Setup, System, Forwarded Events."),
       ("do", "System üzərində sağ klik → Properties. Log path, Maximum log size və \"When maximum event log size is reached\" seçimini qeyd edin. Heç nəyi dəyişməyin, Cancel basın."),
       ("do", "System seçili ikən sağ paneldə \"Filter Current Log...\" → Event IDs: 6005,6006,1074 → OK."),
       ("look", "Son yenidən başlatmanı tapın: 1074 (kim və niyə), 6006 (log servisi dayandı), 6005 (yenidən başladı)."),
       ("do", "Bir hadisəni seçin → aşağıda Details tabı → XML View. TimeCreated SystemTime-ı \"Logged\" vaxtı ilə müqayisə edin."),
       ("do", "Applications and Services Logs → Microsoft → Windows → PowerShell → Operational kanalını açın və hadisə sayına baxın."),
       ("do", "Sağ paneldə \"Clear Filter\" basın.")),
      "Siz System log-unda son yenidən başlatmanı (1074/6006/6005) tapırsınız, XML-də SystemTime-ın UTC olduğunu və Event Viewer-in yerli vaxt göstərdiyini görürsünüz. Log xassələrində maksimum ölçünü və saxlama rejimini bilirsiniz.",
      ("Windows Logs-dakı 5 kanalı tapdım", "System log-un maksimum ölçüsünü və saxlama rejimini qeyd etdim",
       "6005/6006/1074 filtri ilə son yenidən başlatmanı tapdım", "XML View-da SystemTime ilə Logged vaxtını müqayisə etdim",
       "PowerShell/Operational kanalını tapdım"),
      "Heç bir parametri dəyişməyin və \"Clear Log\" düyməsinə basmayın. Ekran Windows versiyasına və dilinə görə bir az fərqli ola bilər."),
    X("x2", "PowerShell", "Get-WinEvent ilə kanalları və hadisələri oxumaq",
      ("Windows PowerShell 5.1 və ya PowerShell 7. Security üçün \"Run as administrator\".",),
      (("cmd", "Get-WinEvent -ListLog * | Where-Object RecordCount -gt 0 | Sort-Object RecordCount -Descending | Select-Object -First 15 LogName, RecordCount, MaximumSizeInBytes, LogMode, IsEnabled"),
       ("look", "Hansı kanallarda ən çox hadisə var? LogMode Circular = Overwrite events as needed."),
       ("cmd", "Get-WinEvent -ListLog Microsoft-Windows-TaskScheduler/Operational | Format-List LogName, IsEnabled, RecordCount"),
       ("cmd", "Get-WinEvent -FilterHashtable @{LogName='System'; Id=6005,6006,1074} -MaxEvents 6 | Format-Table TimeCreated, Id, ProviderName -AutoSize"),
       ("cmd", "(Get-WinEvent -FilterHashtable @{LogName='System'; Id=6005} -MaxEvents 1).ToXml()"),
       ("look", "ToXml() çıxışında SystemTime-ı tapın və TimeCreated ilə müqayisə edin."),
       ("cmd", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 3 | Format-List TimeCreated, Id, Message   # admin"),
       ("cmd", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; Level=4} -MaxEvents 1   # admin; nə qaytarır?")),
      "Kanalların siyahısını, ölçülərini və TaskScheduler/Operational-ın vəziyyətini görürsünüz. Son yenidən başlatma hadisələrini oxuyursunuz. Sonuncu əmr \"No events were found\" qaytarır, çünki Security hadisələri Level 0-dır.",
      ("Ən çox hadisəsi olan kanalları gördüm", "TaskScheduler/Operational-ın açıq və ya söndürülü olduğunu yoxladım",
       "FilterHashtable ilə 6005/6006/1074 hadisələrini oxudum", "ToXml() ilə SystemTime-ı gördüm",
       "Level=4 filtrinin Security hadisələrini niyə tapmadığını başa düşdüm"),
      "Get-WinEvent yalnız oxuyur, sistemdə heç nə dəyişmir. PowerShell 7-də Get-EventLog yoxdur, Get-WinEvent isə hər iki versiyada var."),
    X("x3", "wevtutil + auditpol", "Log və audit siyasətinin inventarı (yalnız oxumaq)",
      ("Administrator kimi açılmış CMD.", "Yalnız öz kompüterinizdə və ya icazəli test maşınında."),
      (("cmd", "wevtutil el | find /c /v \"\""),
       ("look", "Kompüterdə neçə kanal qeydiyyatdadır?"),
       ("cmd", "wevtutil gl Security"),
       ("look", "maxSize, retention və autoBackup dəyərlərindən saxlama rejimini müəyyən edin (2-ci mövzudakı cədvəl)."),
       ("cmd", "auditpol /get /category:*"),
       ("look", "Logon, Process Creation, Other Object Access Events və Audit Policy Change alt kateqoriyalarının vəziyyətini qeyd edin."),
       ("cmd", "reg query HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit /v ProcessCreationIncludeCmdLine_Enabled"),
       ("cmd", "w32tm /query /status"),
       ("cmd", "wevtutil qe System /q:\"*[System[(EventID=6005)]]\" /c:1 /rd:true /f:text")),
      "Kompüterinizin \"log pasportu\" alınır: kanal sayı, Security log-un ölçüsü və rejimi, audit siyasəti, command line parametri və vaxt mənbəyi. Bunlar SOC ssenarisindəki yoxlamanın eynisidir.",
      ("Kanal sayını öyrəndim", "Security log-un saxlama rejimini müəyyən etdim", "4 audit alt kateqoriyasının vəziyyətini qeyd etdim",
       "Command line parametrinin olub-olmadığını yoxladım", "Vaxt mənbəyini yoxladım"),
      "Bütün əmrlər yalnız oxuyur. auditpol /set, wevtutil sl və wevtutil cl əmrlərini işlətməyin: onlar sistemi dəyişir və ya log-u silir. Ev kompüterlərində audit siyasətinin çoxu \"No Auditing\" ola bilər: bu normaldır.",
      required=False),
)

FAQ = (
    ("Event Viewer niyə vaxtı XML-dəkindən fərqli göstərir?",
     "XML-də SystemTime UTC-dir, Event Viewer isə onu kompüterin vaxt zonasına çevirib göstərir. Bakıda fərq +4 saatdır."),
    ("Security log-u niyə aça bilmirəm?",
     "Security kanalını oxumaq üçün administrator və ya \"Manage auditing and security log\" hüququ lazımdır. Event Viewer-i və ya PowerShell-i \"Run as administrator\" ilə açın."),
    ("Sysmon kanalı mənim kompüterimdə niyə yoxdur?",
     "Sysmon Windows-a daxil deyil, ayrıca quraşdırılır (Sysinternals). Kanal yalnız quraşdırmadan sonra yaranır. Sysmon W7-də öyrənilir."),
    ("Error səviyyəli hadisələri görəndə narahat olmalıyam?",
     "Mütləq deyil. Level komponentin texniki vəziyyətidir: 7000 kimi Error-lar çox vaxt adi konfiqurasiya problemləridir. Təhlükə kontekstlə qiymətləndirilir."),
    ("Log-u təmizləsəm kompüter sürətlənər?",
     "Xeyr, log-lar sürətə praktiki təsir etmir. İş mühitində log-u təmizləmək isə sübutu məhv edir və Security 1102 / System 104 kimi qeydə alınır."),
    ("Get-EventLog və Get-WinEvent arasında fərq nədir?",
     "Get-EventLog köhnədir: yalnız klassik log-ları oxuyur və PowerShell 7-də yoxdur. Get-WinEvent bütün kanalları və .evtx fayllarını oxuyur, FilterHashtable və XPath dəstəkləyir."),
    ("Simulyatordakı hadisələr realdır?",
     "Xeyr. Hadisələr CDS Lab Corp ssenarisi üçün yaradılıb: Windows-un formatına uyğundur, amma SID-lər, GUID-lər, hash-lər, IP və domenlər uydurmadır. Heç bir real sistemə sorğu getmir."),
)

MODULE = TrackModule(
    key="win-architecture", num=1, category="basics",
    title="Windows Logging Architecture", title_az="Windows log arxitekturası", icon="🪟",
    summary="Event Viewer, kanallar və provider-lər, EVTX faylları, event strukturu, audit siyasəti, vaxt, logların toplanması və saxlanması.",
    lessons=LESSONS, faq=FAQ, lab=LAB, soc=SOC, ext=EXT, events=WS_FIN_07,
    real_tools=(
        ("Event Viewer", "eventvwr.msc", "Kanallar, filtr, XML View, Log Properties"),
        ("PowerShell", "Get-WinEvent -ListLog * | Sort-Object RecordCount -Descending | Select -First 15 LogName, RecordCount, LogMode",
         "Kanallar, hadisə sayı, saxlama rejimi"),
        ("PowerShell (admin)", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 10", "Son uğursuz girişlər"),
        ("CMD (admin)", "wevtutil gl Security", "Ölçü, retention, autoBackup"),
        ("CMD (admin)", "auditpol /get /category:*", "Audit siyasəti"),
    ),
    platform=(("Log Explorer: Windows hadisələri", "/logs"), ("Qısa mövzu: Windows Event Logs", "/learning/topics/windows-logs")),
)

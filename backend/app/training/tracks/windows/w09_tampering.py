"""Windows Event Logs, module 9: Log Tampering and Audit Policies (1102/104, record-id and time gaps, 4719 and audit
policy, Defender tampering 5001/5007, Sysmon/agent tampering, central logging, an audit baseline and the investigation of
a cleared host). Detection-oriented: every evasion step is described by the trace it leaves and how to recover."""
from __future__ import annotations

from app.training.tracks.build import L, Q, S, T, X
from app.training.tracks.engine import Soc, TrackModule
from app.training.tracks.windows.srv_fs_01_tampering import SRV_FS_01_TAMPERING

# ---------------------------------------------------------------- 1. Overview

OVERVIEW = L(
    "tampering-overview", "İzlərin silinməsi və müdafiənin zəiflədilməsi",
    "Hücumçular işlərini bitirəndə və ya aşkarlanmaqdan qorxanda izləri silir (T1070 Indicator Removal) və müdafiəni zəiflədir (T1562 Impair Defenses): logları təmizləyir, audit siyasətini söndürür, antivirusu dayandırır. Paradoks: bu hərəkətlərin özü ən etibarlı siqnallardandır — qanuni səbəbi nadir olur.",
    [
        S("Hərəkətlər və izlər",
          "Əsas texnikalar:",
          "Oğru barmaq izlərini silir: amma silinmiş, parıldayan masa da \"burada kimsə olub\" deyir.",
          table=[["Hərəkət", "MITRE", "İz"],
                 ["Security logunu təmizləmək", "T1070.001", "Security 1102 (yeni logun ilk qeydi)"],
                 ["Digər logları təmizləmək", "T1070.001", "System 104 (hansı log, kim)"],
                 ["Audit siyasətini söndürmək", "T1562.002", "Security 4719, sonra hadisə növlərinin yoxa çıxması"],
                 ["EventLog xidmətini dayandırmaq", "T1562.002", "1100, System 7036/7040, hadisə axınının kəsilməsi"],
                 ["Defender-i söndürmək", "T1562.001", "Defender 5001, 5007, 5010/5012"],
                 ["Sysmon/agenti dayandırmaq", "T1562.001", "Sysmon 4/16/255, SIEM-də heartbeat itkisi"],
                 ["Faylları silmək", "T1070.004", "Sysmon 23/26, 4104 Remove-Item, 4663"]]),
        S("Niyə yüksək dəqiqlikli siqnaldır?",
          "• Produksiya serverində Security logunu təmizləməyin demək olar ki, qanuni səbəbi yoxdur (log ölçüsü problemini ölçünü artırmaqla həll edirlər).\n"
          "• Audit siyasəti GPO ilə idarə olunur; əl ilə auditpol dəyişikliyi qeyri-adidir.\n"
          "• Defender konfiqurasiyası mərkəzdən (Intune/GPO) gəlir; serverdə əl ilə söndürmə qeyri-adidir.\n"
          "Ona görə 1102, 104 (Security/Sysmon/PowerShell logları üçün), 4719 və 5001 SIEM-də High/Critical alert olmalıdır.",
          "Bankda gecə kameranın söndürülməsi: texniki səbəb ola bilər, amma hər dəfə yoxlanılır."),
        S("Bu modulda: SRV-FS-01, 10:21–10:35 UTC",
          "W6-da svc_backup ilə SRV-FS-01-də fin_q4.zip hazırlanmışdı; W7-də o çıxarıldı; W8-də implant WS-FIN-07-də qalmağa çalışdı.\n"
          "W9: hücumçu svc_backup ilə (SRV-FS-01-də lokal admin) serverə yenidən PowerShell remoting edir və izləri silməyə çalışır. IR komandası serverə 10:35-də baxır: siz onun gördüyünü görəcəksiniz.",
          "Oğru evdən çıxmazdan əvvəl jurnalın səhifələrini cırır. Biz isə səhifələrin cırıldığını və hansıların qaldığını araşdırırıq.",
          note="Simulyatorda altı log var. Bəziləri təmizlənib, bəziləri yox: hər birinin Properties-inə (oldest event, records) baxın.", kind="tip"),
    ],
    [
        Q("q1", "Security logunun təmizlənməsini hansı hadisə göstərir?", ["104", "1102", "4719", "5001"], 1,
          "1102 The audit log was cleared — Security-nin özündə."),
        Q("q2", "System 104 nəyi göstərir?", ["Xidmət quraşdırıldı", "Security-dən başqa bir log təmizləndi (hansı log və kim)", "Audit dəyişdi", "Defender söndü"], 1,
          "104 System-də yazılır: The <log> log file was cleared."),
        Q("q3", "Niyə log təmizlənməsi yüksək dəqiqlikli siqnaldır?",
          ["Çünki tez-tez baş verir", "Produksiyada qanuni səbəbi nadirdir və hücumçu davranışına çox uyğundur", "Çünki avtomatik baş verir", "Çünki həmişə zərərsizdir"], 1,
          "Qanuni hallar azdır və adətən planlaşdırılır."),
        Q("q4", "Bu hadisə hansı MITRE texnikasıdır?",
          ["T1070.001", "T1562.002 Disable Windows Event Logging", "T1562.001", "T1053.005"], 1,
          "Audit siyasətinin söndürülməsi T1562.002-dir.",
          context="4719  System audit policy was changed.\n      Category: Detailed Tracking   Subcategory: Process Creation\n      Changes: Success removed, Failure removed"),
    ],
)

# ---------------------------------------------------------------- 2. 1102 and 104

CLEARING = L(
    "log-clearing", "1102 və 104: logun təmizlənməsi",
    "Log təmizləndikdə köhnə qeydlər yox olur, amma Windows bunu qeyd edir: Security üçün yeni logun ilk qeydi 1102, digər loglar üçün System-də 104. Bu hadisələr kimin (hesab, logon ID) və nə vaxt təmizlədiyini göstərir.",
    [
        S("Hadisələr",
          "• Security 1102 (provider Microsoft-Windows-Eventlog, Task \"Log clear\"): Subject — SID, hesab, domen, Logon ID. Təmizlənmiş Security logunun ilk qeydidir; EventRecordID yenidən 1-dən başlayır.\n"
          "• System 104: \"The <Channel> log file was cleared.\" — SubjectUserName, SubjectDomainName, Channel, BackupPath (təmizləmədən əvvəl nüsxə saxlanıbsa).\n"
          "• System logunun özü təmizlənəndə 104 yeni System logunun ilk qeydidir.\n"
          "Təmizləmə üsulları: wevtutil cl <log>, Clear-EventLog / [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.ClearLog, Event Viewer → Clear Log. Hamısı eyni izi qoyur.",
          "Jurnalın birinci səhifəsinə avtomatik yazılır: \"Əvvəlki səhifələri filankəs filan saatda cırdı.\"",
          code="Log Name: Security   Source: Microsoft-Windows-Eventlog   Event ID: 1102   Task: Log clear\nThe audit log was cleared.\nSubject:\n\tSecurity ID:\tCDSLAB\\svc_backup\n\tAccount Name:\tsvc_backup\n\tDomain Name:\tCDSLAB\n\tLogon ID:\t0x7C21A40"),
        S("Log xassələri: Properties",
          "Təmizlənmiş logu xassələrindən də tanımaq olar:\n"
          "• Oldest event çox yenidir (bir neçə dəqiqə əvvəl), halbuki digər loglar həftələr/aylar geri gedir.\n"
          "• Records (qeyd sayı) çox azdır; log ölçüsü 68 KB (boş logun minimumu).\n"
          "• EventRecordID 1-dən başlayır.\n"
          "SRV-FS-01-də Security logunun oldest event-i 10:24:10-dur və 11 qeyd var; System isə avqustdan başlayır.",
          "Bir jurnal qalındır və aylarla geri gedir, digəri təzə açılıb və cəmi bir neçə yazısı var: o, dəyişdirilib.",
          note="Log \"overwrite\" rejimində dolanda da köhnə qeydlər silinir, amma oldest event tədricən irəliləyir və 1102/104 yazılmır. Fərq: təmizlənmə ani və izli, dolma tədrici və izsizdir.", kind="tip"),
        S("Kim təmizləyə bilər?",
          "• Security logunu oxumaq/təmizləmək üçün \"Manage auditing and security log\" (SeSecurityPrivilege) hüququ lazımdır — adətən yalnız Administrators.\n"
          "• Digər logların icazələri kanal ACL-indən asılıdır; çoxu üçün admin lazımdır.\n"
          "• Admin olmayan istifadəçinin cəhdi \"Access is denied\" ilə bitir: 4688 wevtutil cl ... və 4689 Exit Status 0x5, log isə toxunulmaz qalır.\n"
          "Nəticə: 1102 görürsünüzsə, həmin hesab hostda admin hüququna malikdir — bu özü vacib tapıntıdır.",
          "Arxivin açarı yalnız müdirdədir: arxiv boşaldılıbsa, ya müdir, ya da müdirin açarını əldə etmiş kimsə edib."),
    ],
    [
        Q("q1", "Təmizləndikdən sonra Security logunun ilk qeydi hansıdır?", ["4624", "1102 (EventRecordID 1)", "104", "4719"], 1,
          "1102 yeni logun ilk qeydidir."),
        Q("q2", "Bu hadisədən hansı nəticələr çıxır?",
          ["Windows PowerShell logu doldu", "svc_backup 10:24:09-da Windows PowerShell logunu təmizləyib; deməli bu hostda admin hüququ var", "PowerShell silinib", "Normal"], 1,
          "104 kim və hansı logu göstərir; təmizləmək admin tələb edir.",
          context="System  104  Microsoft-Windows-Eventlog  10:24:09\nThe Windows PowerShell log file was cleared.\nSubjectUserName: svc_backup  SubjectDomainName: CDSLAB  Channel: Windows PowerShell"),
        Q("q3", "Log dolma ilə təmizlənməni nə ayırır?",
          ["Heç nə", "Təmizlənmə 1102/104 yazır və oldest event birdən yenilənir; dolma isə izsiz, tədricən köhnə qeydləri əvəz edir", "Dolma 1102 yazır", "Təmizlənmə yalnız gecə olur"], 1,
          "Overwrite rejimi ən köhnə qeydləri sakitcə əvəz edir."),
        Q("q4", "Admin olmayan istifadəçi wevtutil cl Security işlətsə nə olur?",
          ["Log təmizlənir", "Access denied: 4689-da Exit Status 0x5, 1102 yazılmır", "Kompüter yenidən başlayır", "104 yazılır"], 1,
          "SeSecurityPrivilege olmadan Security təmizlənə bilməz."),
    ],
)

# ---------------------------------------------------------------- 3. Gaps

GAPS = L(
    "log-gaps", "Boşluqlar: EventRecordID, vaxt və EventLog xidməti",
    "Hər hücumçu logu tam təmizləmir: bəziləri EventLog xidmətini dayandırır, bəziləri xüsusi alətlərlə ayrı-ayrı qeydləri silir və ya logging-i müvəqqəti \"susdurur\". Bunları boşluqlarla tapmaq olar: qeyd nömrələrində, vaxtda və hadisə növlərində.",
    [
        S("EventRecordID",
          "EventRecordID hər logda ardıcıl artır (1, 2, 3, ...). Normalda boşluq olmur.\n"
          "• Ardıcıllıqda boşluq (… 5120, 5121, 5140 …): ayrı qeydlər silinib (evtx faylının birbaşa dəyişdirilməsi) — çox şübhəli.\n"
          "• Yenidən 1-dən başlama: təmizlənmə (1102/104 ilə).\n"
          "Qeyd: simulyatorda və SIEM-də siz çox vaxt filtrlənmiş dəst görürsünüz — orada boşluqlar normaldır. Boşluğu tam (filtrsiz) logda yoxlayın.",
          "Nömrələnmiş səhifələr: 41-dən sonra 47 gəlirsə, aradakı beş səhifə cırılıb.",
          code="Get-WinEvent -LogName Security -MaxEvents 5000 | Sort-Object RecordId |\n  ForEach-Object -Begin { $p = $null } -Process {\n    if ($p -and $_.RecordId -ne $p + 1) { '{0} -> {1}  ({2})' -f $p, $_.RecordId, $_.TimeCreated }\n    $p = $_.RecordId }"),
        S("EventLog xidməti",
          "• 1100 \"The event logging service has shut down\" (Security): xidmət dayandı. Normal: yenidən başlatma zamanı (1074 və 6006 ilə birlikdə).\n"
          "• 6005/6006 (System): xidmət başladı/dayandı — normal boot/shutdown.\n"
          "• Shutdown olmadan 1100 və ya 6006: şübhəli (T1562.002).\n"
          "• 1104 \"The security log is now full\": log dolub və \"do not overwrite\" rejimindədir — yeni hadisələr yazılmır.\n"
          "• 1105 \"Event log automatic backup\": arxivləmə rejimi.\n"
          "• EventLog xidmətinin thread-lərinin dayandırılması kimi daha incə üsullar log yazmır: boşluq yalnız vaxt və SIEM tərəfindən görünür.",
          "Kamera söndürüləndə ekranda \"söndürülür\" yazısı qalır; amma kimsə kabeli kəssə, sadəcə qara ekran olur."),
        S("Vaxt və növ boşluqları",
          "• Vaxt: aktiv serverdə Security hadisələri saniyələrlə gəlir; 20 dəqiqəlik sükut — sual.\n"
          "• Növ: 4688 birdən yox olur, amma 4624/4634 davam edir → audit subkateqoriyası söndürülüb (4719).\n"
          "• Mənbə: hostdan SIEM-ə hadisə axını kəsilir → agent, şəbəkə və ya xidmət problemi; yoxlanmalıdır.\n"
          "SRV-FS-01-də 10:24:39-dan sonra 4688 yoxdur, amma 4689, 4624, 4634, 5140 var: Process Creation söndürülüb, Process Termination isə yox.",
          "Səhər-axşam qapıdan keçənləri sayan sayğac birdən yalnız çıxanları saymağa başlayır: girişlərin sensoru söndürülüb.",
          note="Boşluq tapanda dəqiq intervalı qeyd edin: \"SRV-FS-01, 10:24:39-dan (4719) bərpaya qədər 4688 yoxdur\". Bu, hesabatda məlumat itkisinin sərhədidir.", kind="soc"),
    ],
    [
        Q("q1", "Tam (filtrsiz) Security logunda RecordId 5121-dən sonra 5140 gəlir. Bu nə deməkdir?",
          ["Normal", "Ayrı-ayrı qeydlər silinib ola bilər: evtx-in dəyişdirilməsi, çox şübhəli", "Log doldu", "Filtr"], 1,
          "Filtrsiz logda RecordId ardıcıl olmalıdır."),
        Q("q2", "Hansı vəziyyət daha şübhəlidir?",
          ["1074 + 6006 + 1100 (planlı restart)", "Restart olmadan 1100 (event logging service has shut down)", "6005 boot zamanı", "1105 arxiv"], 1,
          "Shutdown olmadan xidmətin dayanması T1562.002 əlamətidir."),
        Q("q3", "Bu müşahidə nəyi göstərir?",
          ["Server boşdur", "Process Creation auditi söndürülüb (4719), Process Termination aktivdir", "Log doldu", "Sysmon dayanıb"], 1,
          "Bir subkateqoriyanın yox olması audit dəyişikliyinə işarədir.",
          context="SRV-FS-01 Security, 10:24:40-dan sonra:\n  4689 var (auditpol.exe çıxdı)\n  4624, 4634, 5140 var\n  4688 yoxdur"),
    ],
)

# ---------------------------------------------------------------- 4. Audit policy and 4719

AUDIT = L(
    "audit-policy", "Audit siyasəti və 4719",
    "Security logunda nəyin yazılacağını audit siyasəti təyin edir: 10 kateqoriya və ~60 subkateqoriya, hər biri Success və/və ya Failure. Siyasət GPO ilə gəlir və auditpol ilə oxunur/dəyişdirilir. Dəyişiklik 4719 ilə qeyd olunur.",
    [
        S("Quruluş",
          "Əsas kateqoriyalar və SOC üçün vacib subkateqoriyalar:",
          "Qapıçıya verilən təlimat: \"girənləri yaz, çıxanları yaz, anbara girəni yaz\". Təlimatı dəyişsən, qapıçı yazmağı dayandırır.",
          table=[["Kateqoriya", "Subkateqoriya", "Hadisələr"],
                 ["Logon/Logoff", "Logon, Logoff, Special Logon, Account Lockout", "4624/4625, 4634, 4672, 4740"],
                 ["Account Logon", "Kerberos Authentication/Service Ticket, Credential Validation", "4768, 4769, 4771, 4776"],
                 ["Account Management", "User Account, Security Group Management", "4720, 4722–4738, 4728…"],
                 ["Detailed Tracking", "Process Creation, Process Termination", "4688, 4689"],
                 ["Object Access", "File Share, Detailed File Share, Other Object Access Events", "5140, 5145, 4698–4702"],
                 ["Policy Change", "Audit Policy Change", "4719, 4907"],
                 ["System", "Security System Extension, Security State Change", "4697, 4608"]]),
        S("4719",
          "\"System audit policy was changed\": Category, Subcategory, Subcategory GUID, Changes (Success added/removed, Failure added/removed).\n"
          "Vacib incəliklər:\n"
          "• Subject çox vaxt kompüter hesabıdır (SERVER$, SYSTEM) — dəyişikliyi LSA tətbiq edir. Kimin etdiyini auditpol.exe-nin 4688-indən (əgər hələ yazılırdısa), 4104-dən və həmin anda aktiv logon sessiyasından tapın.\n"
          "• GPO yenilənəndə (hər ~90 dəqiqə, gpupdate) domen siyasəti geri qayıdır: yeni 4719-lar \"Success added\" ilə. Hücumçunun dəyişikliyi müvəqqəti olur, amma boşluq qalır.\n"
          "• \"Audit: Force audit policy subcategory settings\" GPO-su açıq olmalıdır, yoxsa köhnə kateqoriya siyasəti subkateqoriyaları üstələyə bilər.\n"
          "• 4719 \"Audit Policy Change\" subkateqoriyası söndürülübsə yazılmır: onu da söndürən hücumçu sonrakı dəyişiklikləri gizlədə bilər.",
          "Təlimatın dəyişdirilməsini qapıçının özü yox, idarənin möhürü təsdiqləyir — kimin istədiyini isə qapı jurnalından tapırıq.",
          code="Audit Policy Change:\n\tCategory:\t\tDetailed Tracking\n\tSubcategory:\t\tProcess Creation\n\tSubcategory GUID:\t{0CCE922B-69AE-11D9-BED3-505054503030}\n\tChanges:\t\tSuccess removed, Failure removed"),
        S("auditpol ilə yoxlama",
          "Cari siyasəti oxumaq (admin, yalnız oxuyur):",
          "Qapıçının təlimat vərəqini oxumaq.",
          code="auditpol /get /category:*\nauditpol /get /subcategory:\"Process Creation\"\nauditpol /get /category:* /r | ConvertFrom-Csv | Where-Object { $_.'Inclusion Setting' -eq 'No Auditing' } |\n  Select-Object Subcategory",
          note="SRV-FS-01-də 10:24:39-da auditpol ilə iki subkateqoriya söndürülüb. Bərpa: gpupdate /force (və ya növbəti GPO yeniləməsi) və auditpol /get ilə yoxlama.", kind="soc"),
    ],
    [
        Q("q1", "4719-da Subject SRV-FS-01$ (SYSTEM) göstərilir. Dəyişikliyi kim edib?",
          ["SYSTEM — normal proses", "Bunu Subject demir: auditpol.exe-nin 4688-i (svc_backup, ana wsmprovhost.exe) və 4104 göstərir", "GPO", "Bilmək mümkün deyil"], 1,
          "4719-un Subject-i tez-tez kompüter hesabıdır; kontekst korrelyasiya ilə tapılır.",
          context="10:24:39.611  4688  auditpol.exe /set /subcategory:\"Process Creation\" /success:disable ...\n              Creator: svc_backup (Logon ID 0x7C21A40), Parent: wsmprovhost.exe\n10:24:39.680  4719  Subject: SRV-FS-01$  Process Creation: Success removed, Failure removed"),
        Q("q2", "İkinci auditpol (Other Object Access Events) üçün 4688 niyə yoxdur?",
          ["Hücumçu onu silib", "Birinci auditpol artıq Process Creation auditini söndürmüşdü", "auditpol 4688 yaratmır", "Log doldu"], 1,
          "Process Creation söndürüləndən sonra yeni proseslər 4688 yaratmır."),
        Q("q3", "Hücumçunun auditpol dəyişikliyi uzunmüddətli qalacaqmı?",
          ["Bəli, həmişəlik", "Adətən xeyr: GPO yenilənəndə domen siyasəti geri qayıdır (4719 Success added), amma aradakı boşluq qalır", "Yalnız restart-a qədər", "Heç vaxt tətbiq olunmur"], 1,
          "GPO periodik olaraq siyasəti yenidən tətbiq edir."),
        Q("q4", "Hansı subkateqoriya 4698/4702 (tapşırıqlar) üçün lazımdır?", ["Process Creation", "Other Object Access Events", "Logon", "File Share"], 1,
          "Scheduled task hadisələri Other Object Access Events-dədir."),
    ],
)

# ---------------------------------------------------------------- 5. Defender

DEFENDER = L(
    "defender-tampering", "Defender-in söndürülməsi: 5001, 5007 və Tamper Protection",
    "Hücumçular alət işlətməzdən və ya fayl yükləməzdən əvvəl antivirusu söndürür və ya istisnalar əlavə edir (T1562.001). Microsoft Defender bu dəyişiklikləri öz loguna yazır: Microsoft-Windows-Windows Defender/Operational.",
    [
        S("Hadisələr",
          "Defender/Operational-da əsas ID-lər:",
          "Mühafizəçinin öz jurnalı: \"saat 14:21-də mənə yatmağı əmr etdilər\".",
          table=[["ID", "Mənası"],
                 ["5001", "Real-time Protection söndürüldü"],
                 ["5000", "Real-time Protection yandırıldı"],
                 ["5007", "Konfiqurasiya dəyişdi: Old value / New value (registry yolu ilə)"],
                 ["5010 / 5012", "Spyware / virus skanı söndürüldü"],
                 ["5013", "Tamper Protection dəyişikliyi blokladı"],
                 ["1116 / 1117", "Zərərli proqram aşkarlandı / tədbir görüldü"],
                 ["2000 / 2001", "Signature yeniləndi / yeniləmə uğursuz"]]),
        S("5007-ni oxumaq",
          "5007 hər konfiqurasiya dəyişikliyini registry dəyəri kimi göstərir. Diqqət ediləcək dəyişikliklər:\n"
          "• ...\\Real-Time Protection\\DisableRealtimeMonitoring = 0x1.\n"
          "• ...\\Exclusions\\Paths\\<yol>, \\Extensions\\<uzantı>, \\Processes\\<exe>: istisna əlavə olunub — hücumçunun alətlərini saxladığı qovluq çox vaxt buradadır (C:\\Users\\Public, C:\\ProgramData\\...).\n"
          "• ...\\Spynet\\SpyNetReporting = 0 (cloud protection söndü), SubmitSamplesConsent.\n"
          "Mənbə: Set-MpPreference / Add-MpPreference (4104/4103), registry (Sysmon 13), GPO.",
          "Mühafizəçinin təlimatında \"bu otağa baxma\" sətri peyda olub: o otaqda nə saxlandığını yoxlamaq lazımdır.",
          code="Microsoft Defender Antivirus Configuration has changed.\n\tOld value: HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring = 0x0\n\tNew value: HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring = 0x1"),
        S("Tamper Protection və nəticələr",
          "Tamper Protection aktiv olanda Set-MpPreference və registry ilə Defender-in söndürülməsi bloklanır (5013) — hətta admin üçün. Serverlərdə və köhnə idarəetmə ssenarilərində tez-tez söndürülü qalır.\n"
          "Defender söndürüləndən sonra: hücumçunun növbəti alətləri aşkarlanmaya bilər, 1116 olmaması \"təmiz\" demək deyil.\n"
          "Bərpa: Set-MpPreference -DisableRealtimeMonitoring $false (və ya mərkəzi siyasət), Tamper Protection-ı yandırmaq, tam skan, istisnaları yoxlamaq.",
          "Mühafizəçinin \"yuxu\" əmrini yalnız mərkəzi idarə verə bilsin — yerli işçilər yox.",
          note="SRV-FS-01-də 10:21:59-da 5007 və 5001: 4104/4103-də eyni anda svc_backup-ın Set-MpPreference -DisableRealtimeMonitoring $true əmri var.", kind="soc"),
    ],
    [
        Q("q1", "Real-time Protection söndürüldüyünü hansı Defender hadisəsi göstərir?", ["5000", "5001", "1116", "2000"], 1,
          "5001 = RTP disabled."),
        Q("q2", "Bu 5007 nəyi göstərir?",
          ["Signature yeniləməsi", "C:\\Users\\Public\\Libraries qovluğu skandan istisna edilib — hücumçu alətləri üçün ola bilər", "Defender yandırıldı", "Normal"], 1,
          "İstisna əlavə edilməsi klassik T1562.001 üsuludur.",
          context="5007  New value: HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Users\\Public\\Libraries = 0x0"),
        Q("q3", "Tamper Protection nə edir?",
          ["Logları şifrələyir", "Defender parametrlərinin yerli dəyişdirilməsini (hətta admin tərəfindən) bloklayır, 5013 yazır", "Firewall-u idarə edir", "Faylları bərpa edir"], 1,
          "Mərkəzi idarə olunmayan dəyişiklikləri bloklayır."),
    ],
)

# ---------------------------------------------------------------- 6. Agents

AGENTS = L(
    "agent-tampering", "Sysmon, EDR və log agentlərinə müdaxilə",
    "Ağıllı hücumçu logları silmək əvəzinə onların yaranmasının və ya göndərilməsinin qarşısını alır: Sysmon-u dayandırır, SIEM agentini söndürür, firewall ilə SIEM-ə trafiki bloklayır, ETW provider-lərini susdurur. Bunları hostun içindən yox, kənardan (SIEM sağlamlıq monitorinqi) daha yaxşı görmək olar.",
    [
        S("Üsullar və izlər",
          "Tanımaq üçün:",
          "Kameranın özünü yox, kabelini kəsmək; ya da kamera işləyir, amma görüntü mərkəzə çatmır.",
          table=[["Üsul", "MITRE", "İz"],
                 ["Sysmon xidmətini dayandırmaq / silmək", "T1562.001", "Sysmon 4, System 7036/7045 əksinə, SIEM-də Sysmon axınının kəsilməsi"],
                 ["Sysmon konfiqurasiyasını dəyişmək", "T1562.001", "Sysmon 16"],
                 ["Driver-i çıxarmaq (fltMC unload)", "T1562.001", "4688 fltMC.exe, Sysmon 255"],
                 ["SIEM/WEF agentini dayandırmaq", "T1562.001", "7036 stopped, agent heartbeat itkisi"],
                 ["Firewall ilə SIEM-ə çıxışı bloklamaq", "T1562.004", "Firewall 2004/2006, 4946/4947; host loglar yazır, amma göndərmir"],
                 ["ETW provider-ini susdurmaq", "T1562.006", "Xüsusi hadisə adətən yoxdur; boşluq və EDR telemetriyası"]]),
        S("Kənardan monitorinq",
          "Hostda hər şey söndürülə bilər, ona görə nəzarət SIEM tərəfdə olmalıdır:\n"
          "• Heartbeat qaydası: hər host və mənbə (Security, Sysmon, PowerShell) üçün \"son N dəqiqədə hadisə yoxdur\".\n"
          "• Həcm anomaliyası: hadisə sayı normaldan kəskin aşağı.\n"
          "• Növ anomaliyası: konkret Event ID-nin (4688) yox olması.\n"
          "• Agent versiyası/sağlamlığı üçün inventar.\n"
          "Bu qaydalar həm də qanuni problemləri (disk dolub, agent çöküb) tapır — onlar da düzəldilməlidir.",
          "Hər postdan hər saat \"hər şey qaydasındadır\" zəngi gözlənilir; zəng gəlmirsə, ora adam göndərilir."),
        S("WS-FIN-07 və SRV-FS-01",
          "• WS-FIN-07: implant admin deyil. 10:19:05-də wevtutil cl Security cəhdi 0x5 ilə uğursuz olub (SIEM-də 4688/4689), loglar toxunulmazdır. Sysmon işləyir.\n"
          "• SRV-FS-01: Sysmon quraşdırılmayıb (pilot yalnız iş stansiyalarında). svc_backup admin olduğu üçün təmizləmə uğurlu olub. Amma PowerShell/Operational təmizlənməyib və SIEM 10:24-ə qədərki hadisələri artıq alıb.\n"
          "Dərs: hücumçunun uğuru hüquqdan, bizim uğurumuz isə mərkəzləşdirilmiş və çoxmənbəli loglamadan asılıdır.",
          "Oğru bir evdə qapını aça bilmədi, digərində açdı, amma orada da həyətdəki kamera onu çəkmişdi.",
          note="Sysmon-un serverlərdə olmaması bu insidentdə görünürlük boşluğudur: tövsiyələrə daxil edin.", kind="warn"),
    ],
    [
        Q("q1", "Hostda bütün loglama söndürülsə, bunu harada görmək olar?",
          ["Hostun Security logunda", "SIEM-də: heartbeat/həcm qaydaları ilə (hostdan hadisə gəlmir)", "Heç yerdə", "Defender-də"], 1,
          "Kənardan monitorinq hostdakı müdaxilədən asılı deyil."),
        Q("q2", "Sysmon 16 nəyi göstərir?", ["Proses", "Sysmon konfiqurasiyasının dəyişməsi", "DNS", "Fayl silinməsi"], 1,
          "Config state changed."),
        Q("q3", "Bu SIEM müşahidəsi nəyə işarə edə bilər?",
          ["Server boşdur", "Agent dayandırılıb, şəbəkə bloklanıb və ya host söndürülüb: dərhal yoxlanmalı", "Normal gecə rejimi", "Log doldu"], 1,
          "Axının kəsilməsi müdaxilə və ya nasazlıq ola bilər.",
          context="SIEM health: SRV-FS-01  Security  son hadisə 10:34:02, indi 11:20 (46 dəq. sükut)\nAdi həcm: dəqiqədə 200–400 hadisə"),
    ],
)

# ---------------------------------------------------------------- 7. Central logging

CENTRAL = L(
    "central-logging", "Mərkəzi loglama: WEF, SIEM və saxlanma",
    "Log təmizləməyə qarşı əsas müdafiə hadisələri dərhal hostdan kənara çıxarmaqdır. Hücumçu hostdakı logu silə bilər, amma artıq SIEM-ə çatmış nüsxəni yox. Bunun üçün göndərmə gecikməsi, log ölçüləri və saxlanma müddəti düzgün planlaşdırılmalıdır.",
    [
        S("Göndərmə üsulları",
          "• Windows Event Forwarding (WEF): mənbə hostlar hadisələri Windows Event Collector (WEC) serverinə göndərir; orada ForwardedEvents logunda toplanır. Subscription-lar XPath ilə seçir. Agent tələb etmir.\n"
          "• SIEM agentləri (Splunk Universal Forwarder, Elastic Agent, Azure Monitor Agent və s.): hadisəni oxuyub birbaşa SIEM-ə göndərir.\n"
          "• Gecikmə: WEF \"Minimize Latency\" rejimində saniyələr, \"Normal\" rejimində 15 dəqiqəyə qədər. Hücumçu 10 dəqiqə ərzində təmizləyirsə, gecikmə vacibdir.",
          "Jurnalın hər səhifəsinin surəti dərhal mərkəzi arxivə faksla göndərilir: yerli jurnalı yandırsalar belə surət qalır.",
          table=[["", "Yalnız lokal", "Mərkəzi"],
                 ["Təmizləmə", "Məlumat itir", "SIEM-də qalır"],
                 ["Saxlanma", "Log ölçüsü ilə məhdud (saatlar-günlər)", "Aylar/illər"],
                 ["Korrelyasiya", "Bir host", "Bütün mühit"],
                 ["Bütövlük", "Admin dəyişə bilər", "Ayrı icazələr, dəyişməz saxlama mümkündür"]]),
        S("Log ölçüləri və saxlanma",
          "• Standart Security logu 20 MB-dır: aktiv serverdə bir neçə saat. Tövsiyə: serverlərdə 1–4 GB, DC-lərdə daha çox; iş stansiyalarında 512 MB+.\n"
          "• PowerShell/Operational (15 MB), Sysmon (64 MB) və digər əməliyyat logları da böyüdülməlidir.\n"
          "• Saxlanma tələbləri: insidentlər çox vaxt həftələr sonra aşkarlanır (median dwell time günlərlə ölçülür); SIEM-də ən azı 90 gün isti, 1 il arxiv yaxşı başlanğıcdır.\n"
          "• Overwrite rejimi: \"Do not overwrite\" log dolanda yeni hadisələri dayandırır (1104) — adətən istənilmir.",
          "Arxiv otağı kiçikdirsə, köhnə qovluqlar hər gün atılır: oğurluq bir həftə sonra aşkarlansa, sübut artıq zibildədir."),
        S("Bu insidentdə",
          "SIEM 10:24:09-a qədərki SRV-FS-01 Security hadisələrini artıq almışdı (agentin gecikməsi ~5 saniyə). Ona görə:\n"
          "• 10:21:55 4624 svc_backup (Logon Type 3, 10.20.30.47) və 4672 — SIEM-də.\n"
          "• 10:24:09 4688 wevtutil.exe cl Security — SIEM-də (təmizləmənin özü).\n"
          "• Hostda: yalnız 10:24:10-dan sonra.\n"
          "Windows PowerShell logu SIEM-ə göndərilmirdi: onun 400-ü (10:21:55) itib. Bu, toplama siyasətindəki boşluqdur.",
          "Faksla göndərilən səhifələr salamatdır; faksa qoşulmayan dəftər isə itib.",
          note="Hesabatda yazın: hansı məlumat SIEM-dən, hansı hostdan, hansı itib. Mənbəsi göstərilməyən zaman xətti etibarsızdır.", kind="soc"),
    ],
    [
        Q("q1", "Log təmizlənməsinə qarşı ən effektiv müdafiə hansıdır?",
          ["Logları gizlətmək", "Hadisələri minimum gecikmə ilə SIEM/WEC-ə göndərmək", "Logları söndürmək", "Daha kiçik log ölçüsü"], 1,
          "Kənara çıxmış nüsxəni hostdan silmək olmaz."),
        Q("q2", "WEF ilə toplanan hadisələr kollektorda harada saxlanır?", ["Security", "ForwardedEvents", "System", "Application"], 1,
          "WEC ForwardedEvents loguna yazır (və ya subscription-da göstərilən loga)."),
        Q("q3", "Hostda Security 10:24:10-dan başlayır. 10:21:55-dəki svc_backup logon-unu harada tapırsınız?",
          ["Heç yerdə", "SIEM-də (təmizləmədən əvvəl göndərilib) və DC-də (Kerberos 4769)", "Windows PowerShell logunda", "Defender-də"], 1,
          "Mərkəzi nüsxə və digər hostların logları itkini əvəz edir.",
          context="SRV-FS-01 Security (lokal): oldest event 10:24:10 (1102)\nSIEM: SRV-FS-01 son hadisələr 10:24:09-a qədər mövcuddur"),
    ],
)

# ---------------------------------------------------------------- 8. Baseline

BASELINE = L(
    "audit-baseline", "Tövsiyə olunan audit baseline",
    "Yaxşı aşkarlama yaxşı loglama ilə başlayır. Bu track boyu istifadə etdiyimiz hadisələrin hamısı audit siyasəti, PowerShell və Sysmon parametrlərindən asılıdır. Mərkəzi idarə olunan baseline həm görünürlük verir, həm də müdaxiləni aşkar edir.",
    [
        S("Minimum audit siyasəti (Advanced Audit Policy)",
          "Microsoft-un təhlükəsizlik baseline-larına və ümumi SOC təcrübəsinə uyğun minimum:",
          "Qapıçıya verilən tam təlimat: hansı qapılar, hansı jurnallar, nə qədər saxlanacaq.",
          table=[["Subkateqoriya", "Ayar", "Track-da"],
                 ["Credential Validation, Kerberos Authentication/Service Ticket", "S+F (DC)", "W3, W4"],
                 ["Logon, Account Lockout, Special Logon, Logoff", "S+F / S", "W2"],
                 ["User Account, Security Group Management", "S+F", "W3"],
                 ["Process Creation (+ command line)", "S", "W5"],
                 ["Other Object Access Events", "S+F", "W8"],
                 ["File Share / Detailed File Share", "S+F (serverlər)", "W2"],
                 ["Security System Extension", "S", "W8 (4697)"],
                 ["Audit Policy Change", "S+F", "W9 (4719)"],
                 ["Security State Change, System Integrity", "S+F", "W9"]]),
        S("Digər parametrlər",
          "• \"Include command line in process creation events\" (W5).\n"
          "• PowerShell: Script Block, Module Logging, Transcription; PowerShell 2.0-ın silinməsi (W6).\n"
          "• Sysmon: iş stansiyaları və serverlərdə, sınanmış konfiqurasiya ilə (W7).\n"
          "• TaskScheduler/Operational aktiv (W8).\n"
          "• Log ölçüləri və göndərmə (bu modul).\n"
          "• \"Audit: Force audit policy subcategory settings\" = Enabled.\n"
          "• Tamper Protection, LSA Protection (RunAsPPL).\n"
          "• Security log ACL: yalnız Administrators və Event Log Readers (SIEM hesabı) — \"Manage auditing and security log\" hüququnu minimum hesablara.",
          "Kameralar, jurnallar, kilidlər və mərkəzi arxiv bir sistem kimi işləməlidir."),
        S("Yoxlama və müqayisə",
          "Baseline yazmaq kifayət deyil — tətbiq olunduğunu yoxlayın:\n"
          "• auditpol /get /category:* nəticəsini hostlar arasında müqayisə edin (GPO tətbiq olunmayan host tapılacaq).\n"
          "• gpresult /h report.html: hansı GPO-ların tətbiq olunduğu.\n"
          "• SIEM: hər hostdan gözlənilən Event ID-lərin gəldiyini yoxlayan dashboard (4688 olmayan host = boşluq).\n"
          "• Dəyişiklik zamanı 4719-un gözlənildiyini və GPO yeniləməsi ilə geri qayıtdığını izləyin.",
          "Təlimatın yazıldığını yox, hər postda həqiqətən icra olunduğunu yoxlamaq.",
          note="CDS Lab Corp-da W1-dən W9-a qədər tapılan boşluqlar: command line yox idi (W1→CHG-4421), Module Logging yox idi, TaskScheduler logu söndürülü, serverlərdə Sysmon yox, Windows PowerShell logu SIEM-ə göndərilmir, Tamper Protection serverdə söndürülü.", kind="soc"),
    ],
    [
        Q("q1", "4698/4702 hadisələri üçün hansı audit subkateqoriyası lazımdır?", ["Process Creation", "Other Object Access Events", "Logon", "Audit Policy Change"], 1,
          "Scheduled task auditi Object Access → Other Object Access Events-dədir."),
        Q("q2", "\"Audit: Force audit policy subcategory settings\" niyə vacibdir?",
          ["Logları şifrələyir", "Köhnə kateqoriya səviyyəli siyasətin subkateqoriya ayarlarını üstələməsinin qarşısını alır", "Defender-i yandırır", "4688-ə command line əlavə edir"], 1,
          "Advanced Audit Policy-nin tətbiq olunması üçün lazımdır."),
        Q("q3", "Hostlar arasında audit siyasətinin fərqini necə tapmaq olar?",
          ["Heç cür", "auditpol /get /category:* nəticələrini toplamaq və müqayisə etmək; SIEM-də gözlənilən Event ID-lərin gəlib-gəlmədiyini izləmək", "Hostları yenidən başlatmaq", "Logları silmək"], 1,
          "Baseline yoxlanmalıdır."),
    ],
)

# ---------------------------------------------------------------- 9. Workflow

WORKFLOW = L(
    "tampering-workflow", "Təmizlənmiş hostu araşdırmaq",
    "Log təmizlənmiş hostda araşdırma bitmir: sual \"nə itib və onu haradan bərpa edək?\" olur. Məqsəd: müdaxiləni (kim, nə vaxt, nə etdi) sübut etmək, itkinin sərhədlərini müəyyən etmək və hadisələri digər mənbələrdən yenidən qurmaq.",
    [
        S("Addımlar",
          "1. Bütün logların vəziyyəti: Properties (oldest event, records), 1102/104 — hansı loglar təmizlənib, hansılar yox.\n"
          "2. Müdaxiləni sənədləşdirin: 1102/104-ün Subject-i, Logon ID, vaxt; 4719-lar; 5001/5007.\n"
          "3. Təmizlənməyən loglar: PowerShell/Operational, System, Defender, TaskScheduler, Sysmon, RDP logları.\n"
          "4. Kənar mənbələr: SIEM (göndərilmiş nüsxələr), DC (4768/4769/4624 — kim, haradan), mənbə host (WS-FIN-07: 4648, WinRM 6, Sysmon 3), şəbəkə.\n"
          "5. Artefaktlar (IR komandası ilə): VSS snapshot-larında köhnə .evtx, $MFT, Prefetch, Amcache, SRUM.\n"
          "6. Bərpa: audit siyasəti (gpupdate /force, auditpol /get), Defender, log ölçüləri.\n"
          "7. Hesabat: itkinin intervalları və mənbələrin etibarlılığı.",
          "Cırılmış jurnalın yerinə: qonşu binaların kameraları, mərkəzi faks arxivi və cırılmayan digər dəftərlər.",
          table=[["Sual", "SRV-FS-01-də mənbə"],
                 ["Kim təmizlədi?", "1102 / 104 Subject: svc_backup"],
                 ["Nə icra olundu?", "PowerShell/Operational 4104/4103"],
                 ["Defender?", "Defender/Operational 5007, 5001"],
                 ["Audit?", "Security 4719 (təmizləmədən sonra)"],
                 ["Təmizləmədən əvvəlki logon?", "SIEM, DC-01"],
                 ["Sessiya nə vaxt bitdi?", "Windows PowerShell 403, Security 4634"]]),
        S("PowerShell ilə ilkin baxış",
          "Logların vəziyyətini bir cədvəldə görmək (admin, yalnız oxuyur):",
          "Bütün jurnalların üz qabığına baxmaq: hansı qalın, hansı nazik, hansının ilk səhifəsi bu gündür.",
          code="Get-WinEvent -ListLog Security, System, 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational',\n  'Microsoft-Windows-Windows Defender/Operational' |\n  Select-Object LogName, RecordCount, FileSize, IsEnabled,\n    @{n='Oldest';e={(Get-WinEvent -LogName $_.LogName -MaxEvents 1 -Oldest -ErrorAction SilentlyContinue).TimeCreated}}\nGet-WinEvent -FilterHashtable @{LogName='System'; Id=104} -MaxEvents 20 | Format-List TimeCreated, Message"),
        S("Bu hekayədə",
          "SRV-FS-01, 10:21:55–10:26:01, svc_backup (WS-FIN-07-dən remoting):\n"
          "• 10:21:58 Defender RTP söndürüldü (T1562.001).\n"
          "• 10:22:31 D:\\Backup\\fin_q4.zip silindi (T1070.004) — staging arxivi.\n"
          "• 10:24:09 Windows PowerShell və Security logları təmizləndi (T1070.001).\n"
          "• 10:24:39 Process Creation və Other Object Access auditi söndürüldü (T1562.002).\n"
          "• PowerShell/Operational təmizlənmədi: bütün addımlar orada.\n"
          "W10 (Capstone): bütün track-ın — W1-dən W9-a — insidentini bir hesabatda birləşdirəcəksiniz.",
          "Oğru jurnalı cırdı, amma diktofonu unutdu.",
          note="fin_q4.zip silinsə də, exfiltration W7-də sübut olunub. Serverdə faylın bərpası (VSS, backup) yalnız məzmunu dəqiqləşdirmək üçündür.", kind="soc"),
    ],
    [
        Q("q1", "Log təmizlənmiş hostda ilk addım nədir?",
          ["Hostu yenidən quraşdırmaq", "Bütün logların vəziyyətini (oldest, records, 1102/104) müəyyən etmək və təmizlənməyən mənbələri tapmaq", "Araşdırmanı bağlamaq", "Logları yenidən təmizləmək"], 1,
          "Nəyin itdiyini və nəyin qaldığını bilmək lazımdır."),
        Q("q2", "SRV-FS-01-də hücumçunun icra etdiyi əmrlərin tam siyahısı harada qalıb?",
          ["Security", "Microsoft-Windows-PowerShell/Operational (4104/4103)", "Windows PowerShell", "Heç yerdə"], 1,
          "Hücumçu bu logu təmizləməyib."),
        Q("q3", "Windows PowerShell logunda yalnız 10:26:01 403 var, 400 yoxdur. Nə üçün?",
          ["Sessiya başlamayıb", "400 (10:21:55) 10:24:09-da log təmizlənəndə silinib; 403 təmizləmədən sonra yazılıb", "403 xətadır", "PowerShell 2.0"], 1,
          "Təmizləmə sessiyanın ortasında olub.",
          context="Windows PowerShell (Properties: oldest 10:26:01, records 1)\n10:26:01  403  HostName=ServerRemoteHost  HostApplication=C:\\Windows\\system32\\wsmprovhost.exe -Embedding"),
    ],
)

LESSONS = (OVERVIEW, CLEARING, GAPS, AUDIT, DEFENDER, AGENTS, CENTRAL, BASELINE, WORKFLOW)

# ---------------------------------------------------------------- Lab on SRV-FS-01 (tampering slice)

LAB = (
    T("l1", "events", "Security logunu hansı hesab təmizləyib? (hesab adı)",
      "svc_backup (CDSLAB\\svc_backup, Logon ID 0x7C21A40): Security 1102, 10:24:10 — təmizlənmiş logun ilk qeydi (EventRecordID 1).",
      accept=("svc_backup", "CDSLAB\\svc_backup"), hint="Log: Security, Event ID 1102.", level="beginner"),
    T("l2", "events", "Security-dən başqa hansı log təmizlənib? (logun adı)",
      "Windows PowerShell: System 104, 10:24:09 — \"The Windows PowerShell log file was cleared.\", SubjectUserName svc_backup.",
      accept=("Windows PowerShell",), hint="Log: System, Event ID 104.", level="beginner"),
    T("l3", "events", "10:24:39-da auditi birinci söndürülən subkateqoriya hansıdır?",
      "Process Creation (Detailed Tracking): 4719, Success removed, Failure removed. İkincisi Other Object Access Events.",
      accept=("Process Creation",), hint="Log: Security, Event ID 4719.", level="beginner"),
    T("l4", "events", "Defender-də nə dəyişib?",
      "Real-time Protection söndürülüb: 10:21:59 5007 (DisableRealtimeMonitoring 0x0 → 0x1) və 5001. Eyni anda PowerShell/Operational-da Set-MpPreference -DisableRealtimeMonitoring $true (4104/4103, svc_backup).",
      options=("Real-time Protection söndürülüb (5007, 5001)", "Signature yenilənib", "Zərərli fayl aşkarlanıb", "Heç nə"),
      correct=0, level="intermediate"),
    T("l5", "events", "Serverdə hansı fayl silinib? (tam yol və ya fayl adı)",
      "D:\\Backup\\fin_q4.zip: 10:22:31 4104 Remove-Item -Path 'D:\\Backup\\fin_q4.zip' -Force və 4103 Remove-Item (Path, Force). W6-da yaradılan staging arxivi (T1070.004).",
      accept=("D:\\Backup\\fin_q4.zip", "fin_q4.zip"), hint="PowerShell/Operational, 4104 və ya 4103.", level="intermediate"),
    T("l6", "events", "İkinci auditpol (10:24:40) üçün niyə 4688 yoxdur, amma 4689 var?",
      "Birinci auditpol Process Creation-ı söndürdü: sonrakı proseslər 4688 yaratmır. Process Termination (4689) ayrıca subkateqoriyadır və aktiv qalıb, ona görə auditpol.exe-nin çıxışı (PID 5072) görünür.",
      options=("Process Creation artıq söndürülmüşdü; Process Termination aktiv qalıb", "4688 silinib", "auditpol 4688 yaratmır", "Log doldu"),
      correct=0, level="intermediate"),
    T("l7", "events", "Niyə Security logu 10:24:10-dan başlayır və cəmi bir neçə qeyd var?",
      "Log 10:24:09-da təmizlənib: 1102 yeni logun ilk qeydidir (EventRecordID 1), Properties-də oldest event 10:24:10. Əvvəlki hadisələri (W2-nin spraying-i, W6-nın logon-u, 10:21:55 svc_backup logon-u) SIEM və DC-01-dən götürmək lazımdır.",
      options=("Log təmizlənib: 1102 ilk qeyddir; əvvəlki hadisələr SIEM/DC-dən götürülməlidir", "Log dolub (overwrite)", "Server 10:24-də quraşdırılıb", "Audit yalnız 10:24-dən açıqdır"),
      correct=0, level="intermediate"),
    T("l8", "events", "Hücumçunun bütün əmrlərini hansı təmizlənməmiş log saxlayıb? (logun adı)",
      "Microsoft-Windows-PowerShell/Operational: 4104/4103 — 10:07 arxivləmə, 10:21:58 Defender, 10:22:31 Remove-Item, 10:24:09 wevtutil, 10:24:39 auditpol. Hücumçu yalnız klassik \"Windows PowerShell\" logunu təmizləyib.",
      accept=("Microsoft-Windows-PowerShell/Operational", "PowerShell/Operational", "PowerShell Operational"),
      hint="", level="advanced"),
    T("l9", "events", "Windows PowerShell logunda 403 var, amma 400 yoxdur. Bu nə deməkdir?",
      "Remoting sessiyası (wsmprovhost, PID 4980) 10:21:55-də başlayıb (400), log 10:24:09-da təmizlənib, 403 isə 10:26:01-də — təmizləmədən sonra yazılıb. Sessiya təmizləmə zamanı aktiv idi; 4634 (10:26:01) ilə uyğundur.",
      options=("400 log təmizlənəndə silinib; sessiya təmizləmədən əvvəl başlayıb, sonra bitib", "Sessiya heç başlamayıb", "PowerShell 2.0", "403 xəta kodudur"),
      correct=0, level="advanced"),
    T("l10", "events", "4719-da Subject SRV-FS-01$-dır. Audit dəyişikliyini əslində kim edib?",
      "svc_backup: 10:24:39.611 4688 auditpol.exe (Creator svc_backup, Logon ID 0x7C21A40, ana proses wsmprovhost.exe PID 4980) 4719-dan 70 ms əvvəl; 10:24:39.540 4104 auditpol əmrləri. 4719-un Subject-i dəyişikliyi tətbiq edən sistem kontekstidir.",
      options=("svc_backup: 4688 auditpol.exe (ana wsmprovhost) və 4104 bunu göstərir", "SYSTEM: normal GPO", "Defender", "Bilmək mümkün deyil"),
      correct=0, level="advanced"),
)

# ---------------------------------------------------------------- SOC scenario

_ALERTS = """SIEM alert 1: Security log cleared on server
  Severity: Critical  Time: 2026-11-18 10:24 UTC  Host: SRV-FS-01
  Rule: EventID 1102   Subject: CDSLAB\\svc_backup

SIEM alert 2: Audit policy changed outside GPO
  Severity: High      Time: 2026-11-18 10:24 UTC  Host: SRV-FS-01
  Rule: 4719 Success removed   Subcategory: Process Creation

SIEM health: SRV-FS-01 4688 count = 0 since 10:24:39"""

_SIEM = """SIEM, SRV-FS-01 (təmizləmədən əvvəl göndərilmiş, UTC):
10:21:55  4624  svc_backup  Type 3  Kerberos  10.20.30.47
10:21:55  4672  svc_backup  (SeSecurityPrivilege, SeBackupPrivilege)
10:24:09  4688  wevtutil.exe cl "Windows PowerShell"  (ana wsmprovhost)
10:24:09  4688  wevtutil.exe cl Security               (ana wsmprovhost)
WS-FIN-07 (SIEM):
10:19:05  4688  wevtutil.exe cl Security   a.karimova (ana cmd/upd_sync)
10:19:05  4689  wevtutil.exe  Exit Status 0x5   (1102 yoxdur)
10:21:55  WinRM 6  SRV-FS-01.cdslab.example/wsman"""

_HOST = """SRV-FS-01 lokal (IR, 10:35):
Security            oldest 10:24:10  11 qeyd   (1102 = qeyd 1)
Windows PowerShell  oldest 10:26:01   1 qeyd   (403)
System              oldest 2026-08-22         (104 10:24:09)
PS/Operational      oldest 2026-10-30  4104: Set-MpPreference,
                    Remove-Item fin_q4.zip, wevtutil, auditpol
Defender/Oper.      5007, 5001 10:21:59  (Tamper Protection: off)
D:\\Backup\\fin_q4.zip  yoxdur"""

_CONTEXT = """Kontekst:
  svc_backup: W6-da söndürülməsi tövsiyə olunub, hələ aktivdir
    (backup komandası \"gecə işi var\" deyə gecikdirib)
  SRV-FS-01: Sysmon yoxdur; Windows PowerShell logu SIEM-ə
    göndərilmir; GPO yeniləməsi ~90 dəqiqədən bir
  Exfiltration (W7) artıq təsdiqlənib"""

SOC = Soc(
    title="SRV-FS-01: təmizlənmiş loglar və söndürülmüş müdafiə",
    brief="18.11.2026, 10:35 UTC. SIEM SRV-FS-01-də Security logunun təmizləndiyini və audit siyasətinin dəyişdiyini göstərir. "
          "IR komandası serverə daxil olub. Tier 2 soruşur: kim, nə etdi, nə itdi və haradan bərpa olunur, hansı müdafiələr söndürülüb və indi nə edilməlidir?",
    evidence=(("SIEM alertləri", _ALERTS), ("SIEM nüsxələri", _SIEM), ("Hostun vəziyyəti", _HOST), ("Kontekst", _CONTEXT)),
    tasks=(
        T("s1", "evidence", "Security və Windows PowerShell loglarının təmizlənməsinin MITRE alt texnikasını yazın.",
          "T1070.001 Indicator Removal: Clear Windows Event Logs.", accept=("T1070.001",)),
        T("s2", "evidence", "auditpol ilə audit subkateqoriyalarının söndürülməsi hansı alt texnikadır?",
          "T1562.002 Impair Defenses: Disable Windows Event Logging. Defender-in söndürülməsi T1562.001-dir.", accept=("T1562.002",)),
        T("s3", "evidence", "Hansı məlumat itib və haradan bərpa olunur?",
          "Hostda 10:24:09-a qədərki Security və 10:24:09-a qədərki Windows PowerShell hadisələri itib. SIEM 10:24:09-a qədər Security-ni alıb (4624, 4672, 4688 wevtutil); PowerShell/Operational, System, Defender toxunulmayıb; "
          "DC-01 Kerberos və WS-FIN-07 (WinRM 6, Sysmon 3) mənbə tərəfi göstərir. Windows PowerShell 400-ü (10:21:55) yalnız SIEM-ə göndərilmədiyi üçün itib.",
          options=("Lokal Security/Windows PowerShell; SIEM, PS/Operational, System, Defender, DC-01 və WS-FIN-07 bərpa edir",
                   "Hər şey itib, araşdırma mümkün deyil", "Heç nə itməyib", "Yalnız VSS-dən bərpa mümkündür"),
          correct=0),
        T("s4", "evidence", "WS-FIN-07-dəki 10:19:05 wevtutil cəhdi nəyi göstərir?",
          "İmplant WS-FIN-07-də logları təmizləməyə cəhd edib, amma a.karimova admin olmadığı üçün 0x5 (access denied) — loglar salamatdır. Sonra hücumçu admin olduğu SRV-FS-01-ə keçib (10:21:55 WinRM): niyyət izlərin silinməsidir.",
          options=("Cəhd admin hüququ olmadığı üçün uğursuz olub; hücumçu admin olduğu serverə keçib",
                   "WS-FIN-07-nin logları təmizlənib", "Normal IT əməliyyatı", "Defender bloklayıb"),
          correct=0),
        T("s5", "evidence", "fin_q4.zip-in silinməsi araşdırmaya necə təsir edir?",
          "Serverdəki staging sübutu itib (T1070.004), amma exfiltration W7-də (Sysmon, firewall 431 MB) artıq sübut olunub; arxivin yaradılması 4104/4103-də qalıb. Məzmunu dəqiqləşdirmək üçün VSS/backup-dan bərpa cəhd edilə bilər.",
          options=("Staging sübutu itib, amma exfiltration və yaradılma artıq başqa mənbələrdə sübut olunub; VSS/backup-dan bərpa cəhd edilə bilər",
                   "Exfiltration artıq sübut oluna bilməz", "Fayl silindiyi üçün sızma olmayıb", "Heç bir təsiri yoxdur"),
          correct=0),
        T("s6", "evidence", "İndi ən vacib tədbirlər hansılardır?",
          "svc_backup-ı dərhal söndürmək (backup ilə koordinasiya, artıq gecikmə qəbuledilməzdir); SRV-FS-01-də PowerShell/Operational və digər logların nüsxəsini dərhal götürmək; audit siyasətini bərpa etmək (gpupdate /force, auditpol /get); Defender RTP-ni yandırmaq və Tamper Protection; "
          "serverdə persistence yoxlaması (7045, WMI, tapşırıqlar); bütün mühitdə 1102/104/4719/5001 axtarışı; IR eskalasiyası.",
          options=("svc_backup söndürülməsi, logların nüsxəsi, audit və Defender bərpası, Tamper Protection, persistence yoxlaması, mühit üzrə hunting, IR",
                   "Serveri dərhal yenidən başlatmaq", "Yalnız GPO-nun 90 dəqiqədən sonra auditi qaytarmasını gözləmək", "PowerShell/Operational-ı təmizləmək ki, parol sızmasın"),
          correct=0),
        T("s7", "evidence", "Bu insident hansı uzunmüddətli boşluqları göstərir?",
          "Windows PowerShell logunun SIEM-ə göndərilməməsi, serverlərdə Sysmon-un olmaması, Tamper Protection-ın söndürülü olması, servis hesabının (svc_backup) geniş admin hüququ və gec söndürülməsi, 1102/4719 alertlərinin olması isə müsbətdir.",
          options=("Toplama boşluqları (Windows PowerShell, server Sysmon), Tamper Protection, servis hesabının hüquqları və gecikən cavab",
                   "Boşluq yoxdur", "Yalnız log ölçüsü", "SIEM-in lazımsız alertləri"),
          correct=0),
    ),
    conclusion="Qısa qeyd yazın: SRV-FS-01-də nə baş verdi (zaman xətti, MITRE), kim etdi, nə itdi və haradan bərpa olundu, hansı müdafiələr söndürüldü və tədbirlər.",
    model_answer="10:21:55 UTC svc_backup WS-FIN-07-dən (10.20.30.47) SRV-FS-01-ə PowerShell remoting ilə daxil oldu (SIEM 4624/4672, WS-FIN-07 WinRM 6).\n"
                 "10:21:58 Defender real-time protection söndürüldü (5007, 5001; T1562.001). 10:22:31 D:\\Backup\\fin_q4.zip silindi (T1070.004).\n"
                 "10:24:09 Windows PowerShell (System 104) və Security (1102) logları təmizləndi (T1070.001). 10:24:39 Process Creation və Other Object Access auditi söndürüldü (4719; T1562.002).\n"
                 "Bütün əmrlər PowerShell/Operational-da (4104/4103) qalıb; təmizləmədən əvvəlki Security hadisələri SIEM-dədir. WS-FIN-07-də 10:19:05 wevtutil cəhdi 0x5 ilə uğursuz olub.\n"
                 "Tədbirlər: svc_backup dərhal söndürülsün, logların nüsxəsi, audit/Defender bərpası və Tamper Protection, serverdə persistence yoxlaması, mühit üzrə hunting, toplama boşluqlarının aradan qaldırılması, IR.",
    key_points=(
        "1102 və 104 ilə svc_backup-ın təmizləməsi sübut olunub (T1070.001).",
        "4719 audit dəyişikliyi (T1562.002) və Subject-in kompüter hesabı olması izah olunub.",
        "Defender-in söndürülməsi (5001/5007, T1562.001) qeyd olunub.",
        "İtən məlumat və bərpa mənbələri (SIEM, PS/Operational, DC, WS-FIN-07) göstərilib.",
        "fin_q4.zip-in silinməsi və exfiltration sübutunun saxlanması qeyd olunub.",
        "svc_backup-ın söndürülməsi və toplama boşluqlarının aradan qaldırılması tədbirlərə daxildir.",
    ),
    level="advanced",
    solution=(
        ("Yanaşma", "Əvvəl logların vəziyyətini (oldest, records, 1102/104) müəyyən edirik, sonra təmizlənməyən mənbələrdən (PowerShell/Operational, System, Defender) və kənar mənbələrdən (SIEM, WS-FIN-07, DC) zaman xəttini qururuq. "
                    "Hər faktın mənbəyini qeyd edirik."),
        ("Sübutların oxunması", "• 1102 (qeyd 1) və 104: svc_backup, 10:24:09–10.\n"
                                "• 4688 auditpol (svc_backup, ana wsmprovhost) → 4719 (Subject SRV-FS-01$).\n"
                                "• İkinci auditpol: 4688 yoxdur, 4689 var.\n"
                                "• 5007/5001 və eyni anda Set-MpPreference (4104/4103).\n"
                                "• 4104 Remove-Item fin_q4.zip.\n"
                                "• Windows PowerShell: yalnız 403 — 400 təmizlənib."),
        ("Tapıntılar", "1. Log təmizləmə (T1070.001).\n2. Audit siyasətinin söndürülməsi (T1562.002).\n3. Defender-in söndürülməsi (T1562.001).\n4. Staging faylının silinməsi (T1070.004).\n"
                       "5. Uğursuz cəhd WS-FIN-07-də (0x5).\n6. Toplama boşluğu: Windows PowerShell SIEM-ə getmir, serverdə Sysmon yoxdur."),
        ("Tez-tez edilən səhvlər", "• \"Loglar silinib, heç nə bilmək olmaz\" nəticəsi.\n"
                                   "• 4719-un Subject-inə (SYSTEM) görə dəyişikliyi sistemə aid etmək.\n"
                                   "• 4688-in yoxluğunu \"proses işə düşməyib\" kimi şərh etmək.\n"
                                   "• Serveri dərhal yenidən başlatmaq (yaddaş və canlı vəziyyət itir).\n"
                                   "• PowerShell/Operational-ın nüsxəsini götürməmək."),
        ("Alternativ izahlar", "• Planlı texniki iş: tiket yoxdur, servis hesabı ilə interaktiv iş edilmir, Defender və auditin söndürülməsi heç bir prosedura daxil deyil.\n"
                               "• Log ölçüsü problemi: həll yolu ölçünü artırmaqdır, təmizləmək yox; həmçinin auditpol və Defender dəyişiklikləri bununla izah olunmur."),
        ("Tövsiyə olunan nəticə", "True Positive, Critical. svc_backup dərhal söndürülməli, sübutlar qorunmalı, audit/Defender bərpa olunmalı, serverdə persistence yoxlanmalı, mühit üzrə hunting. Növbəti: W10 Capstone — bütün insidentin hesabatı."),
    ),
)

# ---------------------------------------------------------------- Real-tool tasks

EXT = (
    X("x1", "auditpol", "Öz kompüterinizin audit siyasətini oxuyun",
      ("PowerShell və ya cmd \"Run as administrator\". Yalnız oxuyur.",),
      (("cmd", "auditpol /get /category:*"),
       ("look", "Process Creation, Logon, Other Object Access Events, Audit Policy Change üçün hansı ayar var?"),
       ("cmd", "auditpol /get /category:* /r | ConvertFrom-Csv | Where-Object { $_.'Inclusion Setting' -eq 'No Auditing' } | Measure-Object"),
       ("look", "Neçə subkateqoriya \"No Auditing\"-dir? Ev kompüterində çox olacaq — korporativ baseline-la müqayisə edin."),
       ("cmd", "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit /v ProcessCreationIncludeCmdLine_Enabled")),
      "Audit siyasətinin cari vəziyyəti və command line parametri.",
      ("Bütün kateqoriyaları oxudum", "Söndürülü subkateqoriyaları saydım", "Command line parametrini yoxladım"),
      "Ayarları dəyişməyin: bu tapşırıq yalnız oxumaq üçündür."),
    X("x2", "PowerShell", "Logların ölçüsü, saxlanma müddəti və təmizlənmə izləri",
      ("PowerShell \"Run as administrator\" (Security logunu oxumaq üçün). Yalnız oxuyur.",),
      (("cmd", "Get-WinEvent -ListLog Security, System, 'Microsoft-Windows-PowerShell/Operational' | Select-Object LogName, MaximumSizeInBytes, FileSize, RecordCount, LogMode"),
       ("cmd", "(Get-WinEvent -LogName Security -MaxEvents 1 -Oldest).TimeCreated"),
       ("look", "Security logu neçə gün geri gedir? 20 MB ilə bu kifayətdirmi?"),
       ("cmd", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102} -MaxEvents 5 -ErrorAction SilentlyContinue | Format-List TimeCreated, Message"),
       ("cmd", "Get-WinEvent -FilterHashtable @{LogName='System'; Id=104} -MaxEvents 5 -ErrorAction SilentlyContinue | Format-List TimeCreated, Message"),
       ("look", "Kompüterinizdə nə vaxtsa log təmizlənibmi? Kim tərəfindən?")),
      "Log ölçüləri və saxlanma müddəti; 1102/104 tarixçəsi.",
      ("Log ölçülərini yoxladım", "Security-nin ən köhnə hadisəsini tapdım", "1102/104 axtardım")),
    X("x3", "Defender", "Defender və Tamper Protection vəziyyətini yoxlayın",
      ("Adi PowerShell. Yalnız oxuyur, heç nə söndürmür.",),
      (("cmd", "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, IsTamperProtected, AntivirusSignatureLastUpdated"),
       ("cmd", "Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 20 | Select-Object TimeCreated, Id, LevelDisplayName | Format-Table"),
       ("look", "5001/5007 varmı? 5007 varsa, hansı parametr dəyişib (Message-də Old/New value)?")),
      "Real-time protection və Tamper Protection statusu; son Defender hadisələri.",
      ("Defender statusunu yoxladım", "Son Defender hadisələrinə baxdım", "5007 olub-olmadığını yoxladım"),
      "Defender-i \"yoxlamaq üçün\" söndürməyin.", required=False),
)

FAQ = (
    ("Log təmizlənibsə, araşdırma mümkündürmü?",
     "Bəli: SIEM nüsxələri, təmizlənməyən loglar (PowerShell/Operational, System, Defender), digər hostlar (DC, mənbə iş stansiyası), şəbəkə və disk artefaktları. İtkinin sərhədlərini hesabatda göstərin."),
    ("1102-nin özünü də silmək olarmı?",
     "Standart alətlərlə yox: təmizləmə həmişə 1102/104 yazır. Evtx faylını birbaşa dəyişdirən alətlər EventRecordID boşluqları və ya fayl bütövlüyü problemləri yaradır; ona görə SIEM nüsxəsi vacibdir."),
    ("4719-da niyə kompüter hesabı görünür?",
     "Audit dəyişikliyini LSA sistem kontekstində tətbiq edir. Kim istədiyini auditpol.exe-nin 4688-i, 4104 və həmin anda aktiv sessiyalar göstərir."),
    ("Hər 4719 alert olmalıdırmı?",
     "GPO yeniləməsi də 4719 yarada bilər (xüsusən dəyişiklikdən sonra). \"Success removed\"/\"Failure removed\" və GPO dəyişikliyi pəncərəsindən kənar olanlar prioritetdir."),
    ("Defender-in söndürülməsini necə qarşısını almaq olar?",
     "Tamper Protection, mərkəzi idarəetmə (Intune/GPO) və admin hüquqlarının minimuma endirilməsi."),
    ("Bu modulda logları necə silməyi öyrənirəmmi?",
     "Xeyr. Yalnız müdaxilənin izləri, aşkarlanması və bərpa yolları izah olunur. Bütün məlumatlar sintetikdir."),
)

MODULE = TrackModule(
    key="win-tampering", num=9, category="persistence",
    title="Log Tampering and Audit Policies", title_az="Log silinməsi və audit siyasətləri", icon="🧹",
    summary="1102/104 log təmizlənməsi, EventRecordID və vaxt boşluqları, 4719 və audit siyasəti, Defender 5001/5007, agentlərə müdaxilə, mərkəzi loglama, audit baseline və təmizlənmiş hostun araşdırılması.",
    lessons=LESSONS, faq=FAQ, lab=LAB, soc=SOC, ext=EXT, events=SRV_FS_01_TAMPERING,
    real_tools=(
        ("auditpol", "auditpol /get /category:*", "Audit siyasəti"),
        ("PowerShell", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102}", "Security təmizlənmələri"),
        ("PowerShell", "Get-WinEvent -FilterHashtable @{LogName='System'; Id=104}", "Digər logların təmizlənməsi"),
        ("PowerShell", "Get-MpComputerStatus", "Defender və Tamper Protection"),
    ),
    platform=(("Log Explorer: log təmizlənməsi", "/logs"), ("MITRE ATT&CK: T1070.001", "/mitre")),
)

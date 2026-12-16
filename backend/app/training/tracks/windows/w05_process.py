"""Windows Event Logs, module 5: Process Creation and Execution (4688, 4689, command lines, parent-child relationships,
locations and masquerading, living-off-the-land binaries, discovery commands, baselines). Detection-oriented: commands
are explained only as far as needed to recognise them in the logs."""
from __future__ import annotations

from app.training.tracks.build import L, Q, S, T, X
from app.training.tracks.engine import Soc, TrackModule
from app.training.tracks.windows.ws_fin_07_process import WS_FIN_07_PROCESS

# ---------------------------------------------------------------- 1. Processes

BASICS = L(
    "process-basics", "Proses nədir və onu hansı hadisələr göstərir?",
    "Kompüterdə işləyən hər proqram bir və ya bir neçə prosesdir. Hər prosesin nömrəsi (PID), onu başladan ana prosesi (PPID), icra faylı (image), əmr sətri (command line) və hansı hesabın adından, hansı hüquqlarla işlədiyi var. Security 4688 proses yaradılmasını, 4689 isə onun bitməsini yazır.",
    [
        S("Prosesin əsas atributları",
          "Proses işə düşən proqramın yaddaşdakı nüsxəsidir. SOC üçün vacib atributlar:",
          "Proses işçi kimidir: vəsiqə nömrəsi (PID), onu işə götürən rəhbər (PPID), vəzifəsi (image), aldığı tapşırıq (command line) və girişi olan otaqlar (token).",
          table=[["Atribut", "Mənası", "4688-də sahə"],
                 ["PID", "Proses nömrəsi; proses bitəndən sonra başqa prosesə verilə bilər", "New Process ID (hex)"],
                 ["Image", "İcra faylının tam yolu", "New Process Name"],
                 ["Command line", "Proses hansı parametrlərlə başladılıb", "Process Command Line"],
                 ["PPID / ana proses", "Bu prosesi kim yaradıb", "Creator Process ID / Name"],
                 ["İstifadəçi və sessiya", "Hansı hesabın tokeni ilə, hansı logon sessiyasında", "Creator Subject (Logon ID)"],
                 ["Bütövlük səviyyəsi", "Low / Medium / High / System", "Mandatory Label"],
                 ["Elevation", "UAC: məhdud və ya tam admin tokeni", "Token Elevation Type"]]),
        S("Proses haqqında məlumat mənbələri",
          "Proses yaradılmasını görmək üçün bir neçə mənbə var:\n"
          "• Security 4688 (Process Creation): \"Audit Process Creation\" siyasəti ilə açılır; command line ayrıca siyasətlə yazılır (W1).\n"
          "• Security 4689 (Process Termination): proses bitəndə, Exit Status ilə.\n"
          "• Sysmon 1 (W7): command line, hash-lar, ana prosesin command line-ı, imza məlumatı, ProcessGuid.\n"
          "• EDR məhsulları: proses ağacı, şəbəkə və fayl əlaqələri bir yerdə.\n"
          "4688 hər Windows-da var və əlavə agent tələb etmir. Zəif tərəfi: hash yoxdur, ana prosesin command line-ı yoxdur.",
          "4688 qapıdakı jurnal kimidir: kim, nə vaxt, hansı vəzifəyə girdi. Sysmon isə hər işçinin şəklini və sənədlərinin surətini də saxlayan qeydiyyatdır.",
          table=[["", "Security 4688", "Sysmon 1"],
                 ["Command line", "Siyasət açıqdırsa", "Həmişə"],
                 ["Ana prosesin command line-ı", "Yox", "Var (ParentCommandLine)"],
                 ["Hash (SHA256 və s.)", "Yox", "Var"],
                 ["Unikal identifikator", "Yox (PID təkrarlana bilər)", "ProcessGuid"],
                 ["Quraşdırma", "Daxili", "Ayrıca agent"]]),
        S("Bu modulda: WS-FIN-07, 09:00–10:06",
          "W1-də WS-FIN-07-də 4688-in command line sahəsi boş idi. SOC-un tövsiyəsi ilə IT 08:59-da \"Include command line in process creation events\" siyasətini bütün domendə aktiv etdi (CHG-4421).\n"
          "İndi upd_sync.exe (PID 5212) başlatdığı hər proses tam əmr sətri ilə görünür. W2–W4-də serverlərdə gördüyünüz hücumların hazırlığı burada izlənir: hücumçu hansı əmrlərlə məlumat toplayıb?",
          "Kameranın səsi indi açılıb: əvvəl kimin otağa girdiyini görürdük, indi nə dediyini də eşidirik.",
          note="Hadisələr UTC-də saxlanılır, simulyatorda isə Bakı vaxtı (UTC+04:00) göstərilir: 09:01 UTC = 13:01.", kind="tip"),
    ],
    [
        Q("q1", "Hansı hadisə yeni prosesin yaradılmasını yazır?", ["4624", "4688", "4689", "4698"], 1,
          "4688 Process Creation. 4689 prosesin bitməsidir."),
        Q("q2", "4688-də hansı məlumat YOXDUR?", ["Ana prosesin adı", "Command line (siyasət açıqdırsa)", "Faylın SHA256 hash-i", "Bütövlük səviyyəsi"], 2,
          "4688 hash yazmır. Hash üçün Sysmon 1 və ya EDR lazımdır."),
        Q("q3", "PID barədə hansı fikir doğrudur?",
          ["PID unikaldır və heç vaxt təkrarlanmır", "Proses bitəndən sonra eyni PID başqa prosesə verilə bilər; vaxtla birlikdə yoxlanmalıdır", "PID istifadəçi adını göstərir", "PID yalnız System prosesində olur"], 1,
          "PID-lər təkrar istifadə olunur. Proses ağacını qurarkən PID ilə yanaşı vaxtı da yoxlayın."),
    ],
)

# ---------------------------------------------------------------- 2. 4688 in detail

E4688 = L(
    "event-4688", "4688 sahələri: Creator Subject, elevation, Mandatory Label",
    "4688-də kimin (Creator Subject), hansı ana prosesdən (Creator Process), hansı hüquqlarla (Token Elevation Type, Mandatory Label) hansı prosesi başlatdığı yazılır. SYSTEM-in başlatdığı proseslərdə hesab adı kompüter hesabı (WS-FIN-07$) kimi görünür.",
    [
        S("Creator Subject və Target Subject",
          "Creator Subject prosesi yaradan hesabdır. Logon ID ilə onu 4624 sessiyasına bağlamaq olar (W2).\n"
          "SYSTEM kimi işləyən servislərin yaratdığı proseslərdə Security ID S-1-5-18 (SYSTEM), Account Name isə kompüter hesabıdır: WS-FIN-07$, Logon ID 0x3E7.\n"
          "Target Subject adətən NULL SID-dir. O, yalnız proses başqa hesabın adından yaradılanda (məs. runas, CreateProcessAsUser) doldurulur.",
          "Creator Subject işçini işə götürən menecerdir. Target Subject yalnız menecer başqa şöbənin adından işçi götürəndə yazılır.",
          code="Creator Subject:\n\tSecurity ID:\t\tSYSTEM\n\tAccount Name:\t\tWS-FIN-07$\n\tAccount Domain:\t\tCDSLAB\n\tLogon ID:\t\t0x3E7",
          note="WS-FIN-07$ görmək \"kompüter hesabı ələ keçib\" demək deyil: bu, prosesin SYSTEM kimi işlədiyini göstərir.", kind="tip"),
        S("Token Elevation Type və Mandatory Label",
          "UAC açıq olanda admin hesabının iki tokeni olur: məhdud (adi işlər üçün) və tam (\"Run as administrator\").",
          "Mandatory Label binada icazə səviyyəsidir: qonaq (Low), işçi (Medium), rəhbər (High), mühafizə sistemi (System).",
          table=[["Dəyər", "Mənası", "Nə vaxt"],
                 ["%%1936 TokenElevationTypeDefault (1)", "UAC tətbiq olunmur", "SYSTEM, servislər, UAC söndürülüb, built-in Administrator"],
                 ["%%1937 TokenElevationTypeFull (2)", "Tam admin tokeni", "\"Run as administrator\", elevation"],
                 ["%%1938 TokenElevationTypeLimited (3)", "Məhdud token", "Adi istifadəçi və ya admin-in adi prosesi"],
                 ["S-1-16-8192 Medium", "Adi istifadəçi səviyyəsi", "Explorer-dən başlayan proqramlar"],
                 ["S-1-16-12288 High", "Admin hüquqları", "Elevated proseslər"],
                 ["S-1-16-16384 System", "SYSTEM", "Servislər, sistem prosesləri"],
                 ["S-1-16-4096 Low", "Məhdud (sandbox)", "Brauzer renderer-ləri bəzən"]],
          note="Hücumçunun prosesləri Medium-dursa, onun bu kompüterdə admin hüququ yoxdur. Bu, onun niyə domen parollarına (spraying, Kerberoasting) yönəldiyini izah edir. Medium-dan High-a keçid (UAC bypass, T1548.002) ayrıca axtarılmalıdır.", kind="soc"),
        S("PID-lər və hex",
          "4688-də PID-lər onaltılıq (hex) yazılır: New Process ID 0x19cc = 6604. Task Manager və Get-Process isə onluq (decimal) göstərir.\n"
          "Proses ağacı qurmaq üçün: bir hadisənin New Process ID-si digərinin Creator Process ID-si ilə eynidirsə, ikincisi birincinin uşağıdır (vaxtı da yoxlayın: ana proses uşaqdan əvvəl yaranmalı və uşaq yaranarkən hələ işləməlidir).",
          "Vəsiqə nömrəsi bəzən başqa say sistemində yazılır: 0x145c və 5212 eyni işçidir.",
          code="PowerShell:  [Convert]::ToInt32('145c', 16)   # 5212\n             '0x{0:x}' -f 5212                  # 0x145c"),
    ],
    [
        Q("q1", "4688-də Account Name: WS-FIN-07$, Security ID: SYSTEM. Bu nə deməkdir?",
          ["Kompüter hesabı ələ keçib", "Proses SYSTEM kimi işləyən servis tərəfindən yaradılıb", "İstifadəçi anonimdir", "Proses uzaqdan başladılıb"], 1,
          "SYSTEM-in yaratdığı proseslərdə hesab adı kompüter hesabı kimi görünür."),
        Q("q2", "Hücumçunun bütün prosesləri TokenElevationTypeLimited və Medium Mandatory Level-dədir. Nəticə?",
          ["Hücumçu domen admindir", "Hücumçunun bu kompüterdə admin hüququ yoxdur (hələ)", "Proseslər sandbox-dadır", "UAC söndürülüb"], 1,
          "Medium = adi istifadəçi hüquqları."),
        Q("q3", "Creator Process ID 0x145c olan prosesin anası hansıdır?",
          ["PID 145", "PID 5212 olan proses", "PID 0x145c-dən sonra yaradılan proses", "Müəyyən etmək olmaz"], 1,
          "0x145c = 5212. New Process ID-si 0x145c olan prosesi (və vaxta görə uyğun olanı) axtarırsınız.",
          context="New Process Name:\tC:\\Windows\\System32\\cmd.exe\nCreator Process ID:\t0x145c\nCreator Process Name:\tC:\\Users\\a.karimova\\AppData\\Roaming\\UpdSync\\upd_sync.exe"),
        Q("q4", "Hansı Mandatory Label admin hüquqlu (elevated) prosesi göstərir?", ["Low", "Medium", "High", "Untrusted"], 2,
          "High Mandatory Level elevated admin prosesləridir; System isə SYSTEM-dir."),
    ],
)

# ---------------------------------------------------------------- 3. Command lines

CMDLINE = L(
    "command-line", "Command line: ən dəyərli sahə və onun riskləri",
    "Command line prosesin nə etdiyini göstərir: eyni cmd.exe həm zərərsiz, həm də təhlükəli ola bilər — fərqi parametrlərdədir. Amma command line həm də sirləri (parollar, tokenlər) loga yaza bilər.",
    [
        S("Command line-ı oxumaq",
          "Command line-da baxılacaq hissələr:\n"
          "• İcra faylının adı və yolu: \"C:\\Windows\\system32\\cmd.exe\".\n"
          "• Açarlar (switch-lər): /c (əmri icra et və bağlan), /k (açıq qal), -NoP, -W Hidden, -EncodedCommand (W6).\n"
          "• Hədəflər: fayl yolları, UNC yolları (\\\\server\\share), URL-lər, domen adları, hesab adları.\n"
          "• Gizlətmə: kodlaşdırma (base64), qəribə dırnaqlar və ^ simvolları (c^m^d), dəyişənlər (%COMSPEC%).\n"
          "cmd.exe /c ilə başladılan uşaq proses (net.exe) öz command line-ı ilə ayrıca 4688 yaradır. net.exe bəzi əmrlər üçün net1.exe-ni də başladır: bir əmr üç-dörd 4688 deməkdir.",
          "Command line tapşırıq vərəqəsidir: \"anbara get\" zərərsizdir, \"anbara get, seyfi aç, sənədləri götür\" isə sual doğurur.",
          code="cmd.exe   C:\\Windows\\system32\\cmd.exe /c net group \"Domain Admins\" /domain\nconhost   \\??\\C:\\Windows\\system32\\conhost.exe 0xffffffff -ForceV1\nnet.exe   net  group \"Domain Admins\" /domain\nnet1.exe  C:\\Windows\\system32\\net1  group \"Domain Admins\" /domain"),
        S("4689 və prosesin ömrü",
          "4689 (Process Termination) prosesin bitdiyini və Exit Status-u yazır. 4688 ilə 4689 arasındakı fərq prosesin nə qədər işlədiyini göstərir:\n"
          "• Saniyədən az işləyən cmd.exe /c: avtomatlaşdırılmış əmr (skript, implant).\n"
          "• Saatlarla işləyən naməlum proses: arxa planda qalan alət.\n"
          "• Exit Status 0x0 uğur, başqa dəyərlər xəta (məs. 0x1, 0x2, 0xC0000005).\n"
          "4689-un həcmi 4688 qədərdir; bəzi mühitlər onu audit etmir.",
          "Giriş və çıxış qeydləri birlikdə işçinin binada nə qədər qaldığını göstərir."),
        S("Command line-da sirlər",
          "Bəzi əmrlər parolu parametr kimi qəbul edir (net use ... /user:X parol, sqlcmd -P, curl -u). Command line logging açıqdırsa, parol açıq mətnlə 4688-ə, SIEM-ə və arxivlərə düşür.\n"
          "SOC üçün nəticələr:\n"
          "• Hücum zamanı: bu, hücumçunun hansı parolu bildiyini sübut edir.\n"
          "• Həmin parol artıq loglarda saxlanılır: hesab dəyişdirilməli, SIEM-də həmin hadisələrə giriş məhdudlaşdırılmalı (siyasətə görə maskalanmalı).\n"
          "• Adminlərin skriptlərində parolların command line-da ötürülməsi özü tapıntıdır.",
          "Tapşırıq vərəqəsinə seyfin şifrəsini yazmaq: vərəqə arxivə düşür və arxivə baxan hər kəs şifrəni görür.",
          note="Bu labdakı parol sintetikdir. Real hesabatlarda parolun özünü yazmayın: \"command line-da açıq parol var (Record ID ...)\" kifayətdir.", kind="warn"),
    ],
    [
        Q("q1", "cmd.exe /c ilə /k arasındakı fərq nədir?", ["Fərq yoxdur", "/c əmri icra edib bağlanır, /k açıq qalır", "/c admin üçündür", "/k gizli pəncərədir"], 1,
          "Avtomatlaşdırılmış alətlər adətən /c istifadə edir: qısa ömürlü cmd.exe."),
        Q("q2", "Bir 'net group ... /domain' əmri neçə 4688 yarada bilər?",
          ["Yalnız bir", "cmd.exe, conhost.exe, net.exe və net1.exe: dörd", "Heç biri", "İki 4624"], 1,
          "Hər yeni proses ayrıca 4688-dir."),
        Q("q3", "4688-də parol açıq görünür. Hansı addım YANLIŞDIR?",
          ["Hesabın parolunu dəyişmək", "SIEM-də həmin hadisələrə girişi məhdudlaşdırmaq", "Parolu insident hesabatına və çata köçürmək", "Parolun hücumçuya məlum olduğunu qeyd etmək"], 2,
          "Parolun özü hesabatlara yazılmır; Record ID-yə istinad kifayətdir."),
        Q("q4", "Bu prosesin ömrü nə deyir?",
          ["Uzun müddət işləyən arxa plan alətidir", "Saniyədən az işləyib: bir əmri icra edib bağlanan cmd.exe /c", "Proses çökdü", "Proses hələ işləyir"], 1,
          "4688 09:01:40.112, 4689 09:01:40.532: 0,4 saniyə.",
          context="09:01:40.112  4688  cmd.exe  0x19cc  cmd.exe /c whoami /all\n09:01:40.532  4689  cmd.exe  0x19cc  Exit Status: 0x0"),
    ],
)

# ---------------------------------------------------------------- 4. Parent-child

TREE = L(
    "parent-child", "Ana-uşaq əlaqəsi: normal və şübhəli proses ağacları",
    "Hər prosesin anası var və Windows-da ağaclar çox vaxt eyni nümunəni izləyir. Ən güclü siqnallardan biri gözlənilməz ana-uşaq cütüdür: Word-un PowerShell başlatması, istifadəçi qovluğundakı naməlum proqramın cmd.exe başlatması.",
    [
        S("Normal ağac",
          "Windows açılanda və istifadəçi daxil olanda gözlənilən zəncir:",
          "Şirkətin struktur sxemi: direktor şöbə rəhbərlərini, onlar işçiləri təyin edir. Kimsə sxemdə olmayan yerdən gəlirsə, diqqət çəkir.",
          table=[["Proses", "Normal anası", "Qeyd"],
                 ["smss.exe", "System (4)", "Session Manager"],
                 ["wininit.exe, csrss.exe", "smss.exe (bitmiş nüsxə)", "Ana proses artıq olmaya bilər"],
                 ["services.exe, lsass.exe", "wininit.exe", "Hər biri yalnız bir nüsxə"],
                 ["svchost.exe", "services.exe", "Başqa ana: şübhəli (və ya masquerading)"],
                 ["userinit.exe → explorer.exe", "winlogon.exe → userinit.exe", "userinit explorer-i başladıb bağlanır"],
                 ["İstifadəçi proqramları", "explorer.exe", "Outlook, Excel, Chrome, Notepad"],
                 ["conhost.exe", "Konsol prosesi (cmd, powershell, net)", "Hər konsol proqramına bir"]]),
        S("Şübhəli cütlər",
          "Tez-tez araşdırılan nümunələr (MITRE-də müvafiq texnikalar):\n"
          "• Office (WINWORD, EXCEL, OUTLOOK) → cmd.exe, powershell.exe, wscript.exe, mshta.exe, rundll32.exe: makro və ya istismar (T1204.002, T1059).\n"
          "• Brauzer → cmd/powershell: brauzer istismarı və ya istifadəçinin endirdiyi fayl.\n"
          "• İstifadəçi qovluğundakı (AppData, Temp, Downloads, Public) imzasız proqram → cmd.exe/powershell.exe: implant (T1059.003).\n"
          "• w3wp.exe, sqlservr.exe, java.exe (server proqramı) → cmd.exe: web shell və ya servis istismarı (T1505.003).\n"
          "• lsass.exe-nin uşağı: demək olar ki, heç vaxt normal deyil.\n"
          "• services.exe → cmd.exe /c ... : servis kimi icra (PsExec tipli, T1569.002; W8).\n"
          "• wmiprvse.exe → powershell/cmd: WMI ilə uzaqdan icra (T1047).",
          "Mühasibat proqramının birdən anbarın açarlarını istəməsi: proqramın işi bu deyil.",
          code="WS-FIN-07 ağacı (W1 + W5):\nexplorer.exe (3896)\n└─ OUTLOOK.EXE (4410)\n   └─ WINWORD.EXE (6688)\n      └─ powershell.exe (7996)  -EncodedCommand\n         └─ upd_sync.exe (5212) AppData\\Roaming\\UpdSync\n            ├─ cmd.exe /c whoami /all\n            ├─ cmd.exe /c net user /domain\n            └─ ..."),
        S("Ağacı qurarkən diqqət",
          "• 4688-də ana prosesin yalnız adı və PID-i var. Ana proses modulun vaxt aralığından əvvəl başlaya bilər (upd_sync.exe 08:54:58-də, W1-də).\n"
          "• PID təkrarlanır: ana kimi göstərilən PID-in həmin vaxtda hansı proses olduğunu yoxlayın.\n"
          "• Ana proses bitmiş ola bilər (userinit.exe → explorer.exe).\n"
          "• Bəzi texnikalar ana prosesi saxtalaşdırır (parent PID spoofing, T1134.004): Sysmon/EDR ilə əlavə yoxlama lazımdır.\n"
          "• Brauzerlər öz nüsxələrini çox sayda başladır (chrome.exe → chrome.exe --type=renderer): bu normaldır.",
          "Sxemi qurarkən işçinin vəsiqə nömrəsi ilə yanaşı işə qəbul tarixinə də baxın: eyni nömrə əvvəl başqasına verilmiş ola bilər."),
    ],
    [
        Q("q1", "Hansı cüt ən çox şübhəlidir?",
          ["explorer.exe → EXCEL.EXE", "EXCEL.EXE → splwow64.exe", "WINWORD.EXE → powershell.exe", "chrome.exe → chrome.exe --type=renderer"], 2,
          "Word-un PowerShell başlatması makro/istismar əlamətidir. splwow64 çap üçündür, chrome renderer-ləri normaldır."),
        Q("q2", "svchost.exe-nin normal anası hansıdır?", ["explorer.exe", "services.exe", "lsass.exe", "cmd.exe"], 1,
          "svchost.exe servis host-udur və services.exe tərəfindən başladılır."),
        Q("q3", "Bu ağacın ən vacib tapıntısı nədir?",
          ["cmd.exe-nin conhost.exe başlatması", "İstifadəçi AppData qovluğundakı proqramın cmd.exe ilə domen sorğuları başlatması", "net.exe-nin net1.exe başlatması", "Heç nə"], 1,
          "conhost və net1 normaldır; ana prosesin özü (AppData-dakı naməlum proqram) problemdir.",
          context="upd_sync.exe (C:\\Users\\a.karimova\\AppData\\Roaming\\UpdSync)\n└─ cmd.exe /c net user /domain\n   ├─ conhost.exe 0xffffffff -ForceV1\n   └─ net.exe user /domain\n      └─ net1.exe user /domain"),
    ],
)

# ---------------------------------------------------------------- 5. Locations and masquerading

PATHS = L(
    "paths-masquerading", "Yollar, adlar və masquerading",
    "Eyni ad müxtəlif yerlərdə fərqli şey deməkdir: C:\\Windows\\System32\\svchost.exe sistem faylıdır, C:\\Users\\...\\AppData\\svchost.exe isə demək olar ki, həmişə zərərlidir. Hücumçular faylları sistem proqramlarına bənzər adlarla adlandırır (T1036 Masquerading).",
    [
        S("Normal və riskli yerlər",
          "İstifadəçinin yazma icazəsi olan qovluqlar hücumçu üçün əlverişlidir, çünki admin hüququ tələb etmir:",
          "Rəsmi sənədlər arxivdə (System32) saxlanılır. Kimsə \"rəsmi sənədi\" öz çantasından çıxarırsa, yoxlamaq lazımdır.",
          table=[["Yol", "Kimin yazma icazəsi var", "Qiymətləndirmə"],
                 ["C:\\Windows\\System32, SysWOW64", "Yalnız admin / TrustedInstaller", "Sistem faylları"],
                 ["C:\\Program Files, Program Files (x86)", "Admin", "Quraşdırılmış proqramlar"],
                 ["C:\\Users\\<user>\\AppData\\Local, Roaming", "İstifadəçi", "Bəzi proqramlar (Teams, Chrome yeniləmələri) normal; naməlum exe şübhəli"],
                 ["%TEMP%, Downloads, Desktop", "İstifadəçi", "Endirilmiş və açılmış fayllar: diqqət"],
                 ["C:\\Users\\Public, C:\\ProgramData", "Bütün istifadəçilər", "Hücumçuların sevimli yerləri; Defender kimi bəzi məhsullar da ProgramData-dadır"],
                 ["C:\\Windows\\Temp", "SYSTEM, admin", "Servislərin müvəqqəti faylları; uzaqdan icra"]]),
        S("Masquerading nümunələri",
          "• Sistem adı, səhv yer: C:\\ProgramData\\svchost.exe, C:\\Users\\Public\\lsass.exe.\n"
          "• Hərf oyunları: scvhost.exe, svch0st.exe, lsasss.exe, explorer.exe əvəzinə exp1orer.exe.\n"
          "• Etibarlı görünən ad: upd_sync.exe, GoogleUpdate.exe (yanlış yerdə), OneDriveSync.exe.\n"
          "• Uzantı oyunu: Faktura.pdf.exe (Explorer uzantını gizlədir).\n"
          "• Sistem faylının surəti başqa adla (məs. powershell.exe → updater.exe): adı dəyişsə də, Sysmon 1-də OriginalFileName əsl adı göstərir (W7).\n"
          "Yoxlama: tam yol, imza (Authenticode), hash, fayl versiyası məlumatı, faylın yaranma vaxtı.",
          "Adı \"Mühasib\" olan, amma heç kimin tanımadığı və vəsiqəsi olmayan şəxs.",
          note="upd_sync.exe-nin imzası, versiya məlumatı (W1-də Sysmon 1: Description \"-\", Company \"-\") yoxdur və AppData\\Roaming-dən işləyir: masquerading + qeyri-standart yer.", kind="soc"),
        S("Yolları qaydaya çevirmək",
          "Aşkarlama qaydalarında adla yanaşı yolu da yoxlayın:\n"
          "• Sistem prosesinin adı + System32 xaricində yol → alert.\n"
          "• İstifadəçi qovluqlarından işləyən, imzasız exe → cmd/powershell/şəbəkə əlaqəsi → yüksək prioritet.\n"
          "• Allowlist-ə yalnız adı yox, yol + imzalayan + ana prosesi əlavə edin. \"chrome.exe hər yerdə icazəlidir\" qaydası C:\\Users\\Public\\chrome.exe-ni də buraxır.",
          "Qapıdakı mühafizəçiyə \"adı Elvin olanı burax\" yox, \"vəsiqəsi olan, bu şöbədə işləyən Elvini burax\" deyirik.",
          code="Pseudo-qayda:\n  EventID = 4688\n  AND NewProcessName ENDS WITH \"\\\\svchost.exe\"\n  AND NOT NewProcessName IN (\"C:\\\\Windows\\\\System32\\\\svchost.exe\",\n                             \"C:\\\\Windows\\\\SysWOW64\\\\svchost.exe\")"),
    ],
    [
        Q("q1", "Hansı yol ən çox şübhəlidir?",
          ["C:\\Windows\\System32\\svchost.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "C:\\Users\\Public\\svchost.exe", "C:\\Windows\\SysWOW64\\cmd.exe"], 2,
          "svchost.exe yalnız System32 (və SysWOW64) qovluğundan işləməlidir."),
        Q("q2", "Niyə hücumçular AppData, Temp və Public qovluqlarını seçir?",
          ["Orada fayllar şifrələnir", "Adi istifadəçinin yazma icazəsi var: admin hüququ lazım deyil", "Antivirus oraya baxmır", "Windows oranı silə bilmir"], 1,
          "Medium səviyyəli hücumçu System32-yə yaza bilməz, amma öz profilinə yaza bilər."),
        Q("q3", "Allowlist üçün ən etibarlı yanaşma hansıdır?",
          ["Yalnız fayl adı", "Yol + imzalayan + ana proses (və mümkünsə hash)", "Yalnız ana proses", "Yalnız istifadəçi adı"], 1,
          "Ad asanlıqla saxtalaşdırılır; birləşmiş şərtlər daha etibarlıdır."),
    ],
)

# ---------------------------------------------------------------- 6. LOLBins

LOLBINS = L(
    "lolbins", "Living off the land: sistem proqramlarının sui-istifadəsi",
    "Hücumçular çox vaxt öz alətlərini gətirmək əvəzinə Windows-un daxili proqramlarından (LOLBins) istifadə edir: onlar imzalıdır və adi görünür. Bu proqramları qadağan etmək olmur, ona görə aşkarlama ana proses, command line və kontekstə əsaslanır.",
    [
        S("Tez-tez görünən daxili proqramlar",
          "Aşağıdakı proqramların hər birinin gündəlik qanuni istifadəsi var. Cədvəl SOC-un nəyə baxmalı olduğunu göstərir:",
          "Binada hər işçinin açarı, nərdivanı və alət qutusu var. Sual alətin özü deyil, onu kimin, harada, nə üçün istifadə etdiyidir.",
          table=[["Proqram", "Qanuni istifadə", "Diqqət çəkən kontekst"],
                 ["cmd.exe", "Skriptlər, admin işi", "Office, brauzer və ya naməlum proqramdan; qısa ömürlü /c seriyaları"],
                 ["powershell.exe", "İdarəetmə, SCCM/Intune skriptləri", "-EncodedCommand, -W Hidden, yükləmə; W6"],
                 ["rundll32.exe", "Control Panel applet-ləri, sistem funksiyaları", "İstifadəçi qovluğundakı DLL, URL, qəribə ixrac adları, şəbəkə əlaqəsi"],
                 ["regsvr32.exe", "COM komponentlərinin qeydiyyatı", "/i: ilə URL, scrobj.dll (T1218.010)"],
                 ["mshta.exe", "HTA tətbiqləri (nadir)", "URL və ya javascript: parametri (T1218.005)"],
                 ["certutil.exe", "Sertifikatların idarəsi", "-urlcache, -decode: fayl yükləmə və açma (T1105, T1140)"],
                 ["bitsadmin.exe", "Fon yükləmələri", "/transfer ilə xarici URL (T1197)"],
                 ["schtasks.exe", "Planlaşdırılmış tapşırıqlar", "/create, AppData-dakı exe (T1053.005; W8)"],
                 ["wmic.exe", "WMI sorğuları (köhnəlmiş)", "process call create, /node: (T1047)"]]),
        S("Eyni proqram, fərqli kontekst",
          "WS-FIN-07-dən iki nümunə:\n"
          "• rundll32.exe shell32.dll,Control_RunDLL \"C:\\Windows\\System32\\main.cpl\" — ana: explorer.exe, istifadəçi a.karimova, siçan parametrləri: normal.\n"
          "• powershell.exe -ExecutionPolicy Bypass -File \"C:\\Windows\\CCM\\SystemTemp\\HardwareInventory.ps1\" — ana: CcmExec.exe (Configuration Manager agenti), SYSTEM: normal, \"Bypass\" sözünə baxmayaraq.\n"
          "Əksinə, upd_sync.exe → cmd.exe /c whoami /all: daxili proqram (whoami), amma ana proses və ardıcıllıq onu hücuma çevirir.",
          "Nərdivanı təmizlikçi daşıyırsa normaldır; gecə saat ikidə arxa pəncərəyə dayanmış nərdivan başqa məsələdir."),
        S("Aşkarlama strategiyası",
          "• Ana + uşaq + parametr birləşməsi: \"rundll32\" tək qayda deyil, \"rundll32 + DLL istifadəçi qovluğunda\" qaydadır.\n"
          "• Nadirlik: bu kompüterdə və ya bütün şirkətdə bu command line neçə dəfə görünüb? (stack counting)\n"
          "• Ardıcıllıq: bir neçə dəqiqədə 5–10 fərqli kəşfiyyat əmri.\n"
          "• Şəbəkə əlaqəsi: LOLBin xarici IP-yə qoşulursa (Sysmon 3, W7).\n"
          "LOLBAS layihəsi (lolbas-project.github.io) bu proqramların sui-istifadə formalarını aşkarlama məqsədi ilə kataloqlaşdırır.",
          "Bir alətə görə deyil, alətlərin birləşməsinə və vaxtına görə şübhələnirik.",
          note="LOLBin-ləri bloklamaq çox vaxt mümkün deyil. Lakin mshta, wscript kimi nadir istifadə olunanlar üçün AppLocker/WDAC ilə məhdudlaşdırma real seçimdir.", kind="tip"),
    ],
    [
        Q("q1", "Bu hadisə necə qiymətləndirilməlidir?",
          ["Zərərli: rundll32 həmişə hücumdur", "Normal: explorer-dən, sistem DLL-i ilə Control Panel applet-i açılıb", "Masquerading", "Uzaqdan icra"], 1,
          "Ana proses explorer, DLL shell32 (System32), applet main.cpl: siçan parametrləri.",
          context="Creator Process Name:\tC:\\Windows\\explorer.exe\nProcess Command Line:\t\"C:\\Windows\\system32\\rundll32.exe\" shell32.dll,Control_RunDLL \"C:\\Windows\\System32\\main.cpl\""),
        Q("q2", "Hansı certutil istifadəsi araşdırılmalıdır?",
          ["certutil -store My", "certutil -urlcache -f http://... fayl.exe", "certutil -viewstore", "certutil -verify cert.cer"], 1,
          "-urlcache ilə xarici ünvandan fayl yükləmək certutil-in sui-istifadəsidir (T1105)."),
        Q("q3", "LOLBin-lərə qarşı ən praktik aşkarlama yanaşması hansıdır?",
          ["Bütün LOLBin-ləri silmək", "Ana proses, parametrlər, nadirlik və ardıcıllığı birlikdə qiymətləndirmək", "Yalnız adlara görə alert", "Heç nə etmək olmaz"], 1,
          "Kontekst əsaslı qaydalar yanlış həyəcanları azaldır və real hücumları tutur."),
    ],
)

# ---------------------------------------------------------------- 7. Discovery commands

DISCOVERY = L(
    "discovery", "Kəşfiyyat əmrləri: hücumçu nəyi öyrənməyə çalışır?",
    "Kompüterə girən hücumçu əvvəlcə ətrafı öyrənir: kim olduğunu, domen adminlərini, DC-ləri, parol siyasətini, servis hesablarını. Bu əmrlərin hər biri adminlər üçün adi işdir; şübhəni qısa müddətdə bir-birinin ardınca gəlmələri, qeyri-adi ana proses və adi istifadəçinin kompüteri yaradır.",
    [
        S("Əmrlər və MITRE",
          "WS-FIN-07-də görünən və tez-tez rast gəlinən kəşfiyyat əmrləri:",
          "Yeni gələn \"işçi\" binanın planını, mühafizəçilərin növbə cədvəlini və seyflərin siyahısını soruşur.",
          table=[["Əmr", "Nəyi öyrənir", "MITRE"],
                 ["whoami /all", "Öz hesabı, qrupları, hüquqları", "T1033 System Owner/User Discovery"],
                 ["net user /domain", "Domen istifadəçilərinin siyahısı", "T1087.002 Domain Account"],
                 ["net group \"Domain Admins\" /domain", "Domen adminləri", "T1069.002 Domain Groups"],
                 ["nltest /dclist:<domen>", "Domain controller-lər", "T1018 Remote System Discovery"],
                 ["net accounts /domain", "Parol və lockout siyasəti", "T1201 Password Policy Discovery"],
                 ["setspn -Q */*", "SPN-i olan hesablar (Kerberoasting hədəfləri)", "T1087.002 (T1558.003 hazırlığı)"],
                 ["ipconfig /all, systeminfo", "Şəbəkə və sistem məlumatı", "T1016, T1082"],
                 ["tasklist, quser", "Proseslər, daxil olmuş istifadəçilər", "T1057, T1033"]]),
        S("Kəşfiyyat və sonrakı addımların əlaqəsi",
          "Kəşfiyyatın dəyəri ondan sonra gələn hadisələrlə birlikdə görünür. WS-FIN-07-də (UTC):\n"
          "• 09:01:40–09:02:04 whoami, net user, net group, nltest → 09:02:10 SRV-FS-01-də spraying (W2).\n"
          "• 09:11:48 net accounts /domain (lockout həddi 10) → 09:12:02 DC-01-də hər hesaba 8 parol (W3): hücumçu həddin altında qalmağa çalışıb.\n"
          "• 09:35:40 setspn -Q */* → 09:35:58 Kerberoasting (W4).\n"
          "• 10:04:11 net use ... svc_backup → 10:04:12 svc_backup TGT (W4).\n"
          "Bu korrelyasiya hücumçunun niyyətini və ardıcıllığını göstərir və hesabatda zaman xətti kimi yazılır.",
          "Kəşfiyyatçının hər sualından sonra müvafiq qapıya yaxınlaşması: əvvəl soruşur, sonra edir.",
          note="Spraying, brute force və bilet sorğuları implantın daxilində edilib: onlar üçün 4688 yoxdur. Yalnız cmd.exe ilə işə salınan əmrlər proses yaradır.", kind="soc"),
        S("Admin və hücumçu: fərqi necə görmək?",
          "IT adminləri də whoami, nltest, net group işlədir. Fərqləndirici əlamətlər:\n"
          "• Kompüter: admin iş stansiyası (WS-IT-02) yoxsa mühasibat kompüteri?\n"
          "• Hesab: admin hesabı yoxsa adi istifadəçi?\n"
          "• Ana proses: explorer → cmd (insan) yoxsa naməlum exe → cmd /c (avtomat)?\n"
          "• Sürət: əmrlər arasında saniyələr (skript) yoxsa dəqiqələr (insan)?\n"
          "• Ardıcıllıq: kəşfiyyat → autentifikasiya anomaliyaları.\n"
          "• Tiket və iş qrafiki.",
          "Mühasibin domen adminlərinin siyahısını soruşması özü sual doğurur, IT adminin soruşması isə yox.",
          code="Pseudo-qayda (burst):\n  EventID = 4688 AND NewProcessName IN (whoami.exe, net.exe, nltest.exe,\n                                       setspn.exe, systeminfo.exe, ipconfig.exe)\n  | group by Computer, SubjectUserName within 10m\n  | where distinct(NewProcessName) >= 3"),
    ],
    [
        Q("q1", "net accounts /domain hansı məlumatı verir və MITRE texnikası hansıdır?",
          ["Domen adminləri, T1069.002", "Parol və lockout siyasəti, T1201", "DC siyahısı, T1018", "SPN-lər, T1558.003"], 1,
          "Hücumçu lockout həddini öyrənib brute force-u onun altında saxlaya bilər."),
        Q("q2", "setspn -Q */* əmrindən 18 saniyə sonra DC-də nə gözləmək olar?",
          ["4740", "Eyni hesabdan çoxlu RC4 4769 (Kerberoasting)", "4720", "7045"], 1,
          "setspn SPN-ləri siyahıya alır; ardınca servis biletləri istənilir."),
        Q("q3", "Bu nümunə kimə aiddir?",
          ["IT adminin adi işinə", "Avtomatlaşdırılmış kəşfiyyata: naməlum ana proses, saniyələr fərqi, adi istifadəçi", "Windows yeniləməsinə", "Antivirusa"], 1,
          "Ana proses upd_sync.exe, 24 saniyədə dörd fərqli kəşfiyyat əmri, mühasibat kompüteri.",
          context="09:01:40  upd_sync.exe → cmd.exe /c whoami /all\n09:01:52  upd_sync.exe → cmd.exe /c net user /domain\n09:01:58  upd_sync.exe → cmd.exe /c net group \"Domain Admins\" /domain\n09:02:04  upd_sync.exe → cmd.exe /c nltest /dclist:cdslab.example"),
    ],
)

# ---------------------------------------------------------------- 8. Baselines and false positives

BASELINE = L(
    "process-baseline", "Baseline və yanlış həyəcanlar: SYSTEM skriptləri, yeniləmələr, brauzerlər",
    "Proses hadisələrinin böyük hissəsi idarəetmə agentləri, yeniləmələr və brauzerlərdən gəlir. Onların bəziləri qorxulu görünür (-ExecutionPolicy Bypass, rundll32, SYSTEM kimi PowerShell). Baseline olmadan analitik ya hər şeyə alert açır, ya da real hücumu səs-küydə itirir.",
    [
        S("Tipik qanuni proseslər",
          "WS-FIN-07-də 09:00–10:06 arasında hücumla əlaqəsi olmayan proseslər:",
          "Binada hər gün təmizlikçilər, kuryerlər və texniki xidmət işləyir: onları tanımaq lazımdır ki, yad adam fərqlənsin.",
          table=[["Proses", "Ana", "Hesab", "Niyə normaldır"],
                 ["powershell.exe -ExecutionPolicy Bypass -File ...\\CCM\\SystemTemp\\HardwareInventory.ps1", "CcmExec.exe", "SYSTEM (WS-FIN-07$)", "Configuration Manager agentinin inventar skripti; bütün kompüterlərdə eyni"],
                 ["MpCmdRun.exe SignaturesUpdateService", "svchost.exe", "SYSTEM", "Defender imza yeniləməsi"],
                 ["wuauclt.exe /RunHandlerComServer", "svchost.exe", "SYSTEM", "Windows Update"],
                 ["EXCEL.EXE \\\\SRV-FS-01...\\Finance\\Budget_2026.xlsx", "explorer.exe", "a.karimova", "Mühasibin öz işi"],
                 ["splwow64.exe 12288", "EXCEL.EXE", "a.karimova", "64-bit çap köməkçisi"],
                 ["chrome.exe --type=renderer", "chrome.exe", "a.karimova", "Brauzerin öz prosesləri"]]),
        S("Allowlist düzgün qurmaq",
          "Yanlış həyəcanı bağlamaq üçün qayda istisnası yaradarkən:\n"
          "• Ən dar şərt: ana proses + yol + command line nümunəsi + hesab. \"powershell.exe hamısı\" yox.\n"
          "• Qanuni mənbəni təsdiqləyin: CMDB, dəyişiklik tiketi, eyni command line-ın bütün kompüterlərdə görünməsi.\n"
          "• İstisnaları sənədləşdirin və vaxtaşırı yoxlayın: hücumçu CCM qovluğuna fayl yaza bilirsə, istisna boşluğa çevrilir.\n"
          "• Səs-küyü azaltmaq üçün aqreqasiya (stack counting): 400 kompüterdə eyni olan command line ilə yalnız birində görünən command line fərqli prioritetdir.",
          "Təmizlikçiyə \"hər qapıdan keç\" yox, \"səhər 7–9 arası, bu mərtəbələrdə, öz vəsiqəsi ilə\" icazəsi.",
          note="\"-ExecutionPolicy Bypass\" özlüyündə zərərli deyil: bir çox idarəetmə alətləri onu istifadə edir. Execution Policy təhlükəsizlik sərhədi deyil.", kind="tip"),
        S("Stack counting nümunəsi",
          "Bir həftəlik 4688-ləri CommandLine üzrə qruplaşdırıb ən nadir olanlara baxmaq kəşf (hunting) üçün sadə və effektiv üsuldur:",
          "Şirkətdə hamı eyni formanı geyinir; fərqli geyimdə olan bir nəfər dərhal görünür.",
          code="Nəticə (nümunə, 412 iş stansiyası, 7 gün):\n  Say     Kompüter  CommandLine\n  2884    412       powershell.exe ... -File C:\\Windows\\CCM\\SystemTemp\\HardwareInventory.ps1\n  1236    412       MpCmdRun.exe SignaturesUpdateService ...\n  1       1         cmd.exe /c setspn -T cdslab.example -Q */*\n  1       1         cmd.exe /c net accounts /domain"),
    ],
    [
        Q("q1", "SYSTEM kimi CcmExec.exe-dən başlayan powershell.exe -ExecutionPolicy Bypass -File C:\\Windows\\CCM\\SystemTemp\\HardwareInventory.ps1 — ilkin qiymət?",
          ["Kritik hücum", "Çox güman ki, Configuration Manager inventarı: bütün kompüterlərdə eyni olduğunu yoxlayıb bağlamaq", "Masquerading", "UAC bypass"], 1,
          "Ana proses, yol və hesab idarəetmə agentinə uyğundur. Yoxlama: eyni command line-ın digər kompüterlərdə də olması."),
        Q("q2", "Hansı istisna qaydası ən təhlükəlidir?",
          ["ParentImage = CcmExec.exe AND CommandLine contains \\CCM\\SystemTemp\\", "Image = powershell.exe (hamısı)", "Image = MpCmdRun.exe AND Parent = svchost.exe", "Image = splwow64.exe AND Parent = EXCEL.EXE"], 1,
          "Bütün powershell.exe-ni istisna etmək W1-dəki hücumu da gizlədərdi."),
        Q("q3", "Stack counting-də hansı sətir ilk araşdırılmalıdır?",
          ["412 kompüterdə 2884 dəfə görünən command line", "Yalnız bir kompüterdə bir dəfə görünən cmd.exe /c setspn ...", "Defender yeniləməsi", "Chrome renderer"], 1,
          "Nadir və kəşfiyyata uyğun command line-lar yüksək prioritetdir."),
    ],
)

# ---------------------------------------------------------------- 9. Workflow

WORKFLOW = L(
    "process-workflow", "Proses alertini araşdırmaq: ağac, mənşə, təsir",
    "Proses alertində məqsəd tək hadisəni deyil, bütün ağacı görməkdir: bu proses haradan gəldi (mənşə), nə etdi (uşaqlar, command line-lar), hansı hesabla və hüquqlarla, və digər loglarda (autentifikasiya, şəbəkə) hansı izləri qoydu.",
    [
        S("Addımlar",
          "1. Alert hadisəsini açın: image, command line, ana proses, hesab, Logon ID, Mandatory Label.\n"
          "2. Yuxarı gedin: ana prosesin 4688-ini tapın (New Process ID = Creator Process ID), sonra onun anasını — normal ağaca çatana qədər (explorer, services).\n"
          "3. Aşağı gedin: Creator Process ID = şübhəli PID olan bütün 4688-lər (uşaqlar, nəvələr).\n"
          "4. Zaman xətti qurun və command line-ları qruplaşdırın: kəşfiyyat, yükləmə, persistence, lateral movement.\n"
          "5. Korrelyasiya: eyni vaxtlarda serverlərdə 4624/4625/4768/4769 (W2–W4), şəbəkə (Sysmon 3/firewall).\n"
          "6. Təsir: hansı hesablar, hansı serverlər, hansı sirlər (command line-da parol)?\n"
          "7. Tədbirlər və hesabat.",
          "Bir şübhəli işçini tapanda soruşuruq: onu kim gətirdi, o kimi gətirdi, nə etdi, kimlə danışdı?",
          table=[["Sual", "Filtr"],
                 ["Uşaqlar", "Event IDs: 4688, Find: Creator Process ID: 0x145c"],
                 ["Proses nə qədər işləyib?", "4689, Process ID eyni"],
                 ["Eyni sessiyanın bütün prosesləri", "Find: Logon ID 0x3E1A2F4"],
                 ["Kəşfiyyat əmrləri", "Find: /domain, nltest, setspn, whoami"],
                 ["Command line-da sirlər", "Find: /user:, -P , password"]]),
        S("PowerShell ilə proses ağacı",
          "Event Viewer-də bir-bir axtarmaq əvəzinə Get-WinEvent ilə uşaqları çıxarmaq (yalnız oxuyur):",
          "Ailə ağacını arxivdə tək-tək yox, bir sorğu ilə çıxarmaq.",
          code="$p = '0x145c'\nGet-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime='2026-11-18 13:00'} | ForEach-Object {\n"
               "  $x = [xml]$_.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }\n"
               "  if ($d.ProcessId -eq $p) {\n"
               "    [pscustomobject]@{ Time = $_.TimeCreated; Pid = $d.NewProcessId; Image = $d.NewProcessName; Cmd = $d.CommandLine }\n"
               "  }\n"
               "} | Sort-Object Time | Format-Table -AutoSize -Wrap"),
        S("Cavab tədbirləri",
          "Proses səviyyəsində tapılan aktiv implant üçün:\n"
          "• Kompüteri təcrid etmək (EDR/şəbəkə) — prosesi öldürməzdən əvvəl: yaddaş və artefaktlar sübutdur.\n"
          "• Sübutların toplanması: yaddaş dump-ı (IR komandası), implantın faylı və hash-i, persistence (W8).\n"
          "• Command line-dan çıxan nəticələr: istifadə olunan hesabların parolları, hədəf serverlər.\n"
          "• Hunting: eyni ana proses adı, eyni yol nümunəsi, eyni command line-lar bütün kompüterlərdə.\n"
          "• Uzunmüddətli: command line logging və 4688-in hər yerdə aktiv olması, ASR qaydaları (Office-in uşaq proses yaratmasının bloklanması), AppLocker/WDAC.",
          "Oğrunu binada tapanda qapıları bağlayırıq, amma onu dərhal çölə atmırıq: əvvəlcə nə götürdüyünü və kimlə işlədiyini öyrənirik.",
          note="Microsoft Defender ASR qaydası \"Block all Office applications from creating child processes\" W1-dəki WINWORD → powershell zəncirini dayandırardı.", kind="tip"),
    ],
    [
        Q("q1", "Şübhəli prosesin uşaqlarını necə tapırsınız?",
          ["New Process ID = şübhəli PID olan hadisələr", "Creator Process ID = şübhəli PID olan 4688-lər (vaxta uyğun)", "4624-lərdən", "Yalnız Sysmon ilə mümkündür"], 1,
          "Uşaqların Creator Process ID sahəsi ananın PID-idir."),
        Q("q2", "Aktiv implant tapıldı. İlk addım hansıdır?",
          ["Prosesi dərhal öldürüb faylı silmək", "Kompüteri təcrid edib sübutları (yaddaş, fayl, hash) toplamaq, sonra təmizləmək", "Kompüteri yenidən başlatmaq", "Heç nə etməmək"], 1,
          "Prosesi öldürmək və ya yenidən başlatmaq yaddaşdakı sübutları itirir."),
        Q("q3", "Hansı uzunmüddətli tədbir W1-dəki Office → PowerShell zəncirini birbaşa dayandırar?",
          ["Lockout həddini azaltmaq", "ASR: Office proqramlarının uşaq proses yaratmasını bloklamaq", "4689 auditini açmaq", "Kerberos RC4-ü söndürmək"], 1,
          "Bu ASR qaydası makronun PowerShell başlatmasının qarşısını alır."),
    ],
)

LESSONS = (BASICS, E4688, CMDLINE, TREE, PATHS, LOLBINS, DISCOVERY, BASELINE, WORKFLOW)

# ---------------------------------------------------------------- Lab on WS-FIN-07 (process slice)

LAB = (
    T("l1", "events", "cmd.exe proseslərini hansı proqram başladıb? (proqramın adı)",
      "upd_sync.exe (C:\\Users\\a.karimova\\AppData\\Roaming\\UpdSync\\upd_sync.exe, PID 0x145c = 5212): W1-də Word → PowerShell zənciri ilə yüklənən implant.",
      accept=("upd_sync.exe", "upd_sync", "C:\\Users\\a.karimova\\AppData\\Roaming\\UpdSync\\upd_sync.exe"),
      hint="Event IDs: 4688, Find: cmd.exe /c. Creator Process Name sahəsinə baxın.", level="beginner"),
    T("l2", "events", "upd_sync.exe neçə cmd.exe prosesi başladıb?",
      "8: whoami /all, net user /domain, net group \"Domain Admins\" /domain, nltest /dclist, net accounts /domain, setspn -Q */*, net use ... svc_backup, dir \\\\SRV-FS-01...\\Backup$.",
      accept=("8", "səkkiz"), hint="Event IDs: 4688, Find: upd_sync.exe. conhost/net/net1-i saymayın: onların anası cmd.exe-dir.", level="beginner"),
    T("l3", "events", "Bu cmd.exe prosesləri hansı hesabın adından işləyib? (hesab adı)",
      "a.karimova (Logon ID 0x3E1A2F4): implant istifadəçinin interaktiv sessiyasında işləyir.",
      accept=("a.karimova", "CDSLAB\\a.karimova"), hint="Creator Subject → Account Name.", level="beginner"),
    T("l4", "events", "Hücumçu proseslərinin Mandatory Label-i nədir və bu nə deməkdir?",
      "Medium Mandatory Level, TokenElevationTypeLimited: hücumçunun WS-FIN-07-də admin hüququ yoxdur. Buna görə o, yerli imtiyaz əvəzinə domen parollarını hədəf alıb (spraying, Kerberoasting).",
      options=("Medium: admin hüququ yoxdur, adi istifadəçi səviyyəsi", "High: hücumçu admin hüququ qazanıb", "System: kompüter tam ələ keçib", "Low: proses sandbox-dadır"),
      correct=0, level="intermediate"),
    T("l5", "events", "DC-01-də Kerberos brute force 09:12:02 UTC-də başlayıb (W3). Ondan bir az əvvəl WS-FIN-07-də hansı əmr işlədilib?",
      "09:11:48 UTC cmd.exe /c net accounts /domain: parol və lockout siyasətinin öyrənilməsi (T1201). Hücumçu həddin (10) altında qalmaq üçün hər hesaba 8 parol yoxlayıb.",
      options=("net accounts /domain: lockout siyasətini öyrənmək", "whoami /all", "setspn -Q */*", "nltest /dclist"),
      correct=0, hint="Simulyatorda vaxt Bakı vaxtıdır: 09:11 UTC = 13:11.", level="intermediate"),
    T("l6", "events", "Kerberoasting-dən (09:35:58 UTC, W4) 18 saniyə əvvəl SPN-ləri siyahıya almaq üçün hansı proqram işə salınıb? (proqramın adı)",
      "setspn.exe (cmd.exe /c setspn -T cdslab.example -Q */*): SPN-i olan hesabları tapmaq üçün.",
      accept=("setspn.exe", "setspn"), hint="Find: setspn və ya 13:35 ətrafına baxın.", level="intermediate"),
    T("l7", "events", "09:08 UTC-də SYSTEM (WS-FIN-07$) adından powershell.exe -ExecutionPolicy Bypass işə düşüb. Bunu necə qiymətləndirirsiniz?",
      "Normal: ana proses C:\\Windows\\CCM\\CcmExec.exe (Configuration Manager agenti), skript C:\\Windows\\CCM\\SystemTemp\\HardwareInventory.ps1, 9 saniyə işləyib. \"Bypass\" özlüyündə zərər əlaməti deyil; bütün kompüterlərdə eyni olduğu yoxlanmalıdır.",
      options=("Normal: Configuration Manager agentinin inventar skripti", "Hücumçu SYSTEM hüququ qazanıb", "UAC bypass", "Masquerading edilmiş powershell"),
      correct=0, level="intermediate"),
    T("l8", "events", "10:04 UTC-də hücumçu svc_backup hesabı ilə hansı paylaşıma qoşulub? (paylaşımın adı)",
      "\\\\SRV-FS-01.cdslab.example\\Backup$: net use ... /user:CDSLAB\\svc_backup. DC-01-də 10:04:12-də svc_backup TGT və SRV-FS-01$ bileti (W4) bu əmrin nəticəsidir.",
      accept=("Backup$", "\\\\SRV-FS-01.cdslab.example\\Backup$", "\\\\SRV-FS-01\\Backup$"), level="advanced"),
    T("l9", "events", "10:04 UTC-dəki net use əmrinin command line-ı niyə xüsusilə vacibdir?",
      "Command line-da svc_backup-ın parolu açıq görünür: (1) hücumçunun parolu bildiyini və Kerberoasting-in uğurlu olduğunu sübut edir (zəif, 2019-dan dəyişməyən parol); (2) parol indi Security log-da və SIEM-dədir: hesab dəyişdirilməli, həmin hadisələrə giriş məhdudlaşdırılmalıdır.",
      options=("Parol açıq görünür: sındırıldığını sübut edir və parol artıq loglarda saxlanılır",
               "Paylaşım adı səhvdir", "Əmr uğursuz olub", "Bu, adi backup işidir"),
      correct=0, level="advanced"),
    T("l10", "events", "09:02 UTC-də SRV-FS-01-ə password spraying (W2) WS-FIN-07-dən gəlib, amma 4688-də spraying üçün proses yoxdur. Niyə?",
      "Spraying (və Kerberos brute force, Kerberoasting) upd_sync.exe-nin daxilində, Windows API-ləri ilə edilib: yeni proses yaranmayıb. 4688 yalnız yeni prosesləri göstərir; bu fəaliyyət autentifikasiya (W2–W4) və şəbəkə loglarında görünür.",
      options=("İmplant bunu öz prosesinin daxilində edib: yeni proses yaranmayıb, izlər autentifikasiya loglarındadır",
               "Hücumçu 4688-i silib", "Spraying WS-FIN-07-dən gəlməyib", "4688 auditi o vaxt söndürülüb"),
      correct=0, level="advanced"),
)

# ---------------------------------------------------------------- SOC scenario

_ALERTS = """SIEM alert 1: Unsigned user-profile binary spawning cmd.exe
  Severity: High     Time: 2026-11-18 10:06 UTC   Host: WS-FIN-07
  Rule: 4688 cmd.exe, parent in \\Users\\*\\AppData\\*, >= 3 in 1h
  Parent: upd_sync.exe   User: CDSLAB\\a.karimova   Count: 8

SIEM alert 2: PowerShell with ExecutionPolicy Bypass
  Severity: Low      Time: 2026-11-18 09:08 UTC   Host: WS-FIN-07
  Rule: 4688 powershell.exe, CommandLine contains "Bypass"
  User: WS-FIN-07$ (SYSTEM)   Parent: CcmExec.exe"""

_TREE = """WS-FIN-07, proses ağacı (UTC; W1 + W5):

explorer.exe 3896
└─ OUTLOOK.EXE 4410
   └─ WINWORD.EXE 6688                  08:50:48
      └─ powershell.exe 7996            08:51:02  -EncodedCommand
         └─ upd_sync.exe 5212 (0x145c)  08:54:58
            ├─ cmd /c whoami /all       09:01:40
            ├─ cmd /c net user /domain  09:01:52
            ├─ cmd /c net group "Domain Admins" /domain
            ├─ cmd /c nltest /dclist:cdslab.example
            ├─ cmd /c net accounts /domain   09:11:48
            ├─ cmd /c setspn -T cdslab.example -Q */*  09:35:40
            ├─ cmd /c net use \\\\SRV-FS-01...\\Backup$
            │    /user:CDSLAB\\svc_backup <parol>   10:04:11
            └─ cmd /c dir \\\\SRV-FS-01...\\Backup$  10:05:02

Bütün hücumçu prosesləri: Medium, TokenElevationTypeLimited"""

_CORR = """Digər hostlarda (W2–W4), UTC:

09:02:10  SRV-FS-01  4625 x11, 4624 r.aliyev   spraying
09:12:02  DC-01      4771 x24, 4740 x2         Kerberos brute
09:35:58  DC-01      4769 RC4 x3 (r.aliyev)    Kerberoasting
10:04:12  DC-01      4768/4769 svc_backup      WS-FIN-07-dən"""

_CMDB = """CMDB / IT:
  CcmExec.exe: Configuration Manager agenti, 412 iş stansiyası
  HardwareInventory.ps1: hər gün; son 7 gündə 412 kompüterdə
    2884 dəfə, eyni command line
  upd_sync.exe: proqram kataloqunda yoxdur, imzasızdır
SIEM: Security hadisələri 13 ay saxlanılır;
  bütün SOC analitikləri (24 nəfər) oxuya bilir
WS-FIN-07 təcrid sorğusu: 09:50-də göndərilib, hələ icra olunmayıb"""

SOC = Soc(
    title="WS-FIN-07: implantın proses ağacı və kəşfiyyat",
    brief="18.11.2026, 10:07 UTC. WS-FIN-07-dən iki alert var: 09:08-də SYSTEM adından \"Bypass\" ilə PowerShell və 10:06-da AppData-dakı imzasız proqramın cmd.exe başlatması. "
          "Command line logging 08:59-dan aktivdir (CHG-4421). Tier 2 soruşur: implant nə edib, serverlərdəki hadisələrlə necə bağlıdır, hansı sirlər açılıb, ikinci alert nədir və nə dərhal edilməlidir?",
    evidence=(("SIEM alertləri", _ALERTS), ("Proses ağacı", _TREE), ("Korrelyasiya", _CORR), ("CMDB və kontekst", _CMDB)),
    tasks=(
        T("s1", "evidence", "İmplantın PID-ini onluq (decimal) say ilə yazın.",
          "5212 (0x145c). Bütün kəşfiyyat cmd.exe-lərinin Creator Process ID-si budur.", accept=("5212", "0x145c")),
        T("s2", "evidence", "net accounts /domain əmrinin MITRE ATT&CK texnikasını yazın.",
          "T1201 Password Policy Discovery: lockout həddini öyrənmək üçün; 14 saniyə sonra DC-01-də brute force (hər hesaba 8 parol, hədd 10).", accept=("T1201",)),
        T("s3", "evidence", "Alert 2 (SYSTEM PowerShell Bypass) necə bağlanmalıdır?",
          "Benign / false positive: CcmExec.exe → HardwareInventory.ps1, bütün 412 kompüterdə eyni command line. Dar istisna: Parent = CcmExec.exe və CommandLine yolu \\CCM\\SystemTemp\\.",
          options=("Benign: Configuration Manager inventarı; dar istisna (ana proses + skript yolu) yaratmaq",
                   "True positive: hücumçu SYSTEM olub", "Bütün powershell.exe-ni istisna etmək", "Alert 1 ilə birləşdirib Critical etmək"),
          correct=0),
        T("s4", "evidence", "Kəşfiyyat əmrləri ilə server hadisələri arasında hansı əlaqə düzgündür?",
          "whoami/net/nltest → spraying (09:02), net accounts → Kerberos brute force (09:12), setspn → Kerberoasting (09:35:58), net use svc_backup → svc_backup TGT (10:04:12).",
          options=("net accounts → brute force, setspn → Kerberoasting, net use → svc_backup girişi",
                   "setspn → spraying, net accounts → Kerberoasting", "Əlaqə yoxdur: fərqli hücumçulardır", "whoami → svc_backup girişi"),
          correct=0),
        T("s5", "evidence", "Hansı hesabın parolu command line vasitəsilə SIEM-də açıq saxlanılır? (hesab adı)",
          "svc_backup: net use command line-ında. Parol dəyişdirilməli, həmin hadisələrə giriş məhdudlaşdırılmalı (siyasətə görə maskalanmalı).",
          accept=("svc_backup", "CDSLAB\\svc_backup")),
        T("s6", "evidence", "Hücumçunun WS-FIN-07-də admin hüququ varmı?",
          "Yox: bütün proseslər Medium / Limited. Hücumçu yerli imtiyaz əvəzinə domen hesablarını (r.aliyev, svc_backup) istifadə edir; amma UAC bypass və ya yerli imtiyaz yüksəltmə cəhdləri izlənməlidir.",
          options=("Yox: bütün proseslər Medium/Limited; hücumçu domen hesabları ilə irəliləyir", "Bəli: SYSTEM-dir", "Bəli: High Mandatory Level", "Müəyyən etmək olmaz"),
          correct=0),
        T("s7", "evidence", "İlk tədbirlər üçün ən düzgün seçim hansıdır?",
          "WS-FIN-07-ni dərhal təcrid etmək (sorğu 09:50-dən gözləyir), yaddaş və upd_sync.exe-ni toplamaq, sonra təmizləmək; svc_backup parolunu dəyişmək və SIEM-də həmin hadisələrə girişi məhdudlaşdırmaq; "
          "SRV-FS-01 Backup$-da svc_backup fəaliyyətini araşdırmaq; bütün kompüterlərdə upd_sync.exe və bu command line-lar üçün hunting; IR eskalasiyası; uzunmüddətli: ASR (Office uşaq prosesləri).",
          options=("Təcrid + sübut toplama, svc_backup parolu və SIEM girişinin məhdudlaşdırılması, Backup$ araşdırması, fleet hunting, IR eskalasiyası",
                   "upd_sync.exe prosesini öldürüb faylı silmək, alerti bağlamaq", "Yalnız a.karimova-ya xəbərdarlıq", "Command line logging-i söndürmək, çünki parollar yazılır"),
          correct=0),
    ),
    conclusion="Qısa qeyd yazın: implant və mənşəyi, kəşfiyyat əmrləri və onların server hadisələri ilə əlaqəsi (MITRE ilə), açılan sirr, Alert 2-nin qiyməti və ilk tədbirlər.",
    model_answer="WS-FIN-07-də upd_sync.exe (PID 5212, AppData\\Roaming\\UpdSync, imzasız; W1-də Word → PowerShell ilə yüklənib) a.karimova-nın sessiyasında Medium səviyyədə işləyir və 8 cmd.exe /c başladıb.\n"
                 "09:01:40–09:02:04: whoami /all (T1033), net user /domain (T1087.002), net group \"Domain Admins\" /domain (T1069.002), nltest /dclist (T1018) → 09:02:10 SRV-FS-01-də spraying.\n"
                 "09:11:48 net accounts /domain (T1201) → 09:12:02 DC-01-də hədd altında Kerberos brute force. 09:35:40 setspn -Q */* → 09:35:58 Kerberoasting (T1558.003).\n"
                 "10:04:11 net use \\\\SRV-FS-01\\Backup$ /user:CDSLAB\\svc_backup (T1021.002): parol command line-da açıqdır — sındırıldığını sübut edir və SIEM-də saxlanılır. 10:05:02 dir Backup$.\n"
                 "Spraying, brute force və bilet sorğuları implantın daxilində edilib (4688 yoxdur). Alert 2 benign: Configuration Manager inventarı, 412 kompüterdə eyni; dar istisna.\n"
                 "Tədbirlər: WS-FIN-07-nin dərhal təcridi və sübut toplama, svc_backup parolunun dəyişdirilməsi və SIEM-də girişin məhdudlaşdırılması, Backup$ fəaliyyətinin araşdırılması, fleet hunting, IR eskalasiyası, ASR.",
    key_points=(
        "upd_sync.exe implant kimi müəyyən edilib (PID 5212, AppData, imzasız, Medium).",
        "Kəşfiyyat əmrləri MITRE ilə təsnif edilib.",
        "Əmrlər W2–W4-dəki server hadisələri ilə vaxta görə əlaqələndirilib.",
        "svc_backup parolunun command line-da açıq olması və SIEM riski qeyd olunub.",
        "Alert 2 benign kimi əsaslandırılıb və dar istisna təklif olunub.",
        "Təcrid, sübut toplama, parol dəyişməsi və hunting tədbirlərə daxildir.",
    ),
    level="intermediate",
    solution=(
        ("Yanaşma", "Alertdəki prosesdən yuxarı (mənşə: Outlook → Word → PowerShell → upd_sync.exe) və aşağı (8 cmd.exe və uşaqları) gedirik, sonra hər command line-ı digər hostlardakı hadisələrlə vaxta görə əlaqələndiririk. "
                    "İkinci alerti ayrıca, baseline ilə yoxlayırıq."),
        ("Sübutların oxunması", "• Bütün 8 cmd.exe-nin Creator Process ID-si 0x145c (5212) = upd_sync.exe.\n"
                                "• cmd.exe-lər 0,4–2,4 saniyə işləyir: avtomatlaşdırılmış əmrlər.\n"
                                "• Mandatory Label: Medium, Limited — admin hüququ yoxdur.\n"
                                "• Hər əmrdən 1–18 saniyə sonra serverlərdə müvafiq hücum addımı.\n"
                                "• net use-da parol açıqdır; 10:04:12-də DC-də svc_backup TGT.\n"
                                "• Alert 2: CcmExec.exe ana proses, SYSTEM, 412 kompüterdə eyni."),
        ("Tapıntılar", "1. Aktiv implant: upd_sync.exe (T1059.003 ilə cmd).\n2. Domen kəşfiyyatı: T1033, T1087.002, T1069.002, T1018, T1201.\n"
                       "3. Kerberoasting hazırlığı: setspn.\n4. svc_backup ilə SMB paylaşımına qoşulma (T1021.002); parol loglarda.\n5. Alert 2: benign."),
        ("Tez-tez edilən səhvlər", "• conhost.exe, net1.exe-ni ayrıca \"zərərli proses\" kimi saymaq: onlar normal köməkçilərdir.\n"
                                   "• \"Bypass\" sözünə görə Alert 2-ni true positive etmək.\n"
                                   "• Spraying üçün 4688 axtarıb tapmayanda \"spraying WS-FIN-07-dən deyil\" demək.\n"
                                   "• Prosesi dərhal öldürüb sübutları itirmək.\n"
                                   "• Parolu hesabata köçürmək."),
        ("Alternativ izahlar", "• IT adminin kəşfiyyat əmrləri: ana proses explorer/admin terminalı və admin hesabı olardı, mühasibat kompüterində AppData-dakı imzasız proqram yox.\n"
                               "• svc_backup-ın qanuni backup işi: baseline-da yalnız LNX-BKP-01-dən NTLM; iş stansiyasından net use yoxdur."),
        ("Tövsiyə olunan nəticə", "Alert 1: True Positive, Critical (W4 ilə birlikdə). Alert 2: Benign, dar istisna. Dərhal: təcrid, sübut toplama, svc_backup parolu və SIEM giriş məhdudiyyəti, Backup$ araşdırması, hunting, IR."),
    ),
)

# ---------------------------------------------------------------- Real-tool tasks

EXT = (
    X("x1", "PowerShell", "Öz kompüterinizdə proses yaradılması auditini yoxlayın",
      ("PowerShell \"Run as administrator\". Bu tapşırıq heç nəyi dəyişmir.",),
      (("cmd", "auditpol /get /subcategory:\"Process Creation\""),
       ("look", "Success yazılıbsa 4688 yaranır; \"No Auditing\" isə yaranmır."),
       ("cmd", "reg query HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit /v ProcessCreationIncludeCmdLine_Enabled"),
       ("look", "Dəyər 0x1-dirsə command line yazılır; açar yoxdursa yazılmır."),
       ("do", "Audit açıqdırsa: Start → notepad.exe açın."),
       ("cmd", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=(Get-Date).AddMinutes(-5)} | Where-Object { $_.Message -like '*notepad.exe*' } | Select-Object -First 1 -ExpandProperty Message"),
       ("look", "Creator Process Name explorer.exe-dirmi? Mandatory Label Medium-dırmı? Command line görünürmü?")),
      "Audit siyasətinin vəziyyəti; açıqdırsa, notepad.exe üçün 4688 (ana: explorer.exe, Medium).",
      ("Process Creation audit vəziyyətini yoxladım", "Command line parametrini yoxladım", "notepad.exe üçün 4688-i tapdım və ya auditin söndürülü olduğunu qeyd etdim"),
      "Ev kompüterində audit adətən söndürülüdür. Açmaq istəsəniz (yalnız öz kompüterinizdə): auditpol /set /subcategory:\"Process Creation\" /success:enable. İş kompüterində ayarları IT-nin icazəsi olmadan dəyişməyin."),
    X("x2", "PowerShell", "İşləyən proseslərin ağacını və yollarını yoxlayın",
      ("Adi PowerShell (admin tələb olunmur; admin ilə daha çox command line görünür).",),
      (("cmd", "Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath | Sort-Object ParentProcessId | Format-Table -AutoSize"),
       ("look", "explorer.exe-nin PID-ini tapın. Hansı proseslərin ParentProcessId-si bu PID-dir?"),
       ("cmd", "Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -like \"$env:USERPROFILE*\" } | Select-Object ProcessId, Name, ExecutablePath, CommandLine | Format-List"),
       ("look", "İstifadəçi profilinizdən (AppData) hansı proqramlar işləyir? Hər birini tanıyırsınızmı (Teams, OneDrive, brauzer yeniləyiciləri)?"),
       ("cmd", "Get-CimInstance Win32_Process -Filter \"Name='svchost.exe'\" | Group-Object ExecutablePath | Select-Object Count, Name"),
       ("look", "Bütün svchost.exe-lər C:\\Windows\\System32\\svchost.exe-dən işləyirmi?")),
      "Proseslərin ana-uşaq əlaqəsi, profil qovluğundan işləyən proqramlar və svchost.exe yollarının yoxlanması.",
      ("explorer.exe-nin uşaqlarını tapdım", "Profil qovluğundan işləyən proqramları yoxladım", "svchost.exe yollarını yoxladım"),
      "Bu əmrlər yalnız oxuyur. Tanımadığınız proses görsəniz, onu öldürməyin: adını və yolunu IT/SOC-a bildirin."),
    X("x3", "Process Explorer", "Sysinternals Process Explorer ilə proses ağacı və imzalar",
      ("Process Explorer-i yalnız Microsoft-un rəsmi saytından (learn.microsoft.com/sysinternals) yükləyin. İş kompüterində IT-nin icazəsi ilə.",),
      (("do", "procexp64.exe-ni açın: proseslər ağac şəklində görünür."),
       ("do", "Options → Verify Image Signatures; sonra View → Select Columns → Image Path, Command Line, Verified Signer əlavə edin."),
       ("look", "Hansı proseslərin Verified Signer sütunu \"(Not verified)\"-dir? Onlar haradan işləyir?"),
       ("look", "explorer.exe altındakı ağacı izləyin: brauzer, Office, terminal. cmd.exe açıb onun altında conhost.exe-ni görün.")),
      "Proses ağacı, tam yollar, command line-lar və imza vəziyyəti bir ekranda.",
      ("Ağacı və command line sütununu açdım", "İmza yoxlamasını etdim", "İmzasız prosesləri qeyd etdim"),
      "VirusTotal yoxlaması fayl hash-lərini xarici xidmətə göndərir; iş kompüterində onu açmayın.", required=False),
)

FAQ = (
    ("4688-də command line niyə bəzən boşdur?",
     "\"Include command line in process creation events\" siyasəti açılmayıb (W1). Siyasət açılandan sonra yaranan proseslər command line ilə yazılır, əvvəlkilər isə yox."),
    ("conhost.exe və net1.exe hücumçunun alətləridir?",
     "Xeyr. conhost.exe hər konsol proqramı üçün, net1.exe isə net.exe-nin bəzi əmrləri üçün Windows tərəfindən avtomatik başladılır. Diqqəti onları başladan zəncirin başına yönəldin."),
    ("Spraying və Kerberoasting üçün niyə proses yoxdur?",
     "İmplant bu işləri öz prosesinin daxilində edib. 4688 yalnız yeni prosesləri göstərir; bu fəaliyyət autentifikasiya və şəbəkə loglarında görünür."),
    ("\"-ExecutionPolicy Bypass\" görəndə həmişə alert açmalıyam?",
     "Xeyr. Bir çox idarəetmə alətləri onu istifadə edir. Ana proses, hesab, skript yolu və bütün kompüterlərdə yayılma ilə qiymətləndirin."),
    ("4688 ilə Sysmon 1 arasında hansını seçməli?",
     "İkisi bir-birini tamamlayır. 4688 hər yerdə daxilidir; Sysmon 1 hash, ana command line və ProcessGuid əlavə edir (W7)."),
    ("Bu modulda hücum əmrlərini öyrənirəmmi?",
     "Burada əmrlər yalnız log-da necə göründükləri və necə aşkarlandıqları baxımından izah olunur. Bütün məlumatlar sintetikdir."),
)

MODULE = TrackModule(
    key="win-process", num=5, category="execution",
    title="Process Creation and Execution", title_az="Proses yaradılması və icra", icon="⚙️",
    summary="4688, 4689, command line logging, ana-uşaq əlaqəsi, yollar və masquerading, LOLBin-lər, kəşfiyyat əmrləri və proses baseline-ı.",
    lessons=LESSONS, faq=FAQ, lab=LAB, soc=SOC, ext=EXT, events=WS_FIN_07_PROCESS,
    real_tools=(
        ("CMD (admin)", "auditpol /get /subcategory:\"Process Creation\"", "4688 auditinin vəziyyəti"),
        ("PowerShell (admin)", "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} -MaxEvents 50", "Son proses yaradılmaları"),
        ("PowerShell", "Get-CimInstance Win32_Process | Select ProcessId, ParentProcessId, Name, CommandLine", "İşləyən proseslər və anaları"),
        ("Process Explorer", "Sysinternals procexp64.exe", "Proses ağacı və imzalar"),
    ),
    platform=(("Log Explorer: proses hadisələri", "/logs"), ("MITRE ATT&CK: T1059, T1087", "/mitre")),
)

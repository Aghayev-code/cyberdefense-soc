"""The twelve guided training scenarios.

Public fields (shown before and during the investigation): id, title, difficulty, background,
log sources, tasks and the rule that raises the initial alert.

Answer-key fields (``Answer``) are kept on the server and only returned after the analyst has
submitted the investigation that belongs to the scenario run: expected verdict and escalation come
from the pattern's ground truth; the expected timeline and evidence and Michael Carter's feedback
are below.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.core.enums import LogCategory

DIFFICULTY_XP = {"beginner": 1.0, "intermediate": 1.25, "advanced": 1.5}


@dataclass(frozen=True)
class Answer:
    timeline: tuple[str, ...]
    evidence: tuple[str, ...]
    mentor_feedback_az: str
    common_mistakes_az: tuple[str, ...]


@dataclass(frozen=True)
class Scenario:
    key: str
    title: str
    difficulty: str
    pattern: str
    rule_id: str
    background: str
    background_az: str
    logs: tuple[LogCategory, ...]
    tasks: tuple[str, ...]
    answer: Answer

    @property
    def xp_multiplier(self) -> float:
        return DIFFICULTY_XP[self.difficulty]


W, L, FW, NET, WEB, APP = (LogCategory.WINDOWS, LogCategory.LINUX_AUTH, LogCategory.FIREWALL, LogCategory.NETWORK,
                          LogCategory.WEB, LogCategory.APPLICATION)

SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        "SCN-01", "Brute Force Leading to Account Compromise", "beginner", "brute_force_compromise", "CDS-DR-001",
        "The SIEM raised a failed-login alert on the domain controller during business hours. The help desk has not received "
        "any lockout or password-reset calls. Determine what happened to the account and whether the activity stopped at failed attempts.",
        "SIEM iş saatlarında domain controller üzərində uğursuz giriş alerti yaradıb. Help desk-ə heç bir bloklanma və ya parol "
        "sıfırlama zəngi gəlməyib. Hesabla nə baş verdiyini və fəaliyyətin yalnız uğursuz cəhdlərlə bitib-bitmədiyini müəyyən et.",
        (W,),
        ("Identify the targeted account and the source address of the failures",
         "Check whether any logon from the same source succeeded after the failures",
         "Compare the source with the user's assigned workstation (Identity context)",
         "Trace what the account accessed after the successful logon",
         "Classify the activity and decide on escalation"),
        Answer(
            ("Burst of 4625 failed logons for one account from an unmanaged internal address",
             "4624 successful network logon from the same address shortly after the last failure",
             "Further 4624 logons on SRV-FILE01 from the same address"),
            ("Failed logon events (4625) with the source address", "The successful logon (4624) from the same source",
             "Identity record showing the user's assigned workstation", "Subsequent file-server logons"),
            "Uğursuz cəhdlərdən sonra eyni mənbədən uğurlu giriş varsa, bu artıq sadəcə 'cəhd' deyil, kompromisdir. Mənbə ünvanı "
            "istifadəçinin öz iş stansiyası deyil – bu, ən vacib kontekstdir. Belə hallarda hesabın parolu sıfırlanmalı və hadisə "
            "Tier 2-yə eskalasiya edilməlidir.",
            ("Yalnız 4625-ə baxıb 4624-ü yoxlamamaq", "Mənbə ünvanını istifadəçinin iş stansiyası ilə müqayisə etməmək",
             "Uğurlu girişdən sonrakı fəaliyyəti izləməmək"),
        ),
    ),
    Scenario(
        "SCN-02", "Password Spraying From an Internal Kiosk", "intermediate", "password_spray", "CDS-DR-002",
        "A detection fired for failed logons across many different accounts. The source is inside the corporate network. "
        "Work out whether this is a misconfigured shared device or a deliberate attempt, and whether any account was affected.",
        "Bir çox fərqli hesab üzrə uğursuz girişlər üçün detection işə düşüb. Mənbə korporativ şəbəkənin daxilindədir. Bunun səhv "
        "konfiqurasiya edilmiş ortaq cihaz, yoxsa qəsdən edilən cəhd olduğunu və hər hansı hesabın təsirləndiyini müəyyən et.",
        (W,),
        ("Count the distinct accounts targeted from the source and the attempts per account",
         "Look for any successful logon from the same source",
         "Identify the device behind the source address",
         "Decide which accounts need a password reset",
         "Classify the activity and decide on escalation"),
        Answer(
            ("One source tries 14 accounts, about one attempt each, over several minutes",
             "One of the targeted accounts logs on successfully from the same source"),
            ("4625 events showing many accounts from one IpAddress", "The 4624 success for the compromised account",
             "Workstation name of the source (LAB-KIOSK)"),
            "Password spraying-in əlaməti: çox hesab, hər birinə bir-iki cəhd. Bu, lockout həddini keçməmək üçün edilir. Ən vacib "
            "addım uğurlu girişi tapmaqdır – həmin hesab kompromis olunub və eskalasiya tələb olunur.",
            ("Hər hesabda az cəhd olduğu üçün fəaliyyəti zərərsiz saymaq", "Uğurlu girişi axtarmamaq"),
        ),
    ),
    Scenario(
        "SCN-03", "Suspicious PowerShell Execution", "intermediate", "encoded_powershell", "CDS-DR-003",
        "A workstation started PowerShell with parameters the detection rule considers suspicious. The user is in a business "
        "department and has no scripting duties. Establish how PowerShell was launched and what followed.",
        "İş stansiyası PowerShell-i detection qaydasının şübhəli hesab etdiyi parametrlərlə işə salıb. İstifadəçi biznes şöbəsində "
        "işləyir və skript yazmaq vəzifəsi yoxdur. PowerShell-in necə işə salındığını və ardınca nə baş verdiyini müəyyən et.",
        (W, NET),
        ("Identify the parent process of powershell.exe", "Review the command-line parameters (do not run them)",
         "Find the document or program the user opened just before", "Check network connections from the host afterwards",
         "Classify the activity and decide on escalation"),
        Answer(
            ("The user opens a macro-enabled document from Downloads in Word",
             "Word starts PowerShell with -nop -w hidden -enc", "The host connects to 203.0.113.66:8443 every two minutes"),
            ("Process creation of WINWORD.EXE with the .docm path", "Process creation of powershell.exe with WINWORD.EXE as parent",
             "Network connections to 203.0.113.66", "Threat intelligence result for 203.0.113.66"),
            "Office proqramının PowerShell işə salması demək olar ki, həmişə zərərli makronun əlamətidir. Kodlaşdırılmış əmri "
            "icra etmə – parent process, gizli pəncərə və ardınca gələn şəbəkə bağlantısı qərar üçün kifayətdir.",
            ("Encoded əmrin özünə fokuslanıb parent process-ə baxmamaq", "Şəbəkə bağlantılarını yoxlamamaq"),
        ),
    ),
    Scenario(
        "SCN-04", "Suspicious File Hash", "intermediate", "suspicious_file_hash", "CDS-DR-011",
        "A user started a program directly from their Downloads folder. The endpoint agent recorded the file and its hash. "
        "Decide whether the program is approved software or something that needs response.",
        "İstifadəçi proqramı birbaşa Downloads qovluğundan işə salıb. Endpoint agent faylı və onun hash-ını qeydə alıb. Proqramın "
        "təsdiqlənmiş proqram təminatı, yoxsa cavab tədbiri tələb edən bir şey olduğunu müəyyən et.",
        (W, APP, NET),
        ("Find the file's SHA256 in the endpoint agent log", "Look the hash up in Threat Intelligence",
         "Check for an approved software request for the user", "Review child processes and network connections from the host",
         "Classify the activity and decide on escalation"),
        Answer(
            ("The browser writes an unsigned executable to Downloads (endpoint agent)", "The user runs it from Downloads",
             "It creates a logon scheduled task", "The host connects to 198.51.100.77 over HTTPS"),
            ("Endpoint agent record with the SHA256", "Threat intelligence match (malicious fake updater)",
             "Process creation of the executable and of schtasks.exe", "Network connections to 198.51.100.77"),
            "Hash yoxlaması ən sürətli və ən etibarlı addımdır: Threat Intelligence faylı zərərli kimi tanıyır. Bundan əlavə scheduled "
            "task yaradılması persistence əlamətidir. Host izolyasiya olunmalı və hadisə eskalasiya edilməlidir.",
            ("Fayl adına ('update_helper') etibar edib hash-ı yoxlamamaq", "Child process-ləri (schtasks) nəzərdən qaçırmaq"),
        ),
    ),
    Scenario(
        "SCN-05", "Possible Command-and-Control Traffic", "advanced", "c2_beacon", "CDS-DR-005",
        "The network sensor flagged outbound connections from a workstation to an internet address on an unusual port. "
        "Nobody reported a problem with the machine. Determine whether this is normal application traffic or something automated.",
        "Şəbəkə sensoru iş stansiyasından internet ünvanına qeyri-adi portda çıxış bağlantılarını qeyd edib. Kompüterlə bağlı heç kim "
        "problem bildirməyib. Bunun normal tətbiq trafiki, yoxsa avtomatlaşdırılmış bir şey olduğunu müəyyən et.",
        (NET, FW),
        ("Measure the interval between connections", "Compare request and response sizes across connections",
         "Look up the destination in Threat Intelligence", "Check firewall records for the same flow",
         "Classify the activity and decide on escalation"),
        Answer(
            ("Connections to 203.0.113.133:4444 every five minutes for three hours", "Tiny, near-constant byte counts each time"),
            ("Several network connection events showing the interval", "Firewall accept records for the flow",
             "Threat intelligence result for 203.0.113.133"),
            "Beaconing-in əsas əlaməti müntəzəmlikdir: eyni interval, eyni ölçü, qeyri-standart port. İnsan belə trafik yaratmır. "
            "Hostun izolyasiyası və eskalasiya tələb olunur.",
            ("Hər bağlantını ayrıca qiymətləndirib ümumi ritmi görməmək", "Təyinatı Threat Intelligence-də yoxlamamaq"),
        ),
    ),
    Scenario(
        "SCN-06", "Privileged Account Misuse", "advanced", "privileged_misuse", "CDS-DR-004",
        "An account was added to the local Administrators group on the domain controller. Check who made the change, "
        "whether it was authorized and what happened around it.",
        "Domain controller-də bir hesab Administrators qrupuna əlavə olunub. Dəyişikliyi kimin etdiyini, icazəli olub-olmadığını və "
        "ətrafında nə baş verdiyini yoxla.",
        (W, APP),
        ("Identify who made the group change (SubjectUserName)", "Check whether that person is an IT administrator",
         "Find when and by whom the added account was created", "Look for an approved change ticket",
         "Check for activity that hides traces after the change", "Classify the activity and decide on escalation"),
        Answer(
            ("A non-IT user logs on to the domain controller over RDP", "Special privileges are assigned (4672)",
             "A new account is created (4720) and added to Administrators (4732)", "The Security log is cleared (1102)"),
            ("4732 group change with the actor", "4720 account creation", "1102 log cleared",
             "Identity record showing the actor's department", "Absence of a change ticket"),
            "Kim etdi, icazəsi var idimi, və sonra nə oldu – bu üç sual həlledicidir. IT olmayan istifadəçinin admin hesabı yaratması "
            "və ardınca logların silinməsi açıq-aşkar zərərli fəaliyyətdir. Təcili eskalasiya.",
            ("Yalnız əlavə olunan hesaba baxıb dəyişikliyi edən şəxsi yoxlamamaq", "1102 (log silinməsi) eventini görməmək"),
        ),
    ),
    Scenario(
        "SCN-07", "Suspicious Web Activity", "beginner", "web_attack", "CDS-DR-007",
        "The public web server received a burst of unusual requests from one internet address. Decide whether the requests "
        "were successful and what response is proportionate.",
        "İctimai veb server bir internet ünvanından qeyri-adi sorğular seriyası alıb. Sorğuların uğurlu olub-olmadığını və hansı "
        "cavab tədbirinin mütənasib olduğunu müəyyən et.",
        (WEB,),
        ("Identify the request patterns (path traversal, injection, scripts)", "Check the HTTP status codes returned",
         "Look up the source address in Threat Intelligence", "Recommend a proportionate response",
         "Classify the activity and decide on escalation"),
        Answer(
            ("Dozens of automated probes from 203.0.113.91 within minutes", "Every request returns 4xx/5xx; none returns 200"),
            ("Web requests showing the probe patterns", "Status codes proving no success", "Threat intelligence result for the scanner"),
            "Hücum cəhdi real idi (True Positive), amma uğursuz oldu: heç bir sorğu 200 qaytarmayıb. Belə halda mənbəni bloklamaq və "
            "qeyd etmək kifayətdir; incident response-a eskalasiya tələb olunmur. Status kodlarını yoxlamaq qərarın açarıdır.",
            ("Hər skan üçün eskalasiya etmək", "Status kodlarını yoxlamadan 'uğurlu hücum' nəticəsinə gəlmək"),
        ),
    ),
    Scenario(
        "SCN-08", "Unusual Data Transfer", "advanced", "data_exfiltration", "CDS-DR-008",
        "A workstation uploaded far more data than usual to an internet address. Find out what was sent, where, and whether "
        "the transfer is part of normal business.",
        "İş stansiyası internet ünvanına adi haldan qat-qat çox məlumat yükləyib. Nəyin, hara göndərildiyini və ötürülmənin normal "
        "biznes prosesinin bir hissəsi olub-olmadığını müəyyən et.",
        (NET, FW, APP),
        ("Total the bytes sent to the destination and the time span", "Look up the destination in Threat Intelligence",
         "Check application logs for data collected before the transfer", "Check whether a scheduled job or vendor explains it",
         "Classify the activity and decide on escalation"),
        Answer(
            ("A bulk HR export is requested by the user", "About 400 MB is uploaded to 198.51.100.200 in 12 large transfers"),
            ("The HR portal export record", "Network transfers with byte counts", "Threat intelligence result for 198.51.100.200"),
            "Böyük həcm özü-özlüyündə sübut deyil – backup işləri də çox məlumat göndərir. Burada fərq kontekstdədir: əvvəlcə HR "
            "məlumatlarının toplu exportu, sonra biznes əlaqəsi olmayan ünvana yükləmə. Bu, məlumat sızması (exfiltration) əlamətidir.",
            ("Yalnız həcmə baxıb əvvəlki export qeydini tapmamaq", "Təyinatı yoxlamadan 'backup' olduğunu fərz etmək"),
        ),
    ),
    Scenario(
        "SCN-09", "Administrative Maintenance on Servers", "intermediate", "admin_maintenance", "CDS-DR-003",
        "PowerShell ran with an execution-policy bypass on two production servers under an administrator account. "
        "Determine whether the activity is authorized and whether it needs response.",
        "PowerShell iki istehsal serverində administrator hesabı ilə execution-policy bypass parametri ilə işləyib. Fəaliyyətin "
        "icazəli olub-olmadığını və cavab tədbiri tələb edib-etmədiyini müəyyən et.",
        (W, APP),
        ("Identify the account and the script that ran", "Check the account's role (Identity context)",
         "Search application logs for change-management records", "Check for any network or follow-up activity",
         "Classify the activity and decide on escalation"),
        Answer(
            ("Change CHG-2026-1182 is approved and the maintenance window opens", "it.admin runs the patch-inventory script on SRV-APP01 and SRV-SQL01",
             "The change is closed after 20 minutes"),
            ("Change-management records opening and closing the window", "Process creation events with the script path",
             "Identity record for it.admin"),
            "Qayda düzgün işləyib – Bypass həqiqətən şübhəli parametrdir. Amma kontekst onu izah edir: təsdiqlənmiş dəyişiklik, "
            "IT administrator və dəyişiklik adına uyğun skript. Bu, Benign Positive-dir; eskalasiya lazım deyil.",
            ("Parametrə görə avtomatik True Positive demək", "Change-management loglarını yoxlamamaq"),
        ),
    ),
    Scenario(
        "SCN-10", "Service Account Lockouts", "intermediate", "service_account_lockout", "CDS-DR-006",
        "A service account has been locked out several times in a short period and an application team reports errors. "
        "Find the cause of the lockouts.",
        "Xidmət hesabı qısa müddətdə bir neçə dəfə bloklanıb və tətbiq komandası xətalar bildirir. Bloklanmaların səbəbini tap.",
        (W, APP),
        ("Identify the caller computer for each lockout", "Check where the failed logons come from",
         "Look for a recent password reset of the account", "Check application logs on the caller host",
         "Classify the activity and decide on escalation"),
        Answer(
            ("The account's password is reset by it.admin (4724)", "SRV-APP01 keeps retrying the old password: 4625 failures, then 4740 lockouts",
             "The application logs connection failures with its stored credential"),
            ("4724 password reset event", "4740 lockouts with CallerComputerName SRV-APP01", "Application error logs on SRV-APP01"),
            "Bütün uğursuz girişlər bir məlum serverdən gəlir və parol yaxınlarda sıfırlanıb – bu, köhnə kredensialdır, hücum deyil. "
            "Bu, False Positive-dir; tətbiq komandası ilə parolun yenilənməsini koordinasiya et.",
            ("Lockout-ları avtomatik brute force saymaq", "4724 parol sıfırlama eventini axtarmamaq"),
        ),
    ),
    Scenario(
        "SCN-11", "Suspicious Account Creation", "beginner", "suspicious_account_creation", "CDS-DR-012",
        "The SIEM reports that a new domain account was created by someone who is not one of the IT administrators. "
        "Nobody on the IT team remembers an onboarding today. Work out who created the account, from where, and what it did next.",
        "SIEM bildirir ki, yeni domain hesabını IT administratorlarından olmayan biri yaradıb. IT komandasında bu gün heç kim yeni işçi "
        "qeydiyyatını xatırlamır. Hesabı kimin, haradan yaratdığını və sonra nə etdiyini müəyyən et.",
        (W, APP),
        ("Identify who created the account (SubjectUserName) and the new account's name",
         "Check how the creator signed in: from where and whether that is normal for them",
         "Look for an approved request (service desk) covering the new account",
         "Trace what the new account did after it was created",
         "Classify the activity and decide on escalation"),
        Answer(
            ("A non-IT user signs in over VPN from an address never seen for them", "They log on to SRV-DC01",
             "A new account is created (4720), given a password (4724) and enabled (4722)",
             "Minutes later the new account logs on to SRV-FILE01 and SRV-SQL01"),
            ("VPN gateway log with the unfamiliar source address", "4720 / 4724 / 4722 on SRV-DC01 with the creator",
             "Identity record showing the creator has no administrative role", "4624 logons of the new account on the servers"),
            "Hesab yaratmaq adi inzibati işdir, amma kim və necə etdiyi vacibdir. Burada yaradan şəxs IT-dən deyil, tanış olmayan ünvandan "
            "VPN ilə gəlib və yeni hesab dərhal serverlərə daxil olub. Bu, persistence (gizli giriş yolu) əlamətidir: eskalasiya lazımdır.",
            ("Yeni hesab yaradılmasını avtomatik onboarding saymaq", "Yaradanın kim olduğunu və haradan daxil olduğunu yoxlamamaq",
             "Yeni hesabın sonrakı girişlərinə baxmamaq"),
        ),
    ),
    Scenario(
        "SCN-12", "Multiple Related Security Events", "advanced", "multi_stage_intrusion", "CDS-DR-011",
        "A program was started from a user's Downloads folder. Within the hour the same workstation also raised network alerts. "
        "Decide whether these are separate events or one incident, and reconstruct what happened from start to finish.",
        "İstifadəçinin Downloads qovluğundan proqram işə salınıb. Bir saat ərzində eyni iş stansiyası şəbəkə alertləri də yaradıb. "
        "Bunların ayrı hadisələr, yoxsa bir insident olduğunu müəyyən et və baş verənləri əvvəldən axıra qədər bərpa et.",
        (W, APP, NET, FW),
        ("Identify the program, its hash and how it arrived", "Review what the program started (child processes)",
         "Find the other alerts for the same host and compare their entities and times",
         "Reconstruct one timeline across process and network events", "Classify the activity and decide on escalation"),
        Answer(
            ("The browser writes an unsigned executable to Downloads", "The user runs it",
             "It runs whoami, net group \"Domain Admins\" and nltest (discovery)",
             "The host checks in with 203.0.113.214:8088 every two minutes", "Several hundred MB are uploaded to the same address"),
            ("Endpoint agent record of the file", "Process creation of the executable and its cmd.exe children",
             "Network connections to 203.0.113.214:8088", "Firewall records of the large uploads",
             "Correlation judgements linking the three alerts"),
            "Üç alert eyni host, eyni proses zənciri və eyni təyinatı paylaşır: bu, bir insidentdir. Hash-ın Threat Intelligence-də olmaması "
            "faylın təmiz olduğunu göstərmir; davranış (kəşfiyyat, beaconing, böyük yükləmə) özü sübutdur. Host təcrid olunmalı və eskalasiya edilməlidir.",
            ("Hər alerti ayrı-ayrı bağlamaq", "Threat Intelligence uyğunluğu olmadığına görə faylı təmiz saymaq",
             "Zaman xəttini yalnız bir log mənbəyindən qurmaq"),
        ),
    ),
)

BY_KEY = {s.key: s for s in SCENARIOS}
BY_PATTERN = {s.pattern: s for s in SCENARIOS}

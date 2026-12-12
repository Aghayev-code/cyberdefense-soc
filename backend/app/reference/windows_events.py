"""Windows Security Event ID reference for analysts.

Defensive reference material only. MITRE ATT&CK techniques are listed to help
classify what an event *may* relate to, not as proof of malicious activity.
"""

DISCLAIMER = {
    "en": (
        "An Event ID tells you what Windows recorded, not whether it was malicious. Almost every ID below is "
        "generated thousands of times a day by normal activity. Conclusions come from context and correlation: "
        "who, from where, how often, at what time, and what happened before and after."
    ),
    "az": (
        "Event ID Windows-un nəyi qeydə aldığını göstərir, bunun zərərli olub-olmadığını yox. Aşağıdakı ID-lərin "
        "demək olar ki, hamısı normal fəaliyyət nəticəsində gündə minlərlə dəfə yaranır. Nəticə kontekstdən və "
        "korrelyasiyadan (correlation) çıxır: kim, haradan, nə qədər tez-tez, hansı vaxtda, və əvvəl-sonra nə baş verib."
    ),
}

WINDOWS_EVENT_REFERENCE = [
    {
        "event_id": 4624,
        "name": "An account was successfully logged on",
        "meaning": "A logon session was created. The LogonType field tells you how: 2 interactive (console), 3 network "
                   "(file share, most service access), 5 service, 10 RemoteInteractive (RDP), 11 cached credentials.",
        "why_care": "Successful logons show who actually got in. After a series of failures, a 4624 for the same account "
                    "may mean a password was guessed correctly.",
        "investigation_context": [
            "Check LogonType: an RDP (10) logon to a server by a user who never uses RDP is unusual.",
            "Compare the source IP / WorkstationName with where this user normally logs on from.",
            "Look for preceding 4625 failures for the same account or from the same source.",
            "Consider the time of day and whether the account is a service or human account.",
        ],
        "mitre": [{"id": "T1078", "name": "Valid Accounts"}],
        "az": "4624 uğurlu girişdir. Tək başına normaldır — ofisdə hər gün minlərlə olur. Diqqət et: LogonType, mənbə "
              "(source IP), vaxt və bundan əvvəl eyni hesab üçün 4625 uğursuzluqlarının olub-olmaması. Bir neçə uğursuz "
              "cəhddən sonra gələn uğurlu giriş şifrənin tapıldığını göstərə bilər.",
    },
    {
        "event_id": 4625,
        "name": "An account failed to log on",
        "meaning": "A logon attempt failed. Status/SubStatus codes give the reason, e.g. 0xC000006A wrong password, "
                   "0xC0000064 unknown user name, 0xC0000234 account locked.",
        "why_care": "Bursts of failures can indicate password guessing (brute force) or password spraying. Single "
                    "failures are usually typos.",
        "investigation_context": [
            "Count failures per account and per source in a time window: many passwords against one account suggests "
            "brute force; one or two passwords against many accounts suggests spraying.",
            "SubStatus 0xC0000064 (user does not exist) across many names suggests username enumeration.",
            "Check for a 4624 success afterwards and for 4740 lockouts.",
            "Service accounts with an expired or changed password produce steady, regular failures (common false positive).",
        ],
        "mitre": [{"id": "T1110", "name": "Brute Force"}, {"id": "T1110.003", "name": "Brute Force: Password Spraying"}],
        "az": "4625 uğursuz girişdir. Bir-iki dənəsi adətən istifadəçinin şifrəni səhv yazmasıdır. Bir hesaba qarşı qısa "
              "müddətdə çoxlu uğursuzluq brute force-a, bir mənbədən çoxlu hesaba az sayda cəhd isə password spraying-ə "
              "işarə edə bilər. Status/SubStatus kodları səbəbi göstərir. Şifrəsi dəyişmiş service account-lar da "
              "müntəzəm 4625 yarada bilər — bu, tipik false positive-dir.",
    },
    {
        "event_id": 4634,
        "name": "An account was logged off",
        "meaning": "A logon session ended. Pair it with the matching 4624 via the Logon ID to measure session length.",
        "why_care": "Session duration helps build a timeline: what the account could have done while the session was open.",
        "investigation_context": [
            "Match TargetLogonId with the 4624 to reconstruct the full session.",
            "Very short network sessions are normal (file share access); very long interactive sessions outside "
            "working hours may be worth a look.",
        ],
        "mitre": [],
        "az": "4634 sessiyanın bitdiyini göstərir. Özlüyündə şübhəli deyil; onun dəyəri timeline qurmaqdadır — 4624 ilə "
              "Logon ID üzrə cütləşdirib sessiyanın nə vaxt başlayıb bitdiyini görürsən.",
    },
    {
        "event_id": 4648,
        "name": "A logon was attempted using explicit credentials",
        "meaning": "A process logged on using credentials different from the current user's, e.g. RunAs, mapped drives "
                   "with other credentials, scheduled tasks, or backup software.",
        "why_care": "Explicit credential use is how an attacker with stolen credentials moves to other systems, but it is "
                    "also routine for administrators and service software.",
        "investigation_context": [
            "Which process used the credentials (ProcessName) and against which server (TargetServerName)?",
            "Is the subject account normally performing administrative tasks?",
            "Is the same account used from many hosts in a short time?",
        ],
        "mitre": [{"id": "T1078", "name": "Valid Accounts"}, {"id": "T1021", "name": "Remote Services"}],
        "az": "4648 bir prosesin başqa hesabın credential-ları ilə giriş etdiyini göstərir (RunAs, backup proqramları, "
              "scheduled task-lar). Adminlər üçün adidir, amma oğurlanmış credential-larla lateral movement də belə "
              "görünür. ProcessName və TargetServerName-ə bax.",
    },
    {
        "event_id": 4672,
        "name": "Special privileges assigned to new logon",
        "meaning": "The new logon received sensitive privileges (e.g. SeDebugPrivilege, SeBackupPrivilege), which means "
                   "it is an administrator-equivalent session.",
        "why_care": "Shows when privileged accounts are used. Privileged activity by an unexpected account, host or time "
                    "is a key detection point.",
        "investigation_context": [
            "Is the account expected to hold administrative privileges?",
            "Correlate with the 4624 of the same logon: where did this privileged session come from?",
            "Unexpected 4672 for a regular user account may indicate privilege escalation or group changes (see 4732).",
        ],
        "mitre": [{"id": "T1078", "name": "Valid Accounts"}, {"id": "T1078.002", "name": "Valid Accounts: Domain Accounts"}],
        "az": "4672 yeni girişə xüsusi (admin səviyyəli) privilege-lərin verildiyini göstərir. Adminlər və sistem "
              "hesabları üçün normaldır. Sual budur: bu hesabın belə hüququ olmalıdırmı, və bu, gözlənilən host və vaxtdırmı?",
    },
    {
        "event_id": 4688,
        "name": "A new process has been created",
        "meaning": "A program started. With command-line auditing enabled the full CommandLine is included, along with "
                   "the parent process.",
        "why_care": "Process creation is where execution becomes visible: scripting engines, encoded commands, Office "
                    "applications spawning shells, or tools running from unusual folders.",
        "investigation_context": [
            "Review the parent-child relationship (e.g. WINWORD.EXE -> powershell.exe is unusual).",
            "Look for encoded or obfuscated command lines and downloads from the internet.",
            "Check the executable path: user-writable folders such as Downloads or Temp deserve attention.",
            "Administrators legitimately run PowerShell daily; compare with the account's normal behaviour.",
        ],
        "mitre": [{"id": "T1059", "name": "Command and Scripting Interpreter"},
                  {"id": "T1059.001", "name": "Command and Scripting Interpreter: PowerShell"}],
        "az": "4688 yeni prosesin başladığını göstərir. CommandLine və parent process ən dəyərli sahələrdir. Məsələn, "
              "Word-un PowerShell açması qeyri-adidir; adminin Get-Service işlətməsi isə gündəlik işdir. Eyni əmr fərqli "
              "kontekstdə fərqli məna daşıyır.",
    },
    {
        "event_id": 4720,
        "name": "A user account was created",
        "meaning": "A new user account was created. SubjectUserName is who created it; TargetUserName is the new account.",
        "why_care": "Attackers create accounts for persistence. In a healthy environment new accounts follow an "
                    "onboarding process (ticket, expected creator, naming convention).",
        "investigation_context": [
            "Was it created by the expected team (IT / helpdesk) and through a change ticket?",
            "Does the name follow the naming convention? Look-alike names (e.g. 'adm1n') are suspicious.",
            "Check whether it was added to privileged groups shortly afterwards (4728/4732/4756).",
        ],
        "mitre": [{"id": "T1136", "name": "Create Account"}, {"id": "T1136.002", "name": "Create Account: Domain Account"}],
        "az": "4720 yeni istifadəçi hesabının yaradıldığını göstərir. Normal halda bu, IT/helpdesk tərəfindən ticket "
              "əsasında olur. Kim yaradıb, ad standarta uyğundurmu və hesab tezliklə privileged qrupa əlavə edilibmi — "
              "bunları yoxla.",
    },
    {
        "event_id": 4726,
        "name": "A user account was deleted",
        "meaning": "A user account was deleted. SubjectUserName is who deleted it.",
        "why_care": "Deleting accounts can be normal offboarding, an attempt to cover tracks, or a destructive action "
                    "that locks legitimate users out.",
        "investigation_context": [
            "Does it match an HR offboarding request?",
            "Were several accounts deleted in a short time, or outside working hours?",
            "Was the deleted account recently created (short-lived accounts can hide activity)?",
        ],
        "mitre": [{"id": "T1531", "name": "Account Access Removal"}],
        "az": "4726 hesabın silindiyini göstərir. Əksər hallarda işdən çıxma prosesidir (offboarding). Qısa müddətdə "
              "çoxlu hesabın silinməsi və ya yenicə yaradılmış hesabın silinməsi diqqət tələb edir.",
    },
    {
        "event_id": 4732,
        "name": "A member was added to a security-enabled local group",
        "meaning": "An account was added to a local security group, e.g. the local Administrators or Remote Desktop "
                   "Users group. TargetUserName is the group; MemberName/MemberSid is the account added.",
        "why_care": "Adding an account to an administrative group is a direct privilege change and a common persistence "
                    "or escalation step.",
        "investigation_context": [
            "Which group? Administrators, Remote Desktop Users and Backup Operators are high value.",
            "Who made the change and was there an approved request?",
            "Is the added member a new or rarely used account (see 4720)?",
        ],
        "mitre": [{"id": "T1098", "name": "Account Manipulation"}],
        "az": "4732 hesabın lokal təhlükəsizlik qrupuna (məsələn, Administrators) əlavə edildiyini göstərir. Bu, birbaşa "
              "privilege dəyişikliyidir. Diqqət: bu hadisədə TargetUserName qrupun adıdır, əlavə olunan hesab isə "
              "MemberName-dir.",
    },
    {
        "event_id": 4740,
        "name": "A user account was locked out",
        "meaning": "The account exceeded the failed-logon threshold and was locked. CallerComputerName shows where the "
                   "failures came from.",
        "why_care": "Lockouts are the visible result of repeated failures: password guessing, spraying, or simply a "
                    "device with an old saved password.",
        "investigation_context": [
            "Find the 4625 failures that led to the lockout and their source.",
            "Many accounts locked at once suggests spraying or brute force against many users.",
            "A single account locking repeatedly from the same device often means a stale password on a phone, "
            "mapped drive or service (common false positive).",
        ],
        "mitre": [{"id": "T1110", "name": "Brute Force"}],
        "az": "4740 hesabın kilidləndiyini göstərir. Bu, çoxlu uğursuz girişin nəticəsidir. Səbəb hücum ola bilər, amma "
              "tez-tez köhnə şifrə saxlanmış telefon və ya service də olur. CallerComputerName-ə və əvvəlki 4625-lərə bax.",
    },
]

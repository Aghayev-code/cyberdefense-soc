"""Registry of every learning track. Networking keeps its own content package; the five SOC tracks of the approved
expansion roadmap (Windows Event Logs, Linux Logs, SIEM, Phishing Analysis, Malware Triage) are registered here with
their full module roadmap. A module without written content has status "planned": it is listed but cannot be opened.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.training import networking
from app.training.tracks.engine import TrackModule, prepare
from app.training.tracks.windows import w01_architecture, w02_authentication, w03_accounts, w04_kerberos, w05_process, w06_powershell, w07_sysmon, w08_persistence, w09_tampering, w10_capstone


@dataclass(frozen=True)
class Track:
    key: str
    title: str
    title_az: str
    icon: str
    summary: str
    categories: tuple[tuple[str, str], ...]
    modules: tuple[TrackModule, ...]
    xp_source: str              # xp_ledger.source_type of this track's XP
    cert_prefix: str            # certificate id prefix, e.g. CERT-WIN-
    cert_rule: str              # "networking" (all available modules) | "full" (all modules, ext tasks and capstone report)
    path: str                   # frontend path of the track page

    @property
    def by_key(self) -> dict[str, TrackModule]:
        return {m.key: m for m in self.modules}

    @property
    def active(self) -> list[TrackModule]:
        return [m for m in self.modules if m.status != "planned"]


Slot = tuple[str, str, str, str, str, str]   # key, category, title, title_az, icon, summary


def _build(slots: tuple[Slot, ...], ready: dict[str, TrackModule]) -> tuple[TrackModule, ...]:
    out = []
    for num, (key, category, title, title_az, icon, summary) in enumerate(slots, start=1):
        if key in ready:
            m = ready[key]
            assert m.num == num and m.category == category, f"{key}: roadmap slot mismatch"
            out.append(prepare(m))
        else:
            out.append(TrackModule(key=key, num=num, category=category, title=title, title_az=title_az, icon=icon,
                                   summary=summary, status="planned"))
    return tuple(out)


# ---------------------------------------------------------------- Windows Event Logs (10)

WINDOWS_SLOTS: tuple[Slot, ...] = (
    ("win-architecture", "basics", "Windows Logging Architecture", "Windows log arxitekturası", "🪟",
     "Event Viewer, kanallar və provider-lər, EVTX faylları, event strukturu, logların toplanması və saxlanması."),
    ("win-authentication", "basics", "Windows Authentication Events", "Windows autentifikasiya eventləri", "🔑",
     "4624, 4625, 4634, Logon Type-lar, uğurlu və uğursuz girişlərin analizi."),
    ("win-accounts", "basics", "Account Management Events", "Hesabların idarəsi eventləri", "👤",
     "4720, 4722, 4728, 4732, 4740: hesab dəyişiklikləri və şübhəli hesab fəaliyyəti."),
    ("win-kerberos-ntlm", "auth", "Kerberos and NTLM Authentication", "Kerberos və NTLM autentifikasiyası", "🎟️",
     "Kerberos və NTLM əsasları, 4768, 4769, 4776, autentifikasiya anomaliyaları, Pass-the-Hash göstəriciləri."),
    ("win-process", "execution", "Process Creation and Execution", "Proses yaradılması və icra", "⚙️",
     "4688, command-line logging, ana-uşaq proses əlaqəsi, şübhəli proseslərin tanınması."),
    ("win-powershell", "execution", "PowerShell Logging", "PowerShell logları", "💠",
     "4103, 4104, Script Block və Module Logging, encoded əmrlərin aşkarlanması."),
    ("win-sysmon", "execution", "Sysmon", "Sysmon", "🔭",
     "Sysmon arxitekturası, Event ID 1, 3, 7, 11, 13, 22 və onların korrelyasiyası."),
    ("win-persistence", "persistence", "Persistence Detection", "Persistence aşkarlanması", "📌",
     "Servislər (7045), scheduled task-lar (4698), Registry Run açarları, persistence göstəriciləri."),
    ("win-tampering", "persistence", "Log Tampering and Audit Policies", "Log silinməsi və audit siyasətləri", "🧹",
     "1102, 4719, audit siyasətləri, log saxlanması və bütövlüyü, şübhəli konfiqurasiya dəyişiklikləri."),
    ("win-capstone", "capstone", "Windows SOC Capstone", "Windows SOC Capstone", "🏁",
     "Sintetik kompromis olmuş Windows host-un tam araşdırması, zaman xətti və yekun insident hesabatı."),
)
WINDOWS_CATEGORIES = (("basics", "I. Əsaslar"), ("auth", "II. Autentifikasiya"), ("execution", "III. İcra və proseslər"),
                      ("persistence", "IV. Persistence və log bütövlüyü"), ("capstone", "V. Capstone"))

# ---------------------------------------------------------------- Linux Logs (8)

LINUX_SLOTS: tuple[Slot, ...] = (
    ("lin-architecture", "basics", "Linux Logging Architecture", "Linux log arxitekturası", "🐧",
     "Syslog, journald, /var/log, log səviyyələri, log rotation, distributivlər arasında fərqlər."),
    ("lin-auth", "basics", "Authentication Logs", "Autentifikasiya logları", "🔐",
     "auth.log və secure, SSH autentifikasiyası, sudo və su, PAM, autentifikasiyanın araşdırılması."),
    ("lin-ssh", "access", "SSH Security Monitoring", "SSH təhlükəsizlik monitorinqi", "🛰️",
     "Uğursuz giriş nümunələri, uğurlu girişin analizi, brute-force aşkarlanması, şübhəli mənbələr, zaman xətti."),
    ("lin-privilege", "access", "User and Privilege Management", "İstifadəçi və imtiyazların idarəsi", "🧑‍💼",
     "İstifadəçi yaradılması və silinməsi, qrup dəyişiklikləri, sudo imtiyazları, privilege escalation göstəriciləri."),
    ("lin-auditd", "activity", "Linux Audit Framework", "Linux Audit Framework", "📋",
     "auditd, audit qaydaları, ausearch, execve eventlərinin analizi, proses fəaliyyətinin monitorinqi."),
    ("lin-persistence", "activity", "Linux Persistence Monitoring", "Linux persistence monitorinqi", "📌",
     "Cron job-lar, systemd servisləri, startup mexanizmləri, şübhəli konfiqurasiya dəyişiklikləri."),
    ("lin-web", "activity", "Web Server Log Analysis", "Veb server loglarının analizi", "🌐",
     "Apache və Nginx access/error logları, şübhəli HTTP fəaliyyəti, veb hücum göstəriciləri."),
    ("lin-capstone", "capstone", "Linux SOC Capstone", "Linux SOC Capstone", "🏁",
     "Sintetik kompromis olmuş Linux serverin araşdırması, zaman xətti və yekun insident hesabatı."),
)
LINUX_CATEGORIES = (("basics", "I. Əsaslar"), ("access", "II. Giriş və imtiyazlar"), ("activity", "III. Fəaliyyət və persistence"),
                    ("capstone", "IV. Capstone"))

# ---------------------------------------------------------------- SIEM (10)

SIEM_SLOTS: tuple[Slot, ...] = (
    ("siem-architecture", "basics", "SIEM Architecture", "SIEM arxitekturası", "🏗️",
     "Data toplanması, ingestion, parsing, normallaşdırma, korrelyasiya, data saxlanması."),
    ("siem-query", "basics", "Query Language Fundamentals", "Sorğu dillərinin əsasları", "⌨️",
     "SPL və KQL əsasları, sahələrin seçilməsi, filtrləmə, məntiqi operatorlar, dillər arasında fərqlər."),
    ("siem-search", "analysis", "Search and Data Analysis", "Axtarış və data analizi", "🔎",
     "Filtrləmə, stats, timechart, top və rare, aqreqasiya, zamana görə araşdırma."),
    ("siem-correlation", "analysis", "Correlation and Data Enrichment", "Korrelyasiya və zənginləşdirmə", "🔗",
     "Korrelyasiya, join, lookup, sahələrin zənginləşdirilməsi, çox mənbəli araşdırma."),
    ("siem-detection", "detection", "Detection Engineering", "Detection Engineering", "🎯",
     "Aşkarlama məntiqi, qaydalar, hədlər, davranış əsaslı aşkarlama, qaydanın test edilməsi, alert yaradılması."),
    ("siem-tuning", "detection", "False Positive and False Negative Management", "False Positive və False Negative idarəsi", "⚖️",
     "False positive və false negative, tuning, alert prioritetləşdirilməsi, lazımsız alertlərin azaldılması."),
    ("siem-dashboards", "operations", "SIEM Dashboards", "SIEM dashboard-ları", "📊",
     "Dashboard arxitekturası, vizuallaşdırma, zaman qrafikləri, təhlükəsizlik metrikləri."),
    ("siem-ti", "operations", "Threat Intelligence and Enrichment", "Threat Intelligence və zənginləşdirmə", "🧠",
     "IOC zənginləşdirmə, IP, domen və hash reputasiyası, threat intelligence inteqrasiyası."),
    ("siem-usecases", "operations", "Use Case Development and MITRE ATT&CK", "Use case-lər və MITRE ATT&CK", "🗂️",
     "SOC use case-ləri, aşkarlamanın MITRE ATT&CK ilə əlaqələndirilməsi, örtük (coverage), sənədləşmə."),
    ("siem-capstone", "capstone", "SIEM SOC Capstone", "SIEM SOC Capstone", "🏁",
     "Çox mənbəli sintetik loglarla hücum zəncirinin araşdırılması, korrelyasiya və yekun insident hesabatı."),
)
SIEM_CATEGORIES = (("basics", "I. Əsaslar"), ("analysis", "II. Axtarış və korrelyasiya"), ("detection", "III. Aşkarlama"),
                   ("operations", "IV. SOC əməliyyatları"), ("capstone", "V. Capstone"))

# ---------------------------------------------------------------- Phishing Analysis (7)

PHISHING_SLOTS: tuple[Slot, ...] = (
    ("phish-fundamentals", "basics", "Phishing Fundamentals", "Phishing əsasları", "🎣",
     "Phishing, spear phishing, BEC, smishing, quishing, sosial mühəndislik göstəriciləri."),
    ("phish-headers", "analysis", "Email Header Analysis", "E-poçt başlıqlarının analizi", "📨",
     "Received başlıqları, Return-Path, Message-ID, göndərənin analizi, başlıqlardakı uyğunsuzluqlar."),
    ("phish-auth", "analysis", "Email Authentication", "E-poçt autentifikasiyası", "✅",
     "SPF, DKIM, DMARC, Authentication-Results, spoofing göstəriciləri."),
    ("phish-urls", "analysis", "URL Analysis", "URL analizi", "🔗",
     "URL strukturu, domen analizi, homograph hücumları, yönləndirmələr, şübhəli URL göstəriciləri."),
    ("phish-attachments", "analysis", "Attachment Analysis", "Qoşmaların analizi", "📎",
     "Office sənədləri, makro göstəriciləri, HTML qoşmalar, statik analiz, təhlükəsiz davranma qaydaları."),
    ("phish-response", "response", "Phishing Incident Response", "Phishing-ə cavab", "🚨",
     "İstifadəçi şikayəti, ilkin triage, karantin, axtarış, bloklama və eskalasiya, sənədləşmə."),
    ("phish-capstone", "capstone", "Phishing SOC Capstone", "Phishing SOC Capstone", "🏁",
     "Sintetik phishing məktubunun tam araşdırması, IOC çıxarılması və yekun insident hesabatı."),
)
PHISHING_CATEGORIES = (("basics", "I. Əsaslar"), ("analysis", "II. Analiz"), ("response", "III. Cavab"), ("capstone", "IV. Capstone"))

# ---------------------------------------------------------------- Malware Triage (8)

MALWARE_SLOTS: tuple[Slot, ...] = (
    ("mal-fundamentals", "basics", "Malware Triage Fundamentals", "Malware triage əsasları", "🧪",
     "Malware kateqoriyaları, statik analiz, təhlükəsiz laboratoriya qaydaları, sübutun qorunması, triage iş axını."),
    ("mal-hashes", "static", "Hash Analysis", "Hash analizi", "#️⃣",
     "MD5, SHA-1, SHA-256, faylın identifikasiyası, hash reputasiyası, IOC sənədləşməsi."),
    ("mal-strings", "static", "Strings and IOC Extraction", "Strings və IOC çıxarılması", "🔤",
     "ASCII və Unicode strings, şübhəli göstəricilər, domen və IP çıxarılması, IOC təsnifatı."),
    ("mal-pe", "static", "PE File Structure", "PE fayl strukturu", "🧬",
     "Portable Executable əsasları, import-lar, section-lar, başlıqlar, entropiya, statik metadata."),
    ("mal-yara", "static", "YARA Fundamentals", "YARA əsasları", "🧾",
     "YARA arxitekturası, qayda strukturu, string şərtləri, qayda yazmaq və sintetik nümunələrdə test."),
    ("mal-sandbox", "behavior", "Sandbox Report Analysis", "Sandbox hesabatlarının analizi", "📦",
     "Sandbox anlayışı, proses ağacı, şəbəkə göstəriciləri, davranış xülasəsi; hazır sintetik hesabatlar."),
    ("mal-behavior", "behavior", "Malware Behavioral Indicators", "Malware davranış göstəriciləri", "🧭",
     "Proses, şəbəkə, persistence və fayl sistemi göstəriciləri, statik tapıntıların davranışla əlaqələndirilməsi."),
    ("mal-capstone", "capstone", "Malware Triage Capstone", "Malware Triage Capstone", "🏁",
     "Sintetik şübhəli faylın triage-i: hash, strings, PE, YARA, IOC və yekun triage hesabatı."),
)
MALWARE_CATEGORIES = (("basics", "I. Əsaslar"), ("static", "II. Statik analiz"), ("behavior", "III. Davranış"), ("capstone", "IV. Capstone"))

# ---------------------------------------------------------------- written module content (added phase by phase)

READY: dict[str, dict[str, TrackModule]] = {
    "windows": {m.key: m for m in (w01_architecture.MODULE, w02_authentication.MODULE, w03_accounts.MODULE, w04_kerberos.MODULE, w05_process.MODULE, w06_powershell.MODULE, w07_sysmon.MODULE, w08_persistence.MODULE, w09_tampering.MODULE, w10_capstone.MODULE)},
    "linux": {}, "siem": {}, "phishing": {}, "malware": {},
}


def _tracks() -> dict[str, Track]:
    t = [
        Track("networking", networking.TITLE, "Şəbəkə", "🌐",
              "Şəbəkə yol xəritəsi: 5 bölmədə 23 modul, Cisco Packet Tracer və Wireshark ilə.",
              networking.CATEGORIES, networking.MODULES, "network", "CERT-NET-", "networking", "/learning/networking"),
        Track("windows", "Windows Event Logs", "Windows Event Log-ları", "🪟",
              "Windows təhlükəsizlik eventləri, Sysmon və PowerShell logları ilə host araşdırması: 10 modul.",
              WINDOWS_CATEGORIES, _build(WINDOWS_SLOTS, READY["windows"]), "windows", "CERT-WIN-", "full",
              "/learning/tracks/windows"),
        Track("linux", "Linux Logs", "Linux logları", "🐧",
              "Linux autentifikasiya, auditd, persistence və veb server logları: 8 modul.",
              LINUX_CATEGORIES, _build(LINUX_SLOTS, READY["linux"]), "linux", "CERT-LIN-", "full", "/learning/tracks/linux"),
        Track("siem", "SIEM", "SIEM", "📊",
              "SPL və KQL sorğuları, korrelyasiya, detection engineering və dashboard-lar: 10 modul.",
              SIEM_CATEGORIES, _build(SIEM_SLOTS, READY["siem"]), "siem", "CERT-SIEM-", "full", "/learning/tracks/siem"),
        Track("phishing", "Phishing Analysis", "Phishing analizi", "🎣",
              "E-poçt başlıqları, SPF/DKIM/DMARC, URL və qoşma analizi, phishing-ə cavab: 7 modul.",
              PHISHING_CATEGORIES, _build(PHISHING_SLOTS, READY["phishing"]), "phishing", "CERT-PHI-", "full",
              "/learning/tracks/phishing"),
        Track("malware", "Malware Triage", "Malware triage", "🧪",
              "Təhlükəsiz statik triage: hash, strings, PE, YARA və sintetik sandbox hesabatları: 8 modul.",
              MALWARE_CATEGORIES, _build(MALWARE_SLOTS, READY["malware"]), "malware", "CERT-MAL-", "full",
              "/learning/tracks/malware"),
    ]
    return {x.key: x for x in t}


TRACKS: dict[str, Track] = _tracks()


def get(key: str) -> Track | None:
    return TRACKS.get(key)

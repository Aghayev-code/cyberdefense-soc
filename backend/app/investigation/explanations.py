"""Michael Carter's explanation of what really happened in each simulated activity.

Returned only after the analyst has submitted their investigation. Text uses the activity's own
facts (accounts, addresses) so it matches what the analyst saw.
"""
from __future__ import annotations

from typing import Any

_VERDICT_AZ = {"true_positive": "True Positive", "false_positive": "False Positive", "benign_positive": "Benign Positive",
               "inconclusive": "Inconclusive"}

EXPLANATIONS: dict[str, dict[str, str]] = {
    "brute_force_compromise": {
        "az": "Bu, real hücumdur (True Positive). {source_ip} ünvanından {user} hesabına qarşı ardıcıl uğursuz girişlər (4625) olub, "
              "sonra eyni mənbədən uğurlu giriş (4624) qeydə alınıb. Mənbə istifadəçinin öz iş stansiyası deyil. Uğurlu girişdən sonra hesab "
              "SRV-FILE01-ə daxil olub. 'Uğursuzluqlar + uğur + sonrakı fəaliyyət' ardıcıllığı hesabın ələ keçirildiyini göstərir, ona görə "
              "eskalasiya mütləqdir: hesabın parolu sıfırlanmalı, sessiyalar dayandırılmalı və mənbə cihaz araşdırılmalıdır.",
        "en": "This was a real attack (True Positive). {source_ip} produced repeated failed logons (4625) for {user}, then a successful logon "
              "(4624) from the same source, which is not the user's workstation. The account then accessed SRV-FILE01. Failures, then a "
              "success, then follow-up activity mean the account is likely compromised, so escalation is required: reset the password, "
              "revoke sessions and examine the source device.",
    },
    "password_spray": {
        "az": "Bu, password spraying hücumudur (True Positive). {source_ip} ünvanı {accounts_targeted} fərqli hesabı hər birini bir-iki dəfə yoxlayıb. "
              "Bu, hesab bloklanmasından qaçmaq üçün istifadə olunan tipik üsuldur. Ən vacib fakt: {compromised_user} eyni mənbədən uğurla daxil olub. "
              "Uğurlu giriş olduğuna görə eskalasiya lazımdır: həmin hesab təcrid olunmalı, mənbə bloklanmalıdır.",
        "en": "This was password spraying (True Positive). {source_ip} tried {accounts_targeted} different accounts once or twice each, a "
              "technique that stays below lockout thresholds. The key fact: {compromised_user} then logged on successfully from the same source, "
              "so escalation is required to contain that account and block the source.",
    },
    "encoded_powershell": {
        "az": "Bu, zərərli kod icrasıdır (True Positive). {host} üzərində PowerShell {parent_process} tərəfindən gizli pəncərə və şifrələnmiş "
              "əmrlə başladılıb. Bu, makro sənədindən gələn yükləyicinin klassik əlamətidir. Bundan sonra host {destination_ip}:8443 ünvanına "
              "qoşulub və bu ünvan threat intel-də C2 serveri kimi qeyd olunub. Host təcrid olunmalıdır, ona görə eskalasiya mütləqdir. "
              "Qeyd: laboratoriyada şifrələnmiş əmr yalnız zərərsiz marker mətnidir.",
        "en": "This was malicious execution (True Positive). On {host}, PowerShell was launched by {parent_process} with a hidden window and "
              "an encoded command, the signature of a macro downloader. The host then connected to {destination_ip}:8443, which threat "
              "intelligence lists as C2. The host must be contained, so escalation is required. (In the lab the encoded command is only a "
              "harmless marker string.)",
    },
    "privileged_misuse": {
        "az": "Bu, icazəsiz imtiyaz artırılmasıdır (True Positive). {actor} IT administratoru deyil, amma {host} üzərində {new_account} hesabını "
              "yaradıb və onu Administrators qrupuna əlavə edib. Bunun üçün change ticket yoxdur və bir neçə dəqiqə sonra Security log təmizlənib "
              "(1102). Bu, izləri gizlətmə cəhdidir. Dərhal eskalasiya olunmalıdır.",
        "en": "This was unauthorized privilege escalation (True Positive). {actor} is not an IT administrator, yet created {new_account} on "
              "{host} and added it to Administrators, with no change ticket, and the Security log was cleared minutes later (1102), an attempt "
              "to hide the activity. Escalate immediately.",
    },
    "c2_beacon": {
        "az": "Bu, C2 beaconing fəaliyyətidir (True Positive). {host} ({source_ip}) hər {interval_seconds} saniyədən bir, çox az sapma ilə "
              "{destination_ip}:4444 ünvanına kiçik, sabit ölçülü sorğular göndərir. Biznes məqsədi yoxdur və ünvan threat intel-də zərərli "
              "kimi qeyd olunub. Host təcrid olunmalıdır, eskalasiya lazımdır.",
        "en": "This was C2 beaconing (True Positive). {host} ({source_ip}) contacted {destination_ip}:4444 every {interval_seconds} seconds with "
              "very low jitter and tiny constant request sizes. There is no business purpose and threat intelligence lists the address as "
              "malicious. The host must be isolated, so escalate.",
    },
    "data_exfiltration": {
        "az": "Bu, məlumat sızdırılmasıdır (True Positive). Əvvəlcə HR sistemindən toplu export edilib, sonra {host} təxminən {mb} MB məlumatı "
              "{destination_ip} ünvanına göndərib. Bu ünvan təsdiqlənmiş tərəfdaş deyil (anonim fayl yükləmə xidməti) və göndərilən həcm "
              "alınandan çox böyükdür. Dərhal eskalasiya olunmalıdır.",
        "en": "This was data exfiltration (True Positive). A bulk HR export happened first, then {host} uploaded about {mb} MB to "
              "{destination_ip}, an anonymous file-upload host with no business relationship, with uploads far exceeding downloads. "
              "Escalate immediately.",
    },
    "web_attack": {
        "az": "Bu, real hücum cəhdidir (True Positive), amma uğurlu olmayıb. {source_ip} ünvanı avtomatik traversal və injection sorğuları "
              "göndərib, heç bir sorğu 200 cavabı almayıb. Hücum cəhdi olduğu üçün True Positive-dir, amma uğur olmadığına görə eskalasiya "
              "tələb olunmur: mənbəni bloklamaq və sənədləşdirmək kifayətdir.",
        "en": "This was a real attack attempt (True Positive) that did not succeed. {source_ip} sent automated traversal and injection probes "
              "and no request returned 200. It is a True Positive because the attack is real, but without success escalation is not required: "
              "block the source and document it.",
    },
    "ssh_bruteforce": {
        "az": "Bu, real SSH brute force cəhdidir (True Positive), amma uğursuz olub. {source_ip} ünvanından {host} hostuna təkrarlanan uğursuz "
              "SSH girişləri olub, həmin ünvandan heç bir 'Accepted' giriş yoxdur. Eskalasiya tələb olunmur; mənbəni bloklamaq və hostun "
              "parol əsaslı girişə açıq olmasını yoxlamaq tövsiyə olunur.",
        "en": "This was a real SSH brute-force attempt (True Positive) that failed. {source_ip} produced repeated failed SSH logons on {host} "
              "and there is no accepted login from that address. Escalation is not required; block the source and review whether the host "
              "should accept password logins at all.",
    },
    "admin_maintenance": {
        "az": "Bu, Benign Positive-dir. Qayda düzgün işləyib, çünki PowerShell həqiqətən ExecutionPolicy Bypass ilə işə salınıb. Amma fəaliyyət "
              "icazəlidir: {user} IT administratorudur, skript təsdiqlənmiş {change_ticket} change window daxilində işləyib, skript yolu change "
              "təsviri ilə uyğundur və şəbəkə fəaliyyəti olmayıb. Eskalasiya lazım deyil. Change ticket-i sübut kimi qeyd etmək vacibdir.",
        "en": "This was a Benign Positive. The rule worked as designed (PowerShell really ran with ExecutionPolicy Bypass), but the activity was "
              "authorized: {user} is an IT administrator, the script ran inside the approved {change_ticket} window, its path matches the change "
              "description and there was no network follow-up. No escalation. Record the change ticket as evidence.",
    },
    "backup_transfer": {
        "az": "Bu, Benign Positive-dir. Böyük ötürmə ({mb} MB) həqiqətən baş verib, amma bu, planlı OFFSITE-NIGHTLY backup işidir. {source_ip} "
              "(SRV-FILE01) məlumatı {destination_ip} ünvanına, yəni müqaviləli backup provayderinə göndərib və bunu svc_backup hesabı edib. "
              "Eskalasiya lazım deyil. Backup agent loqlarını və vendor qeydini sübut kimi əlavə etmək lazımdır.",
        "en": "This was a Benign Positive. The large transfer ({mb} MB) really happened, but it is the scheduled OFFSITE-NIGHTLY backup: "
              "{source_ip} (SRV-FILE01) replicated to {destination_ip}, the contracted backup provider, using svc_backup. No escalation. "
              "Attach the backup-agent logs and the vendor record as evidence.",
    },
    "suspicious_file_hash": {
        "az": "Bu, True Positive-dir və eskalasiya tələb edir. {user} istifadəçisi Downloads qovluğundan imzasız {file} faylını işə salıb ({host}). "
              "Faylın SHA256 hash-ı Threat Intelligence-də zərərli saxta yeniləyici (fake updater) kimi qeydə alınıb. Proqram dərhal logon zamanı "
              "işə düşən scheduled task yaradıb (persistence) və {destination_ip} ünvanına HTTPS bağlantıları qurub. Host izolyasiya edilməli və "
              "incident response-a ötürülməlidir.",
        "en": "This was a True Positive that required escalation. {user} ran the unsigned {file} from their Downloads folder on {host}. "
              "Its SHA256 matches a known-malicious fake updater in threat intelligence. The program immediately created a logon "
              "scheduled task (persistence) and connected to {destination_ip} over HTTPS. The host should be isolated and handed to "
              "incident response.",
    },
    "approved_software_install": {
        "az": "Bu, Benign Positive-dir: qayda düzgün işləyib, amma fəaliyyət icazəlidir. {user} {host} üzərində {file} quraşdırıcısını Downloads "
              "qovluğundan işə salıb, lakin {request} service-desk sorğusu quraşdırmanı təsdiqləyir və hash proqram allowlist-indədir (SW-0112). "
              "Persistence və ya qeyri-adi şəbəkə fəaliyyəti yoxdur. Eskalasiya lazım deyil.",
        "en": "This was a Benign Positive: the rule worked, but the activity was authorized. {user} ran the {file} installer from Downloads on "
              "{host}; service-desk request {request} approves the installation and the hash is on the software allowlist (SW-0112). "
              "There is no persistence or unusual network activity. No escalation.",
    },
    "service_account_lockout": {
        "az": "Bu, False Positive-dir: hücum yoxdur. {user} xidmət hesabının parolu 30 dəqiqə əvvəl sıfırlanıb (4724), amma {source_host} "
              "üzərindəki tətbiq hələ də köhnə parolu istifadə edir. Bütün uğursuz girişlər və bloklanmalar yalnız {source_host}-dan gəlir və "
              "tətbiq loqları saxlanmış kredensialın rədd edildiyini göstərir. Eskalasiya lazım deyil; tətbiq komandası ilə parolun yenilənməsini "
              "koordinasiya etmək lazımdır.",
        "en": "This was a False Positive: there was no attack. The password of service account {user} was reset 30 minutes earlier (4724), but "
              "the application on {source_host} still uses the old one. Every failure and lockout comes from {source_host}, and the "
              "application logs show its stored credential being rejected. No escalation; coordinate the credential update with the "
              "application team.",
    },
    "suspicious_account_creation": {
        "az": "Bu, real təhlükədir (True Positive) və eskalasiya tələb edir. {actor} IT administratoru deyil, amma əvvəllər heç görünməmiş "
              "{vpn_ip} ünvanından VPN ilə daxil olub və domain controller-də yeni {new_account} hesabını yaradıb (4720), ona parol verib (4724) "
              "və aktivləşdirib (4722). Heç bir service-desk sorğusu yoxdur. Bir neçə dəqiqə sonra yeni hesab SRV-FILE01 və SRV-SQL01-ə daxil olub. "
              "Bu, {actor} hesabının ələ keçirildiyini və hücumçunun özünə gizli giriş yolu (persistence) yaratdığını göstərir. Hər iki hesab "
              "dayandırılmalı, VPN sessiyası kəsilməli və incident response-a ötürülməlidir.",
        "en": "This was a True Positive that required escalation. {actor} is not an IT administrator, yet signed in over VPN from {vpn_ip}, an "
              "address never seen for this user, and created {new_account} on the domain controller (4720), set its password (4724) and enabled "
              "it (4722). No service-desk request exists. Minutes later the new account logged on to SRV-FILE01 and SRV-SQL01. This points to a "
              "compromised {actor} account used to create a backdoor account (persistence). Both accounts should be disabled, the VPN session "
              "revoked and the case handed to incident response.",
    },
    "multi_stage_intrusion": {
        "az": "Bu, bir neçə alertdə görünən tək bir hücumdur (True Positive) və eskalasiya mütləqdir. {user} {host} üzərində imzasız {file} "
              "faylını Downloads qovluğundan işə salıb. Fayl dərhal kəşfiyyat komandaları işlədib (whoami, net group \"Domain Admins\", nltest), "
              "sonra host hər iki dəqiqədən bir {destination_ip}:8088 ünvanına qoşulub və nəhayət eyni ünvana təxminən {mb} MB yükləyib. "
              "Üç alert (yükləmə, qeyri-standart port, böyük həcm) eyni host, eyni proses zənciri və eyni təyinat ilə bir-birinə bağlıdır. "
              "Hash Threat Intelligence-də yoxdur: məlumatın olmaması faylın təmiz olduğu demək deyil. Host təcrid olunmalı, məlumat sızması "
              "ehtimalı ilə incident response başlamalıdır.",
        "en": "This was one intrusion seen through several alerts (True Positive), and escalation was required. {user} ran the unsigned {file} "
              "from Downloads on {host}. It immediately ran discovery commands (whoami, net group \"Domain Admins\", nltest); the host then "
              "checked in with {destination_ip}:8088 every two minutes and finally uploaded about {mb} MB to the same address. The three "
              "alerts (download, non-standard port, large volume) share the host, the process chain and the destination. The hash is not in "
              "threat intelligence: no match does not mean clean. Isolate the host and start incident response for possible data theft.",
    },
}


class _Safe(dict):
    def __missing__(self, key: str) -> str:
        return "?"


def explain(pattern: str, facts: dict[str, Any], language: str) -> str:
    tpl = EXPLANATIONS.get(pattern, {}).get(language) or EXPLANATIONS.get(pattern, {}).get("en", "")
    values = _Safe({k: v for k, v in facts.items() if not isinstance(v, (list, dict))})
    if "bytes" in facts:
        values["mb"] = round(int(facts["bytes"]) / 1_000_000)
    return tpl.format_map(values)


def verdict_label(v: str | None) -> str:
    return _VERDICT_AZ.get(v or "", v or "—")

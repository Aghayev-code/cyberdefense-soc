"""DC-01, 18 November 2026, 09:30–10:05 UTC: the Kerberos / NTLM slice used by module W4.

After the lockouts of W3 the SOC asked IT to audit successful Kerberos events too (CHG-4425, active from 09:30 UTC), so
4768 and 4769 successes are now in the log. The slice shows the Account Logon category only (4768, 4769, 4771, 4776):
ordinary users with AES tickets, a scanner that still uses NTLM, a new employee's mistyped password, r.aliyev back at
their own workstation after the meeting — and, from the compromised WS-FIN-07, Kerberoasting with r.aliyev's
credentials, a username probe, AS-REP roasting of an old account without pre-authentication and, half an hour later,
svc_backup used from the workstation with its cracked password. Synthetic only.
"""
from __future__ import annotations

from dataclasses import replace

from app.training.tracks.items import EventSet
from app.training.tracks.windows.dc_01 import DC_01, FQDN, SID as SID_W3
from app.training.tracks.windows.hostdata import kerberos_4768, kerberos_4769, kerberos_4771, ntlm_4776

_SID = "S-1-5-21-3623811015-3361044348-30300820-"
SID = dict(SID_W3, **{"svc_sql": _SID + "1121", "svc_report": _SID + "1122", "svc_legacy": _SID + "1095",
                       "svc_scan": _SID + "1124", "DC-01$": _SID + "1000", "SRV-FS-01$": _SID + "1301",
                       "WS-FIN-03$": _SID + "1312", "WS-FIN-05$": _SID + "1335", "SRV-SQL-01$": _SID + "1302"})
ATTACKER_IP = "10.20.30.47"          # WS-FIN-07
ROASTED = ("svc_sql", "svc_report", "svc_backup")
_D = "2026-11-18T"


def tgt(rid, t, user, ip, port, **kw):
    return kerberos_4768(rid, _D + t, user=user, sid=SID.get(user, "S-1-0-0"), ip=ip, port=port, **kw)


def tgs(rid, t, user, service, ip, port, **kw):
    return kerberos_4769(rid, _D + t, user=user, service=service, service_sid=SID[service], ip=ip, port=port, **kw)


_EVENTS = (
    ntlm_4776(2207610, _D + "09:30:05.091Z", user="svc_backup", workstation="LNX-BKP-01"),
    tgt(2207611, "09:31:12.440Z", "t.mammadov", "10.20.30.62", 52710),
    tgs(2207612, "09:31:12.502Z", "t.mammadov", "DC-01$", "10.20.30.62", 52711),
    tgs(2207613, "09:31:40.118Z", "t.mammadov", "SRV-FS-01$", "10.20.30.62", 52714),
    kerberos_4771(2207614, _D + "09:32:05.630Z", user="n.qasimova", sid=SID["n.qasimova"], ip="10.20.30.45", port=49811),
    tgt(2207615, "09:32:19.004Z", "n.qasimova", "10.20.30.45", 49812),
    tgs(2207616, "09:32:19.088Z", "n.qasimova", "WS-FIN-05$", "10.20.30.45", 49813),
    tgt(2207617, "09:33:02.771Z", "s.huseynli", "10.20.30.74", 53140),
    tgs(2207618, "09:33:03.010Z", "s.huseynli", "SRV-FS-01$", "10.20.30.74", 53141),
    ntlm_4776(2207619, _D + "09:34:10.552Z", user="svc_scan", workstation="MFP-FL3-01"),
    tgt(2207620, "09:34:30.909Z", "f.guliyev", "10.20.30.63", 54602),
    tgs(2207621, "09:34:31.020Z", "f.guliyev", "SRV-FS-01$", "10.20.30.63", 54603),
    # WS-FIN-07: Kerberoasting with r.aliyev's credentials (one TGT, then RC4 service tickets for every user SPN)
    tgt(2207622, "09:35:58.317Z", "r.aliyev", ATTACKER_IP, 50511),
    tgs(2207623, "09:36:01.204Z", "r.aliyev", "svc_sql", ATTACKER_IP, 50512, enc="0x17", options="0x40810010"),
    tgs(2207624, "09:36:01.512Z", "r.aliyev", "svc_report", ATTACKER_IP, 50513, enc="0x17", options="0x40810010"),
    tgs(2207625, "09:36:01.809Z", "r.aliyev", "svc_backup", ATTACKER_IP, 50514, enc="0x17", options="0x40810010"),
    # username probe without credentials (unknown principals) and AS-REP roasting of an account without pre-auth
    tgt(2207626, "09:36:30.118Z", "admin", ATTACKER_IP, 50530, status="0x6"),
    tgt(2207627, "09:36:30.402Z", "backup", ATTACKER_IP, 50531, status="0x6"),
    tgt(2207628, "09:36:30.690Z", "sqladmin", ATTACKER_IP, 50532, status="0x6"),
    tgt(2207629, "09:36:40.955Z", "svc_legacy", ATTACKER_IP, 50540, enc="0x17", preauth="0", options="0x50800000"),
    # r.aliyev back from the meeting, at their own workstation (WS-FIN-03)
    tgt(2207630, "09:44:20.661Z", "r.aliyev", "10.20.30.43", 51022),
    tgs(2207631, "09:44:20.790Z", "r.aliyev", "WS-FIN-03$", "10.20.30.43", 51023),
    tgs(2207632, "09:47:02.315Z", "t.mammadov", "SRV-SQL-01$", "10.20.30.62", 52790),
    # svc_backup, password cracked offline, used from WS-FIN-07 (its baseline: NTLM from LNX-BKP-01 only)
    tgt(2207633, "10:04:12.204Z", "svc_backup", ATTACKER_IP, 50888),
    tgs(2207634, "10:04:12.377Z", "svc_backup", "SRV-FS-01$", ATTACKER_IP, 50889),
)

DC_01_KERBEROS = EventSet(
    computer=FQDN, utc_offset=DC_01.utc_offset, tz_name=DC_01.tz_name, logs=tuple(replace(g, records=2207634, size_kb=1871102) if g.name == "Security" else g for g in DC_01.logs),
    events=tuple(sorted(_EVENTS, key=lambda e: e.time)),
    note="DC-01, 18.11.2026, 09:30–10:05 UTC. Simulyator yalnız Account Logon kateqoriyasını göstərir (4768, 4769, 4771, "
         "4776); kompüter hesablarının (HOST$) öz bilet sorğuları çıxarılıb. 09:30-dan uğurlu Kerberos hadisələri də audit "
         "olunur (CHG-4425).",
)

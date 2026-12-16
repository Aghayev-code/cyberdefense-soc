"""DC-01 (CDS Lab Corp domain controller and PDC emulator), 18 November 2026: the account-management slice used by module W3.

Ordinary IT work with tickets (a temporary Domain Admins membership for patching, a new employee, a leaver, a user who
changes their own password), the NTLM validations behind the spraying on SRV-FS-01, and the Kerberos brute force from the
compromised WS-FIN-07 that locks two accounts, which helpdesk then unlocks. Synthetic only: SIDs, logon IDs and ports are
invented. Audit policy of the DC: Kerberos Authentication Service and Kerberos Service Ticket Operations = Failure only
(success is not logged, to keep the volume down), Credential Validation, Logon, User Account Management and Security Group
Management = Success and Failure.
"""
from __future__ import annotations

from app.training.tracks.items import EventSet, WinLog
from app.training.tracks.windows.hostdata import (
    DN_BASE, DOMAIN, LOGS_DIR, group_member, kerberos_4771, lockout_4740, logoff_4634, logon_4624, ntlm_4776, service_state,
    special_4672, user_4720, user_4738, user_simple,
)

HOST = "DC-01"
FQDN = "DC-01.cdslab.example"
_SID = "S-1-5-21-3623811015-3361044348-30300820-"
SID = {"r.aliyev": _SID + "1108", "s.huseynli": _SID + "1109", "t.mammadov": _SID + "1104", "a.karimova": _SID + "1107",
       "svc_backup": _SID + "1120", "Administrator": _SID + "500", "f.guliyev": _SID + "1110",
       "adm.f.guliyev": _SID + "1115", "n.qasimova": _SID + "1131", "e.rzayev": _SID + "1098",
       "Domain Admins": _SID + "512", "Finance-Users": _SID + "1201"}
ATTACKER_IP = "10.20.30.47"          # WS-FIN-07
ADMIN_IP = "10.20.30.62"             # WS-IT-02, t.mammadov
HELPDESK_IP = "10.20.30.63"          # WS-IT-03, f.guliyev
LOGON_DA_ADD = "0x1C4A2E1"           # t.mammadov, 08:04: Domain Admins add, onboarding, leaver
LOGON_DA_REMOVE = "0x1D2F004"        # t.mammadov, 08:47: Domain Admins remove
LOGON_PWD = "0x1D0B7A3"              # s.huseynli, 08:46: own password change
LOGON_UNLOCK = "0x1E61C55"           # f.guliyev, 09:20: unlocks
_D = "2026-11-18T"

T_ADD = (SID["t.mammadov"], "t.mammadov", LOGON_DA_ADD)
T_REMOVE = (SID["t.mammadov"], "t.mammadov", LOGON_DA_REMOVE)
F_UNLOCK = (SID["f.guliyev"], "f.guliyev", LOGON_UNLOCK)
S_PWD = (SID["s.huseynli"], "s.huseynli", LOGON_PWD)


def dn(cn: str, ou: str) -> str:
    return f"CN={cn},OU={ou},OU=CDSLab,{DN_BASE}"


def _logon(rid, t, user, ip, logon_id, port, admin=False):
    return logon_4624(rid, _D + t, user=user, domain=DOMAIN, sid=SID[user], logon_id=logon_id, logon_type=3, process="-",
                      ip=ip, port=str(port), auth="Kerberos", host=HOST, workstation="-",
                      elevated="%%1842" if admin else "%%1843", pid=788, tid=5120)


def _brute():
    """09:12: eight rounds of Kerberos pre-authentication guesses for three accounts, about 2.3 s apart."""
    out, rid, sec = [], 2207405, 2.140
    lockouts = []
    for rnd in range(8):
        for user in ("Administrator", "s.huseynli", "t.mammadov"):
            m, s = divmod(sec, 60)
            out.append(kerberos_4771(rid, f"{_D}09:12:{s:06.3f}Z" if m == 0 else f"{_D}09:13:{s:06.3f}Z", user=user,
                                     sid=SID[user], ip=ATTACKER_IP, port=51400 + rid - 2207405))
            rid += 1
            if rnd == 7 and user != "Administrator":
                lockouts.append((rid, sec + 0.012, user))
                rid += 1
            sec += 2.3
    for lrid, lsec, user in lockouts:
        m, s = divmod(lsec, 60)
        out.append(lockout_4740(lrid, f"{_D}09:1{2 + int(m)}:{s:06.3f}Z", user=user, sid=SID[user], caller=""))
    return tuple(out)


def _spray_ntlm():
    """09:02–09:06: SRV-FS-01 passes the NTLM logons from WS-FIN-07 to the DC for validation (4776)."""
    rows = (("09:02:10.020Z", "Administrator", "0xC000006A"), ("09:02:13.437Z", "r.aliyev", "0xC000006A"),
            ("09:02:16.890Z", "s.huseynli", "0xC000006A"), ("09:02:20.305Z", "t.mammadov", "0xC000006A"),
            ("09:02:23.761Z", "svc_backup", "0xC000006A"), ("09:02:27.178Z", "helpdesk", "0xC0000072"),
            ("09:02:30.642Z", "j.doe", "0xC0000064"), ("09:05:40.195Z", "Administrator", "0xC000006A"),
            ("09:05:46.599Z", "s.huseynli", "0xC000006A"), ("09:05:52.027Z", "t.mammadov", "0xC000006A"),
            ("09:05:57.480Z", "svc_backup", "0xC000006A"), ("09:06:02.889Z", "r.aliyev", "0x0"))
    return tuple(ntlm_4776(2207380 + i, _D + t, user=u, workstation="WS-FIN-07", status=st) for i, (t, u, st) in enumerate(rows))


_SECURITY = (
    # 08:04 t.mammadov (WS-IT-02): temporary Domain Admins membership for the patch window (CHG-4417)
    _logon(2207301, "08:04:58.310Z", "t.mammadov", ADMIN_IP, LOGON_DA_ADD, 52110, admin=True),
    special_4672(2207302, _D + "08:04:58.311Z", user="t.mammadov", sid=SID["t.mammadov"], logon_id=LOGON_DA_ADD, domain=DOMAIN),
    group_member(2207303, _D + "08:05:12.904Z", 4728, admin=T_ADD, member="adm.f.guliyev", member_dn=dn("adm.f.guliyev", "Admins"),
                 member_sid=SID["adm.f.guliyev"], group="Domain Admins", group_sid=SID["Domain Admins"]),
    # 08:12 new employee n.qasimova (CHG-4420): create, set password, enable, add to Finance-Users
    user_4720(2207304, _D + "08:12:40.118Z", admin=T_ADD, user="n.qasimova", sid=SID["n.qasimova"], display="Nigar Qasimova",
              upn="n.qasimova@cdslab.example"),
    user_simple(2207305, _D + "08:12:40.540Z", 4724, admin=T_ADD, user="n.qasimova", sid=SID["n.qasimova"]),
    user_4738(2207306, _D + "08:12:40.541Z", admin=T_ADD, user="n.qasimova", sid=SID["n.qasimova"],
              changed={"PasswordLastSet": "11/18/2026 12:12:40 PM"}),
    user_simple(2207307, _D + "08:12:41.002Z", 4722, admin=T_ADD, user="n.qasimova", sid=SID["n.qasimova"]),
    user_4738(2207308, _D + "08:12:41.003Z", admin=T_ADD, user="n.qasimova", sid=SID["n.qasimova"],
              changed={"OldUacValue": "0x15", "NewUacValue": "0x10", "UserAccountControl": "%%2048 %%2050"}),
    group_member(2207309, _D + "08:13:30.276Z", 4728, admin=T_ADD, member="n.qasimova", member_dn=dn("Nigar Qasimova", "Finance"),
                 member_sid=SID["n.qasimova"], group="Finance-Users", group_sid=SID["Finance-Users"]),
    # 08:20 leaver e.rzayev (HR-0912): disable, remove from Finance-Users
    user_simple(2207310, _D + "08:20:05.731Z", 4725, admin=T_ADD, user="e.rzayev", sid=SID["e.rzayev"]),
    user_4738(2207311, _D + "08:20:05.732Z", admin=T_ADD, user="e.rzayev", sid=SID["e.rzayev"],
              changed={"OldUacValue": "0x10", "NewUacValue": "0x11", "UserAccountControl": "%%2080"}),
    group_member(2207312, _D + "08:20:31.019Z", 4729, admin=T_ADD, member="e.rzayev", member_dn=dn("Elvin Rzayev", "Finance"),
                 member_sid=SID["e.rzayev"], group="Finance-Users", group_sid=SID["Finance-Users"]),
    logoff_4634(2207313, _D + "08:22:47.660Z", user="t.mammadov", sid=SID["t.mammadov"], logon_id=LOGON_DA_ADD, logon_type=3),
    # NTLM validations passed on by SRV-FS-01
    ntlm_4776(2207314, _D + "08:30:05.104Z", user="svc_backup", workstation="LNX-BKP-01"),
    ntlm_4776(2207315, _D + "08:40:02.366Z", user="t.mammadov", workstation="WS-IT-02", status="0xC000006A"),
    # 08:46 s.huseynli changes their own password (expiry reminder)
    _logon(2207316, "08:46:17.402Z", "s.huseynli", "10.20.30.74", LOGON_PWD, 53022),
    user_simple(2207317, _D + "08:46:17.950Z", 4723, admin=S_PWD, user="s.huseynli", sid=SID["s.huseynli"]),
    user_4738(2207318, _D + "08:46:17.951Z", admin=S_PWD, user="s.huseynli", sid=SID["s.huseynli"],
              changed={"PasswordLastSet": "11/18/2026 12:46:17 PM"}),
    logoff_4634(2207319, _D + "08:46:18.210Z", user="s.huseynli", sid=SID["s.huseynli"], logon_id=LOGON_PWD, logon_type=3),
    # 08:47 end of the patch window: membership removed
    _logon(2207320, "08:47:05.118Z", "t.mammadov", ADMIN_IP, LOGON_DA_REMOVE, 52388, admin=True),
    special_4672(2207321, _D + "08:47:05.119Z", user="t.mammadov", sid=SID["t.mammadov"], logon_id=LOGON_DA_REMOVE, domain=DOMAIN),
    group_member(2207322, _D + "08:47:19.552Z", 4729, admin=T_REMOVE, member="adm.f.guliyev", member_dn=dn("adm.f.guliyev", "Admins"),
                 member_sid=SID["adm.f.guliyev"], group="Domain Admins", group_sid=SID["Domain Admins"]),
    logoff_4634(2207323, _D + "08:48:02.004Z", user="t.mammadov", sid=SID["t.mammadov"], logon_id=LOGON_DA_REMOVE, logon_type=3),
) + _spray_ntlm() + _brute() + (
    # 09:20 helpdesk (f.guliyev, WS-IT-03) unlocks both accounts after phone calls
    _logon(2207440, "09:20:40.771Z", "f.guliyev", HELPDESK_IP, LOGON_UNLOCK, 54480),
    user_simple(2207441, _D + "09:21:02.338Z", 4767, admin=F_UNLOCK, user="t.mammadov", sid=SID["t.mammadov"]),
    user_simple(2207442, _D + "09:21:30.905Z", 4767, admin=F_UNLOCK, user="s.huseynli", sid=SID["s.huseynli"]),
    logoff_4634(2207443, _D + "09:22:11.480Z", user="f.guliyev", sid=SID["f.guliyev"], logon_id=LOGON_UNLOCK, logon_type=3),
)

_SYSTEM = (
    service_state(91410, _D + "08:00:02.118Z", "Windows Update", "running"),
    service_state(91411, _D + "08:15:40.882Z", "Windows Update", "stopped"),
)

DC_01 = EventSet(
    computer=FQDN, utc_offset=240, tz_name="(UTC+04:00) Baku",
    logs=(
        WinLog("Application", "Windows Logs", "Administrative", LOGS_DIR + r"\Application.evtx", 20480, 4120, "overwrite",
               oldest="2026-10-02T09:12:40Z", records=12044),
        WinLog("Security", "Windows Logs", "Administrative", LOGS_DIR + r"\Security.evtx", 4194304, 1870240, "overwrite",
               oldest="2026-11-09T21:40:03Z", records=2207443),
        WinLog("System", "Windows Logs", "Administrative", LOGS_DIR + r"\System.evtx", 20480, 9930, "overwrite",
               oldest="2026-08-30T02:00:11Z", records=91411),
        WinLog("Directory Service", "Applications and Services Logs", "Administrative", LOGS_DIR + r"\Directory Service.evtx",
               1052672, 18300, "overwrite", oldest="2026-06-14T08:00:00Z", records=40211),
        WinLog("ForwardedEvents", "Windows Logs", "Operational", LOGS_DIR + r"\ForwardedEvents.evtx", 20480, 68, "overwrite"),
    ),
    events=tuple(sorted(_SECURITY + _SYSTEM, key=lambda e: e.time)),
    note="DC-01 (domain controller, PDC emulator), 18.11.2026, 08:00–09:23 UTC. Simulyator Security log-dan yalnız hesab "
         "idarəsi və istifadəçi autentifikasiyası hadisələrini göstərir: kompüter hesablarının (HOST$) girişləri çıxarılıb. "
         "Kerberos uğurlu hadisələri (4768/4769) bu DC-də audit olunmur, yalnız uğursuzluqlar.",
)

"""SRV-FS-01 (CDS Lab Corp file server), 18 November 2026: the authentication slice used by module W2.

Normal activity (backup service, mapped drives, an admin's RDP session with one mistyped password) and the password
spraying from the compromised WS-FIN-07 (10.20.30.47) that ends with a successful network logon as r.aliyev.
Synthetic only: SIDs, logon IDs and ports are invented.
"""
from __future__ import annotations

from app.training.tracks.items import EventSet, WinEvent, WinLog
from app.training.tracks.windows.hostdata import (
    DOMAIN, LOGS_DIR, LSM_OPERATIONAL, SCM, failed_4625, lsm, logoff_4634, logoff_4647, logon_4624, service_state,
    session_47xx, share_5140, special_4672,
)

HOST = "SRV-FS-01"
FQDN = "SRV-FS-01.cdslab.example"
_SID = "S-1-5-21-3623811015-3361044348-30300820-"
SID = {"r.aliyev": _SID + "1108", "s.huseynli": _SID + "1109", "t.mammadov": _SID + "1104", "a.karimova": _SID + "1107",
       "svc_backup": _SID + "1120", "Administrator": _SID + "500"}
ATTACKER_IP = "10.20.30.47"          # WS-FIN-07
ALIYEV_LOGON = "0x6B2E7F1"
MAMMADOV_LOGON = "0x5A31C02"
SYSTEM_PROC = r"C:\Windows\System32\svchost.exe"
_D = "2026-11-18T"


def _net_ok(rid, t, user, ip, ws, logon_id, port, auth="Kerberos"):
    return logon_4624(rid, _D + t, user=user, domain=DOMAIN, sid=SID[user], logon_id=logon_id, logon_type=3, process="-",
                      ip=ip, port=str(port), auth=auth, host=HOST, workstation=ws if auth == "NTLM" else "-")


def _spray(rid, t, user, port, status="0xC000006D", sub="0xC000006A"):
    return failed_4625(rid, _D + t, user=user, logon_type=3, status=status, sub=sub, ip=ATTACKER_IP, port=str(port),
                       host=HOST, workstation="WS-FIN-07", auth="NTLM")


_SECURITY = (
    _net_ok(884201, "08:30:05.118Z", "svc_backup", "10.20.40.30", "LNX-BKP-01", "0x5A0F311", 44012, auth="NTLM"),
    logoff_4634(884202, _D + "08:34:40.002Z", user="svc_backup", sid=SID["svc_backup"], logon_id="0x5A0F311", logon_type=3),
    _net_ok(884203, "08:35:10.640Z", "s.huseynli", "10.20.30.74", "-", "0x5A14B20", 51344),
    _net_ok(884204, "08:36:20.215Z", "r.aliyev", "10.20.30.43", "-", "0x5A1702E", 50871),
    _net_ok(884205, "08:39:00.903Z", "a.karimova", "10.20.30.47", "-", "0x5A1A9D4", 49902),
    failed_4625(884206, _D + "08:40:02.377Z", user="t.mammadov", logon_type=3, ip="10.20.30.62", port="0", host=HOST,
                workstation="WS-IT-02", auth="NTLM"),
    logon_4624(884207, _D + "08:40:12.884Z", user="t.mammadov", domain=DOMAIN, sid=SID["t.mammadov"], logon_id=MAMMADOV_LOGON,
               logon_type=10, process=r"C:\Windows\System32\svchost.exe", ip="10.20.30.62", port="0", host=HOST,
               workstation=HOST, elevated="%%1842", proc_id=0x4F8),
    special_4672(884208, _D + "08:40:12.885Z", user="t.mammadov", sid=SID["t.mammadov"], logon_id=MAMMADOV_LOGON,
                 domain=DOMAIN),
    logoff_4634(884209, _D + "08:48:00.431Z", user="r.aliyev", sid=SID["r.aliyev"], logon_id="0x5A1702E", logon_type=3),
    logoff_4634(884210, _D + "08:50:12.660Z", user="s.huseynli", sid=SID["s.huseynli"], logon_id="0x5A14B20", logon_type=3),
    session_47xx(884211, _D + "08:52:30.120Z", 4779, user="t.mammadov", sid=SID["t.mammadov"], logon_id=MAMMADOV_LOGON,
                 session="RDP-Tcp#3", client="WS-IT-02", client_ip="10.20.30.62"),
    session_47xx(884212, _D + "08:58:05.512Z", 4778, user="t.mammadov", sid=SID["t.mammadov"], logon_id=MAMMADOV_LOGON,
                 session="RDP-Tcp#4", client="WS-IT-02", client_ip="10.20.30.62"),
    # password spraying from WS-FIN-07: round 1, one password for every account
    _spray(884213, "09:02:10.031Z", "Administrator", 50210),
    _spray(884214, "09:02:13.448Z", "r.aliyev", 50211),
    _spray(884215, "09:02:16.902Z", "s.huseynli", 50212),
    _spray(884216, "09:02:20.317Z", "t.mammadov", 50213),
    _spray(884217, "09:02:23.774Z", "svc_backup", 50214),
    _spray(884218, "09:02:27.190Z", "helpdesk", 50215, status="0xC000006E", sub="0xC0000072"),
    _spray(884219, "09:02:30.655Z", "j.doe", 50216, sub="0xC0000064"),
    # round 2, a second password, about three minutes later
    _spray(884220, "09:05:40.208Z", "Administrator", 50288),
    _spray(884221, "09:05:46.611Z", "s.huseynli", 50289),
    _spray(884222, "09:05:52.040Z", "t.mammadov", 50290),
    _spray(884223, "09:05:57.493Z", "svc_backup", 50291),
    _net_ok(884224, "09:06:02.902Z", "r.aliyev", ATTACKER_IP, "WS-FIN-07", ALIYEV_LOGON, 50292, auth="NTLM"),
    share_5140(884225, _D + "09:06:03.118Z", user="r.aliyev", sid=SID["r.aliyev"], logon_id=ALIYEV_LOGON, ip=ATTACKER_IP,
               port="50292", share="\\\\*\\IPC$", path=""),
    share_5140(884226, _D + "09:06:30.740Z", user="r.aliyev", sid=SID["r.aliyev"], logon_id=ALIYEV_LOGON, ip=ATTACKER_IP,
               port="50292", share="\\\\*\\Finance", path=r"D:\Shares\Finance"),
    logoff_4634(884227, _D + "09:09:15.366Z", user="r.aliyev", sid=SID["r.aliyev"], logon_id=ALIYEV_LOGON, logon_type=3),
    logoff_4647(884228, _D + "09:10:40.004Z", user="t.mammadov", sid=SID["t.mammadov"], logon_id=MAMMADOV_LOGON),
    logoff_4634(884229, _D + "09:10:41.250Z", user="t.mammadov", sid=SID["t.mammadov"], logon_id=MAMMADOV_LOGON, logon_type=10),
)

_LSM_EVENTS = (
    lsm(5310, _D + "08:40:13.402Z", 21, user="t.mammadov", session=3, source="10.20.30.62"),
    lsm(5311, _D + "08:40:14.950Z", 22, user="t.mammadov", session=3, source="10.20.30.62"),
    lsm(5312, _D + "08:52:30.133Z", 24, user="t.mammadov", session=3, source="10.20.30.62"),
    lsm(5313, _D + "08:58:05.530Z", 25, user="t.mammadov", session=3, source="10.20.30.62"),
    lsm(5314, _D + "09:10:41.300Z", 23, user="t.mammadov", session=3, source="LOCAL"),
)

_SYSTEM: tuple[WinEvent, ...] = (
    service_state(61022, _D + "08:30:01.553Z", "Windows Modules Installer", "running"),
    service_state(61023, _D + "08:40:13.020Z", "Remote Desktop Services UserMode Port Redirector", "running"),
    WinEvent(61024, _D + "08:45:31.118Z", "System", SCM, 7036, 4, "None",
             "The Windows Modules Installer service entered the stopped state.",
             (("param1", "Windows Modules Installer"), ("param2", "stopped")), "Classic", pid=812, tid=900),
)

SRV_FS_01 = EventSet(
    computer=FQDN, utc_offset=240, tz_name="(UTC+04:00) Baku",
    logs=(
        WinLog("Application", "Windows Logs", "Administrative", LOGS_DIR + r"\Application.evtx", 20480, 3110, "overwrite",
               oldest="2026-10-11T03:02:10Z", records=9320),
        WinLog("Security", "Windows Logs", "Administrative", LOGS_DIR + r"\Security.evtx", 131072, 54210, "overwrite",
               oldest="2026-11-04T06:55:18Z", records=412880),
        WinLog("System", "Windows Logs", "Administrative", LOGS_DIR + r"\System.evtx", 20480, 7740, "overwrite",
               oldest="2026-08-22T11:40:00Z", records=61024),
        WinLog("ForwardedEvents", "Windows Logs", "Operational", LOGS_DIR + r"\ForwardedEvents.evtx", 20480, 68, "overwrite"),
        WinLog(LSM_OPERATIONAL, "Applications and Services Logs", "Operational",
               LOGS_DIR + r"\Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx", 1028, 1028, "overwrite",
               oldest="2026-10-29T07:12:44Z", records=1660),
    ),
    events=tuple(sorted(_SECURITY + _LSM_EVENTS + _SYSTEM, key=lambda e: e.time)),
    note="SRV-FS-01 (fayl serveri), 18.11.2026, 08:30–09:11 UTC aralığı. Log fayllarında daha çox hadisə var; simulyator "
         "yalnız bu aralığı göstərir.",
)

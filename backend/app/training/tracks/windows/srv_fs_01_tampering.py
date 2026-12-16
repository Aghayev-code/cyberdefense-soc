"""SRV-FS-01, 18 November 2026, as the IR team found it at 10:35 UTC: the log tampering slice used by module W9.

svc_backup is a local administrator on the file server (W6). At 10:21:55 the implant on WS-FIN-07 opens a second
PowerShell remoting session as svc_backup (wsmprovhost.exe, PID 4980) and cleans up after the theft:

* 10:21:58 turns off Defender real-time protection (Set-MpPreference; Defender 5007 and 5001);
* 10:22:31 deletes the staged archive D:\\Backup\\fin_q4.zip;
* 10:24:09 clears the "Windows PowerShell" log (System 104) and the Security log (1102, which becomes record 1 of the
  new log: everything older is gone from this host);
* 10:24:39 turns off auditing of Process Creation and Other Object Access Events with auditpol (4719 twice; the second
  auditpol already runs without a 4688, its 4689 is still written because Process Termination stays on).

The attacker does not clear Microsoft-Windows-PowerShell/Operational: Script Block and Module Logging (CHG-4421) kept
every command, including W6's archive step at 10:07. The SIEM received the cleared events before 10:24 (module SOC).
Synthetic only.
"""
from __future__ import annotations

from app.training.tracks.items import EventSet, WinLog
from app.training.tracks.windows.hostdata import (
    DEFENDER_OPERATIONAL, DOMAIN, LOGS_DIR, PS_OPERATIONAL, WINDOWS_POWERSHELL, audit_log_cleared_1102, audit_policy_4719,
    defender, engine_state, log_cleared_104, logoff_4634, logon_4624, module_4103, process_4688, process_4689,
    script_block, service_state, share_5140)
from app.training.tracks.windows.srv_fs_01 import FQDN, HOST, SID, SRV_FS_01

_D = "2026-11-18T"
BACKUP = f"{DOMAIN}\\svc_backup"
BACKUP_SID = SID["svc_backup"]
LOGON = "0x7C21A40"
REMOTE_HOST = r"C:\Windows\system32\wsmprovhost.exe -Embedding"
WSMPROVHOST = r"C:\Windows\System32\wsmprovhost.exe"
WEVTUTIL = r"C:\Windows\System32\wevtutil.exe"
AUDITPOL = r"C:\Windows\System32\auditpol.exe"
ARCHIVE = r"D:\Backup\fin_q4.zip"
PID, W6_PID = 4980, 4116
ADMIN = dict(user="svc_backup", sid=BACKUP_SID, logon_id=LOGON)
ELEVATED = dict(elevation="%%1937", label="S-1-16-12288")

INNER = ("Get-ChildItem -Path 'D:\\Shares\\Finance' -Recurse -Include *.xlsx, *.pdf |\n"
         f"    Compress-Archive -DestinationPath '{ARCHIVE}' -CompressionLevel Optimal")
DEFENDER_OFF = "Set-MpPreference -DisableRealtimeMonitoring $true"
DELETE = f"Remove-Item -Path '{ARCHIVE}' -Force"
CLEAR = "wevtutil cl 'Windows PowerShell'\nwevtutil cl Security"
AUDIT_OFF = ('auditpol /set /subcategory:"Process Creation" /success:disable /failure:disable\n'
             'auditpol /set /subcategory:"Other Object Access Events" /success:disable /failure:disable')
AUDIT_CMD = f'"{AUDITPOL}" /set /subcategory:"Process Creation" /success:disable /failure:disable'


def _ps(rid, t, text, pid=PID):
    return script_block(rid, _D + t, text, level=5, user=BACKUP, sid=BACKUP_SID, pid=pid)


def _mod(rid, t, command, bindings, seq, pid=PID):
    return module_4103(rid, _D + t, command=command, bindings=bindings, host_app=REMOTE_HOST, seq=seq, user=BACKUP,
                       sid=BACKUP_SID, pid=pid, host="ServerRemoteHost", connected_user=BACKUP)


# PowerShell/Operational: never cleared
_OPERATIONAL = (
    _ps(15201, "10:07:07.122Z", INNER, pid=W6_PID),
    _mod(15202, "10:07:07.140Z", "Get-ChildItem",
         (("Path", "D:\\Shares\\Finance"), ("Recurse", "True"), ("Include", "*.xlsx, *.pdf")), 3, pid=W6_PID),
    _mod(15203, "10:07:07.161Z", "Compress-Archive", (("DestinationPath", ARCHIVE), ("CompressionLevel", "Optimal")), 4,
         pid=W6_PID),
    _ps(15204, "10:21:58.310Z", DEFENDER_OFF),
    _mod(15205, "10:21:58.402Z", "Set-MpPreference", (("DisableRealtimeMonitoring", "True"),), 3),
    _ps(15206, "10:22:31.050Z", DELETE),
    _mod(15207, "10:22:31.081Z", "Remove-Item", (("Path", ARCHIVE), ("Force", "True")), 5),
    _ps(15208, "10:24:09.502Z", CLEAR),
    _ps(15209, "10:24:39.540Z", AUDIT_OFF),
)

# Security: cleared at 10:24:10, the new log starts with 1102 as record 1
_SECURITY = (
    audit_log_cleared_1102(1, _D + "10:24:10.244Z", **ADMIN),
    process_4689(2, _D + "10:24:10.301Z", image=WEVTUTIL, pid=5044, **ADMIN),
    process_4688(3, _D + "10:24:39.611Z", image=AUDITPOL, pid=5060, parent=WSMPROVHOST, ppid=PID, command_line=AUDIT_CMD,
                 **ADMIN, **ELEVATED),
    audit_policy_4719(4, _D + "10:24:39.680Z", category="Detailed Tracking", subcategory="Process Creation",
                      changes=("Success removed", "Failure removed"), host=HOST),
    process_4689(5, _D + "10:24:39.702Z", image=AUDITPOL, pid=5060, **ADMIN),
    audit_policy_4719(6, _D + "10:24:40.120Z", category="Object Access", subcategory="Other Object Access Events",
                      changes=("Success removed", "Failure removed"), host=HOST),
    process_4689(7, _D + "10:24:40.181Z", image=AUDITPOL, pid=5072, **ADMIN),
    logoff_4634(8, _D + "10:26:01.560Z", user="svc_backup", sid=BACKUP_SID, logon_id=LOGON, logon_type=3),
    logon_4624(9, _D + "10:30:44.208Z", user="s.huseynli", domain=DOMAIN, sid=SID["s.huseynli"], logon_id="0x7C3E901",
               logon_type=3, process="-", ip="10.20.30.74", port="51702", auth="Kerberos", host=HOST),
    share_5140(10, _D + "10:30:44.391Z", user="s.huseynli", sid=SID["s.huseynli"], logon_id="0x7C3E901", ip="10.20.30.74",
               port="51702", share="\\\\*\\HR", path=r"D:\Shares\HR"),
    logoff_4634(11, _D + "10:34:02.770Z", user="s.huseynli", sid=SID["s.huseynli"], logon_id="0x7C3E901", logon_type=3),
)

# System: never cleared; the W2 slice plus the 104
_SYSTEM = tuple(e for e in SRV_FS_01.events if e.channel == "System") + (
    service_state(61031, _D + "10:05:12.420Z", "Windows Modules Installer", "running"),
    log_cleared_104(61032, _D + "10:24:09.718Z", channel=WINDOWS_POWERSHELL, user="svc_backup", sid=BACKUP_SID),
    service_state(61033, _D + "10:28:40.020Z", "Windows Modules Installer", "stopped"),
)

# Windows PowerShell: cleared at 10:24:09; only the end of the remoting session is left
_CLASSIC = (engine_state(1, _D + "10:26:01.520Z", 403, host_app=REMOTE_HOST, pid=PID, host="ServerRemoteHost"),)

_RTP = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring"
_DEFENDER = (
    defender(8810, _D + "09:58:12.330Z", 2000, 4,
             "Microsoft Defender Antivirus security intelligence version updated.\n \tCurrent security intelligence Version: "
             "1.421.512.0\n \tPrevious security intelligence Version: 1.421.488.0\n \tSecurity intelligence Type: AntiVirus",
             (("Current Signature Version", "1.421.512.0"), ("Previous Signature Version", "1.421.488.0"))),
    defender(8811, _D + "10:21:59.402Z", 5007, 4,
             "Microsoft Defender Antivirus Configuration has changed. If this is an unexpected event you should review the "
             f"settings as this may be the result of malware.\n \tOld value: {_RTP} = 0x0\n \tNew value: {_RTP} = 0x1",
             (("Old Value", f"{_RTP} = 0x0"), ("New Value", f"{_RTP} = 0x1"))),
    defender(8812, _D + "10:21:59.410Z", 5001, 3,
             "Real-time Protection scanning for malware and other potentially unwanted software was disabled.", ()),
)

_LOGS = (
    WinLog("Application", "Windows Logs", "Administrative", LOGS_DIR + r"\Application.evtx", 20480, 3110, "overwrite",
           oldest="2026-10-11T03:02:10Z", records=9331),
    WinLog("Security", "Windows Logs", "Administrative", LOGS_DIR + r"\Security.evtx", 131072, 68, "overwrite",
           oldest="2026-11-18T10:24:10Z", records=len(_SECURITY)),
    WinLog("System", "Windows Logs", "Administrative", LOGS_DIR + r"\System.evtx", 20480, 7740, "overwrite",
           oldest="2026-08-22T11:40:00Z", records=61033),
    WinLog(WINDOWS_POWERSHELL, "Applications and Services Logs", "Administrative", LOGS_DIR + r"\Windows PowerShell.evtx",
           15360, 68, "overwrite", oldest="2026-11-18T10:26:01Z", records=1),
    WinLog(PS_OPERATIONAL, "Applications and Services Logs", "Operational",
           LOGS_DIR + r"\Microsoft-Windows-PowerShell%4Operational.evtx", 15360, 3204, "overwrite",
           oldest="2026-10-30T22:10:05Z", records=15209),
    WinLog(DEFENDER_OPERATIONAL, "Applications and Services Logs", "Operational",
           LOGS_DIR + r"\Microsoft-Windows-Windows Defender%4Operational.evtx", 16384, 1092, "overwrite",
           oldest="2026-09-30T04:00:12Z", records=8812),
)

SRV_FS_01_TAMPERING = EventSet(
    computer=FQDN, utc_offset=SRV_FS_01.utc_offset, tz_name=SRV_FS_01.tz_name, logs=_LOGS,
    events=tuple(sorted(_OPERATIONAL + _SECURITY + _SYSTEM + _CLASSIC + _DEFENDER, key=lambda e: e.time)),
    note="SRV-FS-01, 18.11.2026, IR komandasının 10:35 UTC-də gördüyü vəziyyət. Security və Windows PowerShell logları "
         "10:24-də təmizlənib; System, PowerShell/Operational və Defender/Operational toxunulmayıb.",
)

__all__ = ["SRV_FS_01_TAMPERING", "ARCHIVE", "LOGON", "PID"]

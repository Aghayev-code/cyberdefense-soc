"""WS-FIN-07, 18 November 2026, 08:30–10:40 UTC: the whole host as the capstone (W10) sees it.

The capstone merges every WS-FIN-07 slice of W1 and W5–W8 (the same events, record IDs and times) with what the earlier
modules did not show, so that the host can be investigated from the first phishing click to the containment:

* 10:06–10:15 the Security 4688/4689 rows of the implant's processes that W6 and W7 saw in PowerShell and Sysmon logs
  (numbered with W8's slice in ws_fin_07_persistence);
* the beacons after W7's window, every 60 s from 10:16 until the host is isolated at 10:38;
* 10:19:05 the implant tries to clear the Security log here (wevtutil cl Security): a.karimova is not an administrator,
  wevtutil exits with 0x5 and the log is intact;
* 10:21:52 it starts a hidden PowerShell that reads commands from its standard input (-Command -) and opens a PowerShell
  remoting session to SRV-FS-01 as svc_backup. The commands it sends there (W9: Defender off, archive deleted, logs
  cleared, auditing off) are recorded on this side by Script Block and Module Logging, even though SRV-FS-01 lost them.
Synthetic only: the .example hosts do not exist.
"""
from __future__ import annotations

from dataclasses import replace

from app.training.labdata import cds_corp as corp
from app.training.tracks.items import EventSet
from app.training.tracks.windows.hostdata import (
    CONHOST, FQDN, PS_OPERATIONAL, SYSMON_OPERATIONAL, WINDOWS_POWERSHELL, WINRM_OPERATIONAL, WS_FIN_07, engine_state,
    module_4103, process_4688, process_4689, ps_console, script_block, sysmon_dns, sysmon_network, sysmon_process,
    sysmon_terminate, winrm_session)
from app.training.tracks.windows.ws_fin_07_persistence import GAP_SECURITY, WS_FIN_07_PERSISTENCE
from app.training.tracks.windows.ws_fin_07_powershell import WS_FIN_07_POWERSHELL
from app.training.tracks.windows.ws_fin_07_process import IMPLANT_PID, WS_FIN_07_PROCESS
from app.training.tracks.windows.ws_fin_07_sysmon import WS_FIN_07_SYSMON

_D = "2026-11-18T"
UPD = corp.PAYLOAD["path"]
UPD_CMD = f'"{UPD}" '
SYS32 = "C:\\Windows\\System32\\"
CMD = SYS32 + "cmd.exe"
WEVTUTIL = SYS32 + "wevtutil.exe"
POWERSHELL = SYS32 + "WindowsPowerShell\\v1.0\\powershell.exe"
CONHOST_CMD = r"\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1"
FS = "SRV-FS-01.cdslab.example"
FS_IP = corp.host("SRV-FS-01").ip
ISOLATED = "10:38"

CLEAR_PID, CLEAR_CONHOST, WEVT_PID = 8600, 8608, 8616
CLEAR_CMD = "C:\\Windows\\system32\\cmd.exe /c wevtutil cl Security"
WEVT_CMD = "wevtutil  cl Security"
SHELL_PID, SHELL_CONHOST = 8640, 8648
SHELL_CMD = "powershell.exe -NoP -NonI -W Hidden -Command -"

SESSION = ("$pw = ConvertTo-SecureString 'Backup@2019' -AsPlainText -Force\n"
           "$cred = New-Object System.Management.Automation.PSCredential('CDSLAB\\svc_backup', $pw)\n"
           f"$s = New-PSSession -ComputerName {FS} -Credential $cred")
AUDIT_OFF = ('auditpol /set /subcategory:"Process Creation" /success:disable /failure:disable\n'
             '    auditpol /set /subcategory:"Other Object Access Events" /success:disable /failure:disable')
# (time of the 4104, remote script block); the 4103 follows 30 ms later
REMOTE = (
    ("10:21:58.150", "Set-MpPreference -DisableRealtimeMonitoring $true"),
    ("10:22:30.900", "Remove-Item -Path 'D:\\Backup\\fin_q4.zip' -Force"),
    ("10:24:09.300", "wevtutil cl 'Windows PowerShell'\n    wevtutil cl Security"),
    ("10:24:39.380", AUDIT_OFF),
)


def _t(hms: str) -> str:
    return f"{_D}{hms}Z"


def _union(*sets: EventSet) -> dict[tuple[str, int], object]:
    out: dict[tuple[str, int], object] = {}
    for s in sets:
        for e in s.events:
            out[(e.channel, e.rid)] = e
    return out


_BASE = _union(WS_FIN_07, WS_FIN_07_PROCESS, WS_FIN_07_POWERSHELL, WS_FIN_07_SYSMON, WS_FIN_07_PERSISTENCE)


def _next(channel: str) -> int:
    return max(rid for ch, rid in _BASE if ch == channel) + 1


# ---------------------------------------------------------------- Security

def _security():
    rows = (
        ("4688", "10:19:05.102", dict(image=CMD, pid=CLEAR_PID, parent=UPD, ppid=IMPLANT_PID, command_line=CLEAR_CMD)),
        ("4688", "10:19:05.111", dict(image=CONHOST, pid=CLEAR_CONHOST, parent=CMD, ppid=CLEAR_PID, command_line=CONHOST_CMD)),
        ("4688", "10:19:05.140", dict(image=WEVTUTIL, pid=WEVT_PID, parent=CMD, ppid=CLEAR_PID, command_line=WEVT_CMD)),
        ("4689", "10:19:05.231", dict(image=WEVTUTIL, pid=WEVT_PID, status="0x5")),
        ("4689", "10:19:05.250", dict(image=CMD, pid=CLEAR_PID, status="0x5")),
        ("4688", "10:21:52.290", dict(image=POWERSHELL, pid=SHELL_PID, parent=UPD, ppid=IMPLANT_PID, command_line=SHELL_CMD)),
        ("4688", "10:21:52.299", dict(image=CONHOST, pid=SHELL_CONHOST, parent=POWERSHELL, ppid=SHELL_PID,
                                      command_line=CONHOST_CMD)),
        ("4689", "10:26:02.110", dict(image=POWERSHELL, pid=SHELL_PID)),
    )
    first = _next("Security")
    return tuple(process_4688(first + i, _t(t), **kw) if k == "4688" else process_4689(first + i, _t(t), **kw)
                 for i, (k, t, kw) in enumerate(rows))


# ---------------------------------------------------------------- PowerShell (both logs) and WinRM

def _powershell():
    rid = _next(PS_OPERATIONAL)
    out = [ps_console(rid, _t("10:21:52.700"), 40961, pid=SHELL_PID),
           ps_console(rid + 1, _t("10:21:52.900"), 40962, pid=SHELL_PID),
           script_block(rid + 2, _t("10:21:54.812"), SESSION, level=5, pid=SHELL_PID),
           module_4103(rid + 3, _t("10:21:54.850"), command="New-PSSession",
                       bindings=(("ComputerName", FS), ("Credential", "System.Management.Automation.PSCredential")),
                       host_app=SHELL_CMD, seq=12, pid=SHELL_PID)]
    rid += 4
    for i, (t, text) in enumerate(REMOTE):
        block = "Invoke-Command -Session $s -ScriptBlock {\n    " + text + "\n}"
        out.append(script_block(rid, _t(t), block, level=3, pid=SHELL_PID))
        out.append(module_4103(rid + 1, _t(t[:-3] + f"{int(t[-3:]) + 30:03d}"), command="Invoke-Command",
                               bindings=(("Session", "[PSSession]WinRM1"), ("ScriptBlock", "\n    " + text + "\n")),
                               host_app=SHELL_CMD, seq=14 + 2 * i, pid=SHELL_PID))
        rid += 2
    out.append(script_block(rid, _t("10:26:01.350"), "Remove-PSSession -Session $s", level=3, pid=SHELL_PID))
    out.append(module_4103(rid + 1, _t("10:26:01.380"), command="Remove-PSSession",
                           bindings=(("Session", "[PSSession]WinRM1"),), host_app=SHELL_CMD, seq=22, pid=SHELL_PID))
    classic = _next(WINDOWS_POWERSHELL)
    out += [engine_state(classic, _t("10:21:52.610"), 400, host_app=SHELL_CMD, pid=SHELL_PID),
            engine_state(classic + 1, _t("10:26:02.020"), 403, host_app=SHELL_CMD, pid=SHELL_PID),
            winrm_session(_next(WINRM_OPERATIONAL), _t("10:21:54.870"), target=FS, pid=SHELL_PID)]
    return tuple(out)


# ---------------------------------------------------------------- Sysmon

_WIN = dict(desc="Windows Command Processor", original="Cmd.Exe", version_text="10.0.22621.3672 (WinBuild.160101.0800)")
_PS = dict(desc="Windows PowerShell", original="PowerShell.EXE", version_text="10.0.22621.3880 (WinBuild.160101.0800)")
_WEVT = dict(desc="Eventing Command Line Utility", original="wevtutil.exe", version_text="10.0.22621.1 (WinBuild.160101.0800)")


def _beacon(i: int, minute: int):
    t = f"10:{minute:02d}:00.{(173 + 41 * i) % 300 + 100:03d}"
    return t, lambda rid, ts: sysmon_network(rid, ts, image=UPD, pid=IMPLANT_PID, proto="tcp", src_port=50230 + i,
                                             dst_ip=corp.C2_IP, dst_port=443)


def _sysmon():
    rows = [_beacon(i, m) for i, m in enumerate(range(17, 39))]
    rows += [
        ("10:19:05.102", lambda rid, ts: sysmon_process(rid, ts, image=CMD, pid=CLEAR_PID, cmd=CLEAR_CMD, parent=UPD,
                                                         ppid=IMPLANT_PID, parent_cmd=UPD_CMD, **_WIN)),
        ("10:19:05.140", lambda rid, ts: sysmon_process(rid, ts, image=WEVTUTIL, pid=WEVT_PID, cmd=WEVT_CMD, parent=CMD,
                                                         ppid=CLEAR_PID, parent_cmd=CLEAR_CMD, **_WEVT)),
        ("10:19:05.231", lambda rid, ts: sysmon_terminate(rid, ts, image=WEVTUTIL, pid=WEVT_PID)),
        ("10:19:05.250", lambda rid, ts: sysmon_terminate(rid, ts, image=CMD, pid=CLEAR_PID)),
        ("10:21:52.290", lambda rid, ts: sysmon_process(rid, ts, image=POWERSHELL, pid=SHELL_PID, cmd=SHELL_CMD, parent=UPD,
                                                         ppid=IMPLANT_PID, parent_cmd=UPD_CMD, **_PS)),
        ("10:21:54.861", lambda rid, ts: sysmon_dns(rid, ts, image=POWERSHELL, pid=SHELL_PID, query=FS, result=FS_IP)),
        ("10:21:54.880", lambda rid, ts: sysmon_network(rid, ts, image=POWERSHELL, pid=SHELL_PID, proto="tcp",
                                                         src_port=50241, dst_ip=FS_IP, dst_port=5985, dst_host=FS)),
        ("10:26:02.110", lambda rid, ts: sysmon_terminate(rid, ts, image=POWERSHELL, pid=SHELL_PID)),
    ]
    rows.sort(key=lambda r: r[0])
    first = _next(SYSMON_OPERATIONAL)
    # the 10:16:00 beacon falls between W7's last record and W8's 10:16:05 file event
    gap_rid = max(e.rid for e in WS_FIN_07_SYSMON.events) + 1
    beacon_1016 = sysmon_network(gap_rid, _t("10:16:00.211"), image=UPD, pid=IMPLANT_PID, proto="tcp", src_port=50229,
                                 dst_ip=corp.C2_IP, dst_port=443)
    return (beacon_1016, *(make(first + i, _t(t)) for i, (t, make) in enumerate(rows)))


_NEW = GAP_SECURITY + _security() + _powershell() + _sysmon()


def _logs():
    by_name: dict[str, object] = {}
    for s in (WS_FIN_07, WS_FIN_07_PROCESS, WS_FIN_07_POWERSHELL, WS_FIN_07_SYSMON, WS_FIN_07_PERSISTENCE):
        for g in s.logs:
            if g.name not in by_name or g.records > by_name[g.name].records:
                by_name[g.name] = g
    extra = {}
    for e in _NEW:
        extra[e.channel] = extra.get(e.channel, 0) + 1
    order = [g.name for g in WS_FIN_07_POWERSHELL.logs]
    return tuple(replace(by_name[n], records=by_name[n].records + extra.get(n, 0)) for n in order)


WS_FIN_07_CAPSTONE = EventSet(
    computer=FQDN, utc_offset=WS_FIN_07.utc_offset, tz_name=WS_FIN_07.tz_name, logs=_logs(),
    events=tuple(sorted(list(_BASE.values()) + list(_NEW), key=lambda e: e.time)),
    note=f"WS-FIN-07, 18.11.2026, 08:30–10:40 UTC: bütün loglar. Host {ISOLATED} UTC-də EDR ilə şəbəkədən təcrid olunub; "
         "IR komandası logları 10:40-da toplayıb.",
)

__all__ = ["WS_FIN_07_CAPSTONE", "SHELL_PID", "SHELL_CMD", "CLEAR_CMD", "ISOLATED"]

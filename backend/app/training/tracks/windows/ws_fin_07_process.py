"""WS-FIN-07, 18 November 2026, 09:00–10:06 UTC: the process creation slice used by module W5.

W1 found that 4688 on this workstation had no command line. On the SOC's recommendation IT turned on "Include command
line in process creation events" domain-wide (CHG-4421, GPO applied on WS-FIN-07 at 08:59 UTC), so from here every 4688
carries the full command line. The slice shows Process Creation (4688) and Process Termination (4689) only.

The implant upd_sync.exe (PID 5212, started at 08:54:58 in W1) runs in a.karimova's session with a Medium integrity
token, i.e. without administrator rights. It starts cmd.exe for each discovery command — whoami, net user / net group
/ net accounts against the domain, nltest, setspn — each just before the matching step that W2–W4 saw on the servers
(spraying, Kerberos brute force, Kerberoasting), and at 10:04 maps the backup share with svc_backup's cracked password,
which the command line exposes. The spraying and the ticket requests themselves run inside the implant and create no
process. Around it a.karimova works as usual (Excel, printing, Notepad, a Control Panel applet through rundll32) and
SYSTEM runs the configuration manager inventory script, a Defender signature update and Windows Update. Synthetic only.
"""
from __future__ import annotations

from app.training.tracks.items import EventSet
from app.training.tracks.windows.hostdata import (
    CHROME, CONHOST, EXPLORER, FQDN, LOGON_KARIMOVA, POWERSHELL, SID_KARIMOVA, SID_SYSTEM, WS_FIN_07, process_4688,
    process_4689)
from app.training.labdata import cds_corp as corp

_D = "2026-11-18T"
UPD = corp.PAYLOAD["path"]
IMPLANT_PID = 5212
SYS32 = "C:\\Windows\\System32\\"
CMD = SYS32 + "cmd.exe"
NET = SYS32 + "net.exe"
NET1 = SYS32 + "net1.exe"
WHOAMI = SYS32 + "whoami.exe"
NLTEST = SYS32 + "nltest.exe"
SETSPN = SYS32 + "setspn.exe"
EXCEL = r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE"
SPLWOW = r"C:\Windows\splwow64.exe"
NOTEPAD = SYS32 + "notepad.exe"
RUNDLL32 = SYS32 + "rundll32.exe"
CCMEXEC = r"C:\Windows\CCM\CcmExec.exe"
SVCHOST = SYS32 + "svchost.exe"
MPCMDRUN = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MpCmdRun.exe"
WUAUCLT = SYS32 + "wuauclt.exe"
CONHOST_CMD = r"\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1"
BACKUP_SHARE = r"\\SRV-FS-01.cdslab.example\Backup$"
CCM_SCRIPT = r"C:\Windows\CCM\SystemTemp\HardwareInventory.ps1"
SYSTEM = {"user": "WS-FIN-07$", "sid": SID_SYSTEM, "logon_id": "0x3E7", "elevation": "%%1936", "label": "S-1-16-16384"}

# (command, child image, child command line, net1 command line or "") — what the implant ran, in order
DISCOVERY = (
    ("09:01:40.112", 6604, "whoami /all", WHOAMI, "whoami  /all", ""),
    ("09:01:52.530", 6700, "net user /domain", NET, "net  user /domain", "C:\\Windows\\system32\\net1  user /domain"),
    ("09:01:58.904", 6760, 'net group "Domain Admins" /domain', NET, 'net  group "Domain Admins" /domain',
     'C:\\Windows\\system32\\net1  group "Domain Admins" /domain'),
    ("09:02:04.377", 6812, "nltest /dclist:cdslab.example", NLTEST, "nltest  /dclist:cdslab.example", ""),
    ("09:11:48.640", 7104, "net accounts /domain", NET, "net  accounts /domain", "C:\\Windows\\system32\\net1  accounts /domain"),
    ("09:35:40.215", 7520, "setspn -T cdslab.example -Q */*", SETSPN, "setspn  -T cdslab.example -Q */*", ""),
    ("10:04:11.830", 8104, f"net use {BACKUP_SHARE} /user:CDSLAB\\svc_backup Backup@2019", NET,
     f"net  use {BACKUP_SHARE} /user:CDSLAB\\svc_backup Backup@2019", ""),
    ("10:05:02.118", 8160, f"dir {BACKUP_SHARE}", "", "", ""),
)


def _t(base: str, ms: int) -> str:
    """base 'HH:MM:SS.mmm' plus ms milliseconds, as a full UTC timestamp."""
    h, m, rest = base.split(":")
    total = (int(h) * 3600 + int(m) * 60) * 1000 + round(float(rest) * 1000) + ms
    s, ms_ = divmod(total, 1000)
    return f"{_D}{s // 3600:02d}:{s // 60 % 60:02d}:{s % 60:02d}.{ms_:03d}Z"


def _implant_events():
    out = []
    for t, pid, command, child, child_cmd, net1_cmd in DISCOVERY:
        out.append(("4688", _t(t, 0), dict(image=CMD, pid=pid, parent=UPD, ppid=IMPLANT_PID,
                                           command_line=f"C:\\Windows\\system32\\cmd.exe /c {command}")))
        out.append(("4688", _t(t, 9), dict(image=CONHOST, pid=pid + 8, parent=CMD, ppid=pid, command_line=CONHOST_CMD)))
        end = 160
        if child:
            out.append(("4688", _t(t, 41), dict(image=child, pid=pid + 16, parent=CMD, ppid=pid, command_line=child_cmd)))
            if net1_cmd:
                out.append(("4688", _t(t, 58), dict(image=NET1, pid=pid + 24, parent=NET, ppid=pid + 16, command_line=net1_cmd)))
            end = 2400 if "setspn" in child_cmd or "/domain" in child_cmd or "use" in child_cmd else 420
        out.append(("4689", _t(t, end), dict(image=CMD, pid=pid)))
    return out


_USER_AND_SYSTEM = (
    ("4688", _D + "09:03:10.220Z", dict(image=EXCEL, pid=6120, parent=EXPLORER, ppid=3896,
                                        command_line=f'"{EXCEL}" "\\\\SRV-FS-01.cdslab.example\\Finance\\Budget_2026.xlsx"')),
    ("4688", _D + "09:08:22.031Z", dict(image=POWERSHELL, pid=7412, parent=CCMEXEC, ppid=2840, **SYSTEM,
                                        command_line=f'"{POWERSHELL}" -NoLogo -NonInteractive -NoProfile '
                                                     f'-ExecutionPolicy Bypass -File "{CCM_SCRIPT}"')),
    ("4688", _D + "09:08:22.044Z", dict(image=CONHOST, pid=7420, parent=POWERSHELL, ppid=7412, **SYSTEM,
                                        command_line=CONHOST_CMD)),
    ("4689", _D + "09:08:31.502Z", dict(image=POWERSHELL, pid=7412, user="WS-FIN-07$", sid=SID_SYSTEM, logon_id="0x3E7")),
    ("4688", _D + "09:21:40.774Z", dict(image=RUNDLL32, pid=7212, parent=EXPLORER, ppid=3896,
                                        command_line=f'"{RUNDLL32.replace("System32", "system32")}" shell32.dll,'
                                                     f'Control_RunDLL "C:\\Windows\\System32\\main.cpl"')),
    ("4689", _D + "09:22:05.118Z", dict(image=RUNDLL32, pid=7212)),
    ("4688", _D + "09:27:15.902Z", dict(image=SPLWOW, pid=7344, parent=EXCEL, ppid=6120, command_line=f"{SPLWOW} 12288")),
    ("4688", _D + "09:30:02.461Z", dict(image=MPCMDRUN, pid=7612, parent=SVCHOST, ppid=1288, **SYSTEM,
                                        command_line=f'"{MPCMDRUN}" SignaturesUpdateService -ScheduleJob -UnmanagedUpdate')),
    ("4689", _D + "09:30:19.840Z", dict(image=MPCMDRUN, pid=7612, user="WS-FIN-07$", sid=SID_SYSTEM, logon_id="0x3E7")),
    ("4688", _D + "09:44:05.317Z", dict(image=NOTEPAD, pid=7804, parent=EXPLORER, ppid=3896,
                                        command_line='"C:\\Windows\\system32\\NOTEPAD.EXE" '
                                                     'C:\\Users\\a.karimova\\Documents\\qeydler.txt')),
    ("4688", _D + "09:52:30.066Z", dict(image=CHROME, pid=7952, parent=CHROME, ppid=9120,
                                        command_line=f'"{CHROME}" --type=renderer --lang=az --renderer-client-id=14 '
                                                     '--field-trial-handle=1960,i,7710453')),
    ("4688", _D + "10:00:00.512Z", dict(image=WUAUCLT, pid=8040, parent=SVCHOST, ppid=1124, **SYSTEM,
                                        command_line=f'"{WUAUCLT}" /RunHandlerComServer')),
)

_FIRST_RID = 52310


def _build():
    rows = sorted(_USER_AND_SYSTEM + tuple(_implant_events()), key=lambda r: r[1])
    events = []
    for i, (kind, t, kw) in enumerate(rows):
        if kind == "4688":
            events.append(process_4688(_FIRST_RID + i, t, **kw))
        else:
            events.append(process_4689(_FIRST_RID + i, t, **kw))
    return tuple(events)


_EVENTS = _build()

WS_FIN_07_PROCESS = EventSet(
    computer=FQDN, utc_offset=WS_FIN_07.utc_offset, tz_name=WS_FIN_07.tz_name, logs=WS_FIN_07.logs, events=_EVENTS,
    note="WS-FIN-07, 18.11.2026, 09:00–10:06 UTC. Simulyator yalnız Process Creation (4688) və Process Termination "
         "(4689) hadisələrini göstərir. 08:59-dan \"Include command line in process creation events\" aktivdir (CHG-4421).",
)

__all__ = ["WS_FIN_07_PROCESS", "IMPLANT_PID", "DISCOVERY", "BACKUP_SHARE", "SID_KARIMOVA", "LOGON_KARIMOVA"]

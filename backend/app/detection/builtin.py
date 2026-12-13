"""Native CYBERDEFENSE detection rules, written in the platform's Sigma-inspired format.

Thresholds are tuned against the lab baseline (see app/ingestion/generator.py) so normal
background noise - a mistyped password, scattered internet scanning - does not alert.
"""
from dataclasses import dataclass

AUTHOR = "CYBERDEFENSE SOC Detection Engineering"


@dataclass(frozen=True)
class NativeRule:
    rule_id: str
    confidence: str  # low / medium / high: how reliably a match indicates the behaviour
    yaml: str


NATIVE_RULES: tuple[NativeRule, ...] = (
    NativeRule("CDS-DR-001", "medium", f"""
title: Multiple Failed Login Attempts
id: 4c0b9e52-6f1d-4b8e-9a51-0d6f2b7c1a01
status: stable
description: Five or more failed Windows logons for the same account within 10 minutes. Can indicate password guessing against a single account.
author: {AUTHOR}
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  timeframe: 10m
  condition: selection | count() by TargetUserName >= 5
falsepositives:
  - A user who recently changed their password and still has the old one saved on a device
  - Mapped drives or mobile mail clients retrying stale credentials
level: medium
tags:
  - attack.credential_access
  - attack.t1110
  - attack.t1110.001
"""),
    NativeRule("CDS-DR-002", "medium", f"""
title: Potential Password Spraying Pattern
id: 4c0b9e52-6f1d-4b8e-9a51-0d6f2b7c1a02
status: stable
description: Failed Windows logons for five or more different accounts from one source address within 15 minutes.
author: {AUTHOR}
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  timeframe: 15m
  condition: selection | count(TargetUserName) by IpAddress >= 5
falsepositives:
  - Shared terminal servers or kiosks where many users mistype passwords
  - Misconfigured applications authenticating with several service accounts
level: high
tags:
  - attack.credential_access
  - attack.t1110.003
"""),
    NativeRule("CDS-DR-003", "medium", f"""
title: Suspicious PowerShell Activity
id: 4c0b9e52-6f1d-4b8e-9a51-0d6f2b7c1a03
status: stable
description: PowerShell started with parameters commonly used to hide or obfuscate activity (encoded commands, hidden window, execution policy bypass, download cradles).
author: {AUTHOR}
logsource:
  category: process_creation
  product: windows
detection:
  selection_image:
    Image|endswith:
      - \\powershell.exe
      - \\pwsh.exe
  selection_cli:
    CommandLine|contains:
      - ' -enc'
      - '-EncodedCommand'
      - 'FromBase64String'
      - 'DownloadString'
      - 'IEX'
      - '-w hidden'
      - '-WindowStyle Hidden'
      - 'Bypass'
      - ' -nop'
  timeframe: 30m
  condition: selection_image and selection_cli
falsepositives:
  - Administrator or software-deployment scripts that use -ExecutionPolicy Bypass
  - Management agents that run encoded commands
level: high
tags:
  - attack.execution
  - attack.t1059.001
  - attack.defense_evasion
  - attack.t1027
"""),
    NativeRule("CDS-DR-004", "high", f"""
title: Unusual Privileged Account Activity
id: 4c0b9e52-6f1d-4b8e-9a51-0d6f2b7c1a04
status: stable
description: An account was added to a privileged security group (Administrators, Domain Admins, Enterprise Admins, Schema Admins).
author: {AUTHOR}
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID:
      - 4728
      - 4732
      - 4756
  privileged_group:
    GroupName|contains:
      - Administrators
      - Domain Admins
      - Enterprise Admins
      - Schema Admins
  timeframe: 1h
  condition: selection and privileged_group
falsepositives:
  - Approved administrative changes (check for a change ticket)
  - Onboarding of new IT staff
level: high
tags:
  - attack.persistence
  - attack.privilege_escalation
  - attack.t1098
  - attack.t1078
"""),
    NativeRule("CDS-DR-005", "medium", f"""
title: Suspicious Outbound Network Connection
id: 4c0b9e52-6f1d-4b8e-9a51-0d6f2b7c1a05
status: stable
description: An internal host repeatedly connected to the same external address on a non-standard port (five or more connections within one hour).
author: {AUTHOR}
logsource:
  category: network_connection
detection:
  selection:
    source_ip|cidr: 10.0.0.0/8
  filter_internal:
    destination_ip|cidr:
      - 10.0.0.0/8
      - 172.16.0.0/12
      - 192.168.0.0/16
  filter_common_ports:
    destination_port:
      - 80
      - 443
      - 53
      - 123
      - 25
      - 587
      - 993
  timeframe: 1h
  condition: selection and not filter_internal and not filter_common_ports | count() by source_ip, destination_ip >= 5
falsepositives:
  - Business applications that use non-standard ports (remote support tools, vendor VPN clients)
level: medium
tags:
  - attack.command_and_control
  - attack.t1071
  - attack.t1571
"""),
    NativeRule("CDS-DR-006", "medium", f"""
title: Multiple Account Lockouts
id: 4c0b9e52-6f1d-4b8e-9a51-0d6f2b7c1a06
status: stable
description: Three or more account lockouts within 30 minutes across the domain.
author: {AUTHOR}
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4740
  timeframe: 30m
  condition: selection | count() >= 3
falsepositives:
  - A service or scheduled task still using an old password repeatedly locks its account
  - Users returning from leave with expired passwords
level: medium
tags:
  - attack.credential_access
  - attack.t1110
  - attack.impact
  - attack.t1531
"""),
    NativeRule("CDS-DR-007", "medium", f"""
title: Unusual Web Server Requests
id: 4c0b9e52-6f1d-4b8e-9a51-0d6f2b7c1a07
status: stable
description: Ten or more requests from one source within 10 minutes containing path traversal, injection or system-file probes.
author: {AUTHOR}
logsource:
  category: webserver
detection:
  selection_probe:
    url|contains:
      - '../'
      - '..%2f'
      - 'union select'
      - 'union%20select'
      - '<script'
      - '%3cscript'
      - '/etc/passwd'
      - 'cmd.exe'
      - 'xp_cmdshell'
      - "'%20or%20'1'='1"
  timeframe: 10m
  condition: selection_probe | count() by source_ip >= 10
falsepositives:
  - Authorized vulnerability scans (check the scan schedule and source)
level: medium
tags:
  - attack.initial_access
  - attack.t1190
  - attack.reconnaissance
  - attack.t1595
"""),
    NativeRule("CDS-DR-008", "medium", f"""
title: Unusual Data Transfer Volume
id: 4c0b9e52-6f1d-4b8e-9a51-0d6f2b7c1a08
status: stable
description: An internal host sent more than 200 MB to external destinations within one hour.
author: {AUTHOR}
logsource:
  category: network_connection
detection:
  selection:
    source_ip|cidr: 10.0.0.0/8
  filter_internal:
    destination_ip|cidr:
      - 10.0.0.0/8
      - 172.16.0.0/12
      - 192.168.0.0/16
  timeframe: 1h
  condition: selection and not filter_internal | sum(bytes_out) by source_ip >= 200000000
falsepositives:
  - Off-site backups and approved cloud synchronisation
  - Large uploads to sanctioned file-sharing services
level: high
tags:
  - attack.exfiltration
  - attack.t1041
  - attack.t1048
"""),
    NativeRule("CDS-DR-009", "high", f"""
title: Windows Security Audit Log Cleared
id: 4c0b9e52-6f1d-4b8e-9a51-0d6f2b7c1a09
status: stable
description: The Windows Security event log was cleared (Event ID 1102).
author: {AUTHOR}
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 1102
  timeframe: 1h
  condition: selection
falsepositives:
  - Rare, documented maintenance on a test system
level: high
tags:
  - attack.defense_evasion
  - attack.t1070.001
"""),
    NativeRule("CDS-DR-010", "medium", f"""
title: SSH Brute Force Against Linux Host
id: 4c0b9e52-6f1d-4b8e-9a51-0d6f2b7c1a10
status: stable
description: Ten or more failed SSH logons from one source within 10 minutes.
author: {AUTHOR}
logsource:
  product: linux
  service: sshd
detection:
  selection:
    action: ssh_login
    status: failure
  timeframe: 10m
  condition: selection | count() by source_ip >= 10
falsepositives:
  - Automation using an expired key or password
level: medium
tags:
  - attack.credential_access
  - attack.t1110
"""),
    NativeRule("CDS-DR-011", "medium", f"""
title: Executable Started From User Downloads Folder
id: 4c0b9e52-6f1d-4b8e-9a51-0d6f2b7c1a11
status: stable
description: A program was started directly from a user's Downloads folder. Downloaded executables should be checked against threat intelligence and the software allowlist.
author: {AUTHOR}
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    EventID: 4688
    Image|contains|all:
      - '\\Users\\'
      - '\\Downloads\\'
    Image|endswith: '.exe'
  timeframe: 30m
  condition: selection
falsepositives:
  - Approved software installers downloaded by users through a service-desk request
level: medium
tags:
  - attack.execution
  - attack.t1204.002
"""),
    NativeRule("CDS-DR-012", "medium", f"""
title: User Account Created by a Non-Administrator
id: 4c0b9e52-6f1d-4b8e-9a51-0d6f2b7c1a12
status: stable
description: A new domain user account was created (Event ID 4720) by an account that is not one of the IT administrators who normally manage accounts.
author: {AUTHOR}
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4720
  filter_admins:
    extra.SubjectUserName:
      - it.admin
      - r.aliyev
  timeframe: 1h
  condition: selection and not filter_admins
falsepositives:
  - Help-desk staff with delegated rights creating accounts for an approved onboarding request
  - Identity-management automation running under its own service account
level: medium
tags:
  - attack.persistence
  - attack.t1136
  - attack.t1078
"""),
)

"""Asset and identity inventory of the fictional organization.

This is the CMDB / directory a real SOC would query for context. It is derived from the same
constants the lab traffic generator uses, so every host and account that appears in generated or
simulated logs has an inventory record. All data is fictional.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.ingestion.generator import ADMINS, LINUX_HOSTS, SERVERS, SERVICE_ACCOUNTS, USERS, WORKSTATIONS

CRITICALITY = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class AssetDef:
    hostname: str
    ip_address: str | None
    asset_type: str
    os: str
    criticality: str
    business_function: str
    owner: str
    location: str
    network_zone: str
    notes: str = ""


@dataclass(frozen=True)
class IdentityDef:
    username: str
    display_name: str
    department: str
    title: str
    account_type: str  # user | admin | service
    privileged: bool
    primary_host: str | None
    manager: str | None
    notes: str = ""


_NAMES = {
    "a.mammadova": ("Aynur Mammadova", "Finance", "Accountant"),
    "r.aliyev": ("Rashad Aliyev", "IT Operations", "Systems Administrator"),
    "j.smith": ("John Smith", "Sales", "Account Manager"),
    "e.huseynova": ("Elnara Huseynova", "Human Resources", "HR Specialist"),
    "m.garcia": ("Maria Garcia", "Marketing", "Marketing Lead"),
    "l.chen": ("Li Chen", "Engineering", "Software Engineer"),
    "t.ivanova": ("Tatiana Ivanova", "Finance", "Financial Analyst"),
    "o.karimov": ("Orkhan Karimov", "Engineering", "DevOps Engineer"),
    "s.patel": ("Sanjay Patel", "Engineering", "QA Engineer"),
    "n.quliyeva": ("Nigar Quliyeva", "Legal", "Legal Counsel"),
    "d.brown": ("David Brown", "Sales", "Sales Director"),
    "k.nowak": ("Katarzyna Nowak", "Customer Support", "Support Specialist"),
    "f.rahimli": ("Farid Rahimli", "Finance", "Payroll Officer"),
    "p.martin": ("Paul Martin", "Executive Office", "Chief Financial Officer"),
    "z.abbasova": ("Zarifa Abbasova", "Human Resources", "HR Manager"),
    "h.kim": ("Hana Kim", "Engineering", "Data Engineer"),
    "b.ismayilov": ("Babak Ismayilov", "Customer Support", "Support Team Lead"),
    "c.lee": ("Chris Lee", "Marketing", "Designer"),
    "g.rossi": ("Giulia Rossi", "Procurement", "Procurement Officer"),
    "v.hasanov": ("Vugar Hasanov", "Executive Office", "Chief Executive Officer"),
}
_EXEC = {"p.martin", "v.hasanov"}
_SENSITIVE_DEPTS = {"Finance", "Human Resources", "Executive Office", "Legal"}

_SERVER_INFO = {
    "SRV-DC01": ("domain_controller", "Windows Server 2022", "critical", "Active Directory domain controller and DNS for CYBERDEFENSE.local", "IT Operations"),
    "SRV-FILE01": ("file_server", "Windows Server 2022", "high", "Departmental file shares, including HR and Finance exports; source of the nightly offsite backup", "IT Operations"),
    "SRV-SQL01": ("database_server", "Windows Server 2019", "critical", "Microsoft SQL Server hosting the ERP and payroll databases", "IT Operations"),
    "SRV-APP01": ("application_server", "Windows Server 2019", "high", "Internal ERP application tier; connects to SRV-SQL01 with the svc_sql service account", "IT Operations"),
}
_LINUX_INFO = {
    "web-01": ("web_server", "Ubuntu 24.04 LTS (nginx)", "high", "Public company website and customer portal (DMZ, published as 192.0.2.10)", "dmz"),
    "app-01": ("application_server", "Ubuntu 24.04 LTS", "medium", "Internal API services for the customer portal", "server"),
    "bastion-01": ("bastion_host", "Debian 12", "high", "SSH jump host used by administrators to reach Linux servers; exposed to the internet on port 22", "dmz"),
}


def assets() -> list[AssetDef]:
    out: list[AssetDef] = []
    for name, ip in SERVERS.items():
        t, os_, crit, fn, owner = _SERVER_INFO[name]
        out.append(AssetDef(name, ip, t, os_, crit, fn, owner, "Baku HQ data center", "server"))
    for name, ip in LINUX_HOSTS.items():
        t, os_, crit, fn, zone = _LINUX_INFO[name]
        out.append(AssetDef(name, ip, t, os_, crit, fn, "IT Operations", "Baku HQ data center", zone))
    for user, (ws, ip) in WORKSTATIONS.items():
        full, dept, title = _NAMES[user]
        crit = "high" if user in _EXEC or user in ADMINS else "medium" if dept in _SENSITIVE_DEPTS else "low"
        out.append(AssetDef(ws, ip, "workstation", "Windows 11 Enterprise", crit, f"Workstation of {full} ({title}, {dept})", full,
                            "Baku HQ office", "workstation",
                            "Administrator workstation with access to server management tools" if user in ADMINS else ""))
    out.append(AssetDef("FW-EDGE01", "10.20.0.1", "firewall", "Perimeter firewall appliance", "critical",
                        "Internet edge firewall; all internet traffic passes through it", "IT Operations", "Baku HQ data center", "edge"))
    return out


def identities() -> list[IdentityDef]:
    out: list[IdentityDef] = []
    for user in USERS:
        full, dept, title = _NAMES[user]
        admin = user in ADMINS
        out.append(IdentityDef(user, full, dept, title, "admin" if admin else "user", admin, WORKSTATIONS[user][0],
                               None if user in _EXEC else "v.hasanov" if dept == "Executive Office" else None,
                               "Member of Domain Admins; performs scheduled maintenance under change tickets" if admin else
                               "Executive: high-value target for credential theft" if user in _EXEC else ""))
    out.append(IdentityDef("it.admin", "IT Administration (shared)", "IT Operations", "Shared administrative account", "admin", True,
                           None, "r.aliyev", "Shared break-glass administrator account; every use must reference a change ticket"))
    svc_notes = {
        "svc_backup": "Runs the nightly backup jobs on SRV-FILE01 and the offsite copy to the approved backup provider (198.51.100.21)",
        "svc_sql": "Used by the ERP application on SRV-APP01 to connect to SRV-SQL01; password rotation must be coordinated with the application team",
        "svc_monitor": "Monitoring agent account (read-only checks on servers)",
    }
    for svc in SERVICE_ACCOUNTS:
        out.append(IdentityDef(svc, svc, "IT Operations", "Service account", "service", svc != "svc_monitor", None, "r.aliyev", svc_notes[svc]))
    return out

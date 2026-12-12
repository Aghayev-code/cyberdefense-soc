"""Registry of curated synthetic sample datasets shipped with the platform."""
from dataclasses import dataclass
from pathlib import Path

from app.core.enums import LogCategory, LogFormat

SAMPLES_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class SampleDataset:
    key: str
    title: str
    category: LogCategory
    file_format: LogFormat
    filename: str
    description: str
    default_hostname: str | None = None

    @property
    def path(self) -> Path:
        return SAMPLES_DIR / self.filename


SAMPLES: tuple[SampleDataset, ...] = (
    SampleDataset("windows-security", "Windows Security log export", LogCategory.WINDOWS, LogFormat.JSON,
                  "windows_security_sample.json",
                  "Domain controller, file server and workstation Security events (logons, process creation, privileges) "
                  "as a JSON array. Includes three deliberately defective records."),
    SampleDataset("linux-auth", "Linux auth.log", LogCategory.LINUX_AUTH, LogFormat.TEXT, "linux_auth_sample.log",
                  "sshd, sudo and cron activity from web-01, app-01 and the internet-facing bastion host (syslog text). "
                  "Includes two malformed lines."),
    SampleDataset("firewall", "Perimeter firewall traffic log", LogCategory.FIREWALL, LogFormat.CSV, "firewall_sample.csv",
                  "FW-EDGE01 allow/deny decisions exported as CSV. Includes two invalid rows."),
    SampleDataset("network", "Network connection log", LogCategory.NETWORK, LogFormat.CSV, "network_flows_sample.csv",
                  "Zeek-style connection and DNS records from the internal network (CSV). Includes one invalid row."),
    SampleDataset("web", "Web server access log", LogCategory.WEB, LogFormat.TEXT, "web_access_sample.log",
                  "Combined Log Format access log of the employee portal, including crawler traffic. Includes one "
                  "truncated line and one non-HTTP request.", default_hostname="WEB-01"),
    SampleDataset("application", "Application logs", LogCategory.APPLICATION, LogFormat.JSON, "application_sample.jsonl",
                  "JSON Lines logs from auth-service, hr-portal and payments-api. Includes one corrupted line."),
)

SAMPLES_BY_KEY = {s.key: s for s in SAMPLES}

"""Shared SOC domain vocabularies."""
from enum import StrEnum


class LogCategory(StrEnum):
    WINDOWS = "windows"
    LINUX_AUTH = "linux_auth"
    APPLICATION = "application"
    FIREWALL = "firewall"
    NETWORK = "network"
    WEB = "web"


LOG_CATEGORY_LABELS: dict[LogCategory, str] = {
    LogCategory.WINDOWS: "Windows Event Logs",
    LogCategory.LINUX_AUTH: "Linux Authentication Logs",
    LogCategory.APPLICATION: "Application Logs",
    LogCategory.FIREWALL: "Firewall Logs",
    LogCategory.NETWORK: "Network Logs",
    LogCategory.WEB: "Web Server Logs",
}


class LogFormat(StrEnum):
    JSON = "json"
    CSV = "csv"
    TEXT = "text"


class DataOrigin(StrEnum):
    """Where a record came from. Always shown to the analyst."""

    IMPORTED = "imported"  # uploaded by an analyst
    SYNTHETIC = "synthetic"  # curated synthetic sample dataset shipped with the platform
    GENERATED = "generated"  # produced by the platform's lab traffic generator


class Severity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER = {s: i for i, s in enumerate(Severity)}


class EventStatus(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class BatchStatus(StrEnum):
    COMPLETED = "completed"
    COMPLETED_WITH_ERRORS = "completed_with_errors"
    FAILED = "failed"


class AlertStatus(StrEnum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    ESCALATED = "escalated"
    RESOLVED = "resolved"
    CLOSED = "closed"


class InvestigationStatus(StrEnum):
    OPEN = "open"
    SUBMITTED = "submitted"
    CLOSED = "closed"


class IncidentStatus(StrEnum):
    ACTIVE = "active"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"

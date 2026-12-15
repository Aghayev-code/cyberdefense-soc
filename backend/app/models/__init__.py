from app.models.audit import AuditLog
from app.models.context import Asset, Identity, SlaPolicy, ThreatIndicator
from app.models.detection import DetectionRule, DetectionRun, SimulatedActivity
from app.models.logs import Event, IngestionBatch, IngestionError
from app.models.onboarding import OnboardingStepCompletion
from app.models.soc import (
    Alert,
    AlertActivity,
    Case,
    CaseEntry,
    CustodyEntry,
    EvidenceItem,
    Incident,
    IncidentUpdate,
    Investigation,
    Report,
    LearningAttempt,
    ScenarioRun,
    Shift,
    TrackAttempt,
    TrackReport,
    Certificate,
    WrittenAnswer,
    XpEntry,
    alert_events,
)
from app.models.user import User, UserSession
from app.models.workspace import TEAM_WORKSPACE_ID, Workspace, WorkspaceScoped

__all__ = [
    "TEAM_WORKSPACE_ID",
    "Workspace",
    "WorkspaceScoped",
    "TrackAttempt",
    "TrackReport",
    "Certificate",
    "WrittenAnswer",
    "Alert",
    "Case",
    "CaseEntry",
    "IncidentUpdate",
    "Report",
    "LearningAttempt",
    "ScenarioRun",
    "Shift",
    "XpEntry",
    "AlertActivity",
    "Asset",
    "CustodyEntry",
    "EvidenceItem",
    "ThreatIndicator",
    "Identity",
    "SlaPolicy",
    "AuditLog",
    "DetectionRule",
    "DetectionRun",
    "Event",
    "Incident",
    "IngestionBatch",
    "IngestionError",
    "Investigation",
    "OnboardingStepCompletion",
    "SimulatedActivity",
    "User",
    "UserSession",
    "alert_events",
]

# Registers the automatic workspace filter on every ORM session.
import app.db.workspace_scope  # noqa: E402,F401

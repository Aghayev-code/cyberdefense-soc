"""Fictional company identity and the mentor persona (static reference data)."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import User

COMPANY = {
    "name": "CYBERDEFENSE SECURITY",
    "unit": "Security Operations Center",
    "soc_model": "24/7 managed SOC, three 8-hour shifts",
    "environment": "Isolated training lab. All logs and events are synthetic or authorized lab data.",
}

MENTOR_USERNAME = "m.carter"

MENTOR_PROFILE = {
    "username": MENTOR_USERNAME,
    "full_name": "Michael Carter",
    "job_title": "Senior SOC Analyst",
    "email": "michael.carter@cyberdefense.lab",
    "years_experience": 11,
    "specialties": ["Incident Response", "Windows Event Log Analysis", "Detection Engineering"],
    "bio": (
        "Tier 2 analyst and shift lead. Reviews Tier 1 investigations, owns escalation "
        "decisions for the day shift and mentors new analysts."
    ),
}


def get_mentor(db: Session) -> User | None:
    return db.scalar(select(User).where(User.username == MENTOR_USERNAME))

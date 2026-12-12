from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models import User
from app.services import organization

router = APIRouter(tags=["system"])


@router.get("/health")
def health(db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "ok", "environment": settings.app_env}


@router.get("/organization")
def organization_info(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    mentor = organization.get_mentor(db)
    mentor_payload = None
    if mentor is not None:
        p = organization.MENTOR_PROFILE
        mentor_payload = {
            "public_id": mentor.public_id,
            "full_name": mentor.full_name,
            "job_title": mentor.job_title,
            "email": mentor.email,
            "years_experience": p["years_experience"],
            "specialties": p["specialties"],
            "bio": p["bio"],
        }
    return {"company": organization.COMPANY, "mentor": mentor_payload}

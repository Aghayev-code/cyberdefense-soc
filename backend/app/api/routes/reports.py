"""SOC report endpoints (Phase 6)."""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.deps import api_error, require_permission
from app.api.routes.alerts import _user_ref
from app.core.permissions import Permission, has_permission
from app.db.session import get_db
from app.models import Case, Incident, Report, User
from app.schemas.common import StrictModel
from app.services import audit
from app.services import reports as svc

router = APIRouter(tags=["reports"])


def _sees_drafts(user: User) -> bool:
    return has_permission(user.role, Permission.INVESTIGATIONS_REVIEW)


def _get(db: Session, public_id: str, user: User | None = None) -> Report:
    r = db.scalar(select(Report).where(Report.public_id == public_id).execution_options(populate_existing=True))
    # A draft is the author's working copy: other juniors cannot read it (it is reported as missing,
    # so its existence is not confirmed either). Final reports are shared with the SOC team.
    if r is None or (user is not None and r.status == "draft" and r.created_by_id != user.id and not _sees_drafts(user)):
        raise api_error(404, "not_found", "Report not found.")
    return r


def _summary(r: Report) -> dict[str, Any]:
    src = r.case or r.incident
    return {"public_id": r.public_id, "title": r.title, "status": r.status, "quality_score": r.quality_score,
            "created_at": r.created_at, "updated_at": r.updated_at, "finalized_at": r.finalized_at, "author": _user_ref(r.created_by),
            "source": {"kind": "case" if r.case_id else "incident", "public_id": src.public_id if src else None,
                       "title": src.title if src else None}}


def _detail(db: Session, r: Report, user: User) -> dict[str, Any]:
    facts = svc.facts_for(db, r)
    return {**_summary(r), "sections": {k: (r.sections or {}).get(k, "") for k in svc.NARRATIVE},
            "section_meta": [{"key": k, "title": t, "kind": kind, "guidance": svc.GUIDANCE.get(k), "min_length": svc.MIN_LENGTH.get(k)}
                             for k, t, kind in svc.SECTIONS],
            "facts": facts, "quality": svc.quality(r.sections or {}, facts), "pdf_sha256": r.pdf_sha256,
            "can_edit": r.status == "draft" and r.created_by_id == user.id}


@router.get("/reports")
def list_reports(scope: Literal["mine", "all"] = "all", user: User = Depends(require_permission(Permission.ALERTS_READ)),
                 db: Session = Depends(get_db)):
    stmt = select(Report)
    if not _sees_drafts(user):
        stmt = stmt.where(or_(Report.status != "draft", Report.created_by_id == user.id))
    if scope == "mine":
        stmt = stmt.where(Report.created_by_id == user.id)
    return {"items": [_summary(r) for r in db.scalars(stmt.order_by(Report.updated_at.desc()).limit(500))]}


class CreateBody(StrictModel):
    case_id: str | None = Field(None, max_length=32)
    incident_id: str | None = Field(None, max_length=32)
    title: str | None = Field(None, min_length=5, max_length=200)


@router.post("/reports", status_code=201)
def create_report(body: CreateBody, request: Request, user: User = Depends(require_permission(Permission.REPORTS_CREATE)),
                  db: Session = Depends(get_db)):
    case = db.scalar(select(Case).where(Case.public_id == body.case_id)) if body.case_id else None
    incident = db.scalar(select(Incident).where(Incident.public_id == body.incident_id)) if body.incident_id else None
    if (body.case_id and case is None) or (body.incident_id and incident is None):
        raise api_error(404, "not_found", "Case or incident not found.")
    try:
        r = svc.create(db, user, case=case, incident=incident, title=body.title)
    except svc.ReportError as e:
        raise api_error(e.status, e.code, e.message)
    audit.record(db, action="report.create", outcome="success", request=request, actor=user, target_type="report", target_id=r.public_id,
                 details={"case": body.case_id, "incident": body.incident_id})
    db.commit()
    return _detail(db, _get(db, r.public_id), user)


@router.get("/reports/{public_id}")
def get_report(public_id: str, user: User = Depends(require_permission(Permission.ALERTS_READ)), db: Session = Depends(get_db)):
    return _detail(db, _get(db, public_id, user), user)


class UpdateBody(StrictModel):
    title: str | None = Field(None, min_length=5, max_length=200)
    sections: dict[str, str] = Field(default_factory=dict)


@router.patch("/reports/{public_id}")
def update_report(public_id: str, body: UpdateBody, user: User = Depends(require_permission(Permission.REPORTS_CREATE)),
                  db: Session = Depends(get_db)):
    r = _get(db, public_id, user)
    if r.created_by_id != user.id:
        raise api_error(403, "forbidden", "Only the author can edit this report.")
    if any(len(v) > 20_000 for v in body.sections.values()):
        raise api_error(422, "too_long", "A section can hold at most 20,000 characters.")
    try:
        svc.update_sections(r, body.sections, body.title)
    except svc.ReportError as e:
        raise api_error(e.status, e.code, e.message)
    db.commit()
    return _detail(db, _get(db, public_id), user)


@router.post("/reports/{public_id}/finalize")
def finalize_report(public_id: str, request: Request, user: User = Depends(require_permission(Permission.REPORTS_CREATE)),
                    db: Session = Depends(get_db)):
    r = _get(db, public_id, user)
    if r.created_by_id != user.id:
        raise api_error(403, "forbidden", "Only the author can finalize this report.")
    try:
        svc.finalize(db, r, user)
    except svc.ReportError as e:
        raise api_error(e.status, e.code, e.message)
    audit.record(db, action="report.finalize", outcome="success", request=request, actor=user, target_type="report", target_id=public_id,
                 details={"quality": r.quality_score, "sha256": r.pdf_sha256})
    db.commit()
    return _detail(db, _get(db, public_id), user)


@router.get("/reports/{public_id}/pdf")
def report_pdf(public_id: str, request: Request, user: User = Depends(require_permission(Permission.ALERTS_READ)),
               db: Session = Depends(get_db)):
    r = _get(db, public_id, user)
    pdf = svc.render_pdf(r, svc.facts_for(db, r))
    audit.record(db, action="report.export", outcome="success", request=request, actor=user, target_type="report", target_id=public_id,
                 details={"status": r.status})
    db.commit()
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{public_id}{"-draft" if r.status != "final" else ""}.pdf"',
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})



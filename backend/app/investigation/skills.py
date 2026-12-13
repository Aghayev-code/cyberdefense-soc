"""Seven-category skill evaluation of a submitted investigation.

Computed once, at submission, from the analyst's recorded work and the hidden ground truth of the simulated
activity (which events belong to it). Every score is rule-based and explained; nothing here uses AI or semantic
text understanding: text sections are checked only for presence, length and concrete references (IDs, times,
entity names). Nothing from this module is returned before the investigation is submitted.
"""
from __future__ import annotations

import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.investigation import decisions as dec
from app.models import Event, Investigation, SimulatedActivity

CONCLUSION_PARTS: tuple[tuple[str, str, int], ...] = (
    # key, label, minimum characters
    ("alert_summary", "Alert summary", 20),
    ("objective", "Investigation objective", 20),
    ("evidence_summary", "Evidence collected", 30),
    ("timeline_findings", "Timeline findings", 30),
    ("related_events", "Related events", 10),
    ("reasoning", "Analyst reasoning", 80),
    ("next_steps", "Recommended next steps", 20),
)
CATEGORY_LABEL = {
    "evidence_collection": ("Evidence collection", "Sübut toplama"),
    "log_analysis": ("Log analysis", "Log analizi"),
    "correlation": ("Event correlation", "Hadisələrin korrelyasiyası"),
    "timeline": ("Timeline reconstruction", "Zaman xəttinin bərpası"),
    "decision_making": ("Decision making", "Qərar vermə"),
    "classification": ("Incident classification", "İnsidentin təsnifatı"),
    "reasoning": ("Written reasoning", "Yazılı əsaslandırma"),
}
TOPICS_FOR = {
    "evidence_collection": ("evidence-handling",),
    "log_analysis": ("log-analysis", "windows-logs"),
    "correlation": ("siem",),
    "timeline": ("log-analysis", "incident-response"),
    "decision_making": ("alert-triage",),
    "classification": ("false-positives", "alert-triage"),
    "reasoning": ("reporting",),
}
WEAK = 60
_REF = re.compile(r"\b(EVD|EVT)-[0-9A-F]{6,}\b", re.I)
_TIME = re.compile(r"\b([01]?\d|2[0-3]):[0-5]\d\b")


def _c(en: str, az: str) -> dict[str, str]:
    return {"en": en, "az": az}


def compose_justification(parts: dict[str, str], verdict_label: str) -> str:
    """The plain-text justification built from the structured conclusion (kept for reports and the existing rubric)."""
    lines = []
    for key, label, _n in CONCLUSION_PARTS:
        text = (parts.get(key) or "").strip()
        if text:
            lines.append(f"{label}: {text}")
        if key == "reasoning":
            lines.append(f"Classification: {verdict_label}")
    return "\n\n".join(lines)


def conclusion_problems(parts: dict[str, str]) -> list[str]:
    return [f"{label} needs at least {n} characters." for key, label, n in CONCLUSION_PARTS if len((parts.get(key) or "").strip()) < n]


def _cat(score: int | None, en: str, az: str) -> dict[str, Any]:
    return {"score": score, "max": 100, "explanation": _c(en, az)}


def evaluate(db: Session, inv: Investigation, sim: SimulatedActivity | None, *, alert_event_ids: set[int],
             classification_points: int | None, escalation_quality: str, justification_points: int,
             evidence_points: int) -> dict[str, Any]:
    evidence = [e for e in inv.evidence if e.retracted_at is None]
    log_ev = [e for e in evidence if e.evidence_type == "log_event" and e.event_id]
    sim_ids: set[int] = set(db.scalars(select(Event.id).where(Event.simulation_id == sim.id))) if sim else set()
    cats: dict[str, dict[str, Any]] = {}

    # ---- 1. evidence collection: relevant evidence, context, findings backed by evidence
    findings = list(inv.findings or [])
    linked = {f for e in evidence for f in (e.finding_ids or [])}
    supported = [f for f in findings if f["id"] in linked]
    base = round(100 * evidence_points / 30)
    f_part = (100 * len(supported) / len(findings)) if findings else 0
    score = round(0.75 * base + 0.25 * f_part)
    if not findings:
        en, az = ("No findings were recorded, so evidence was not tied to any conclusion.",
                  "Heç bir tapıntı (Finding) yazılmayıb, ona görə sübutlar heç bir nəticəyə bağlanmayıb.")
    else:
        en = f"{len(supported)} of {len(findings)} finding(s) are backed by linked evidence; collection rubric {evidence_points}/30."
        az = f"{len(findings)} tapıntıdan {len(supported)}-i bağlanmış sübutla dəstəklənir; toplama meyarı {evidence_points}/30."
    cats["evidence_collection"] = _cat(score, en, az)

    # ---- 2. log analysis: correctness of the analyst's relevance classes on collected log events
    classified = [e for e in log_ev if e.relevance]
    if not sim:
        cats["log_analysis"] = _cat(None, "Not graded: no answer key for this data.", "Qiymətləndirilmir: bu məlumat üçün cavab açarı yoxdur.")
    elif not classified:
        cats["log_analysis"] = _cat(0, "None of the collected log events was classified (Confirmed/Supporting/Unverified/Irrelevant).",
                                    "Toplanan log hadisələrinin heç biri aktuallığa görə təsnif olunmayıb.")
    else:
        good = 0.0
        for e in classified:
            related = e.event_id in sim_ids
            if e.relevance == "unverified":
                good += 0.5
            elif (e.relevance in ("confirmed", "supporting")) == related:
                good += 1
        acc = good / len(classified)
        coverage = len(classified) / len(log_ev)
        score = round(100 * acc * (0.7 + 0.3 * coverage))
        cats["log_analysis"] = _cat(score, f"Relevance classes were right for {round(100 * acc)}% of the {len(classified)} classified log event(s); "
                                    f"{len(classified)} of {len(log_ev)} were classified.",
                                    f"{len(classified)} təsnif olunmuş log hadisəsinin {round(100 * acc)}%-də aktuallıq sinfi düzgündür; "
                                    f"{len(log_ev)} hadisədən {len(classified)}-i təsnif olunub.")

    # ---- 3. correlation: judgements of correlated events against which events belong to the activity
    judged = inv.correlation_judgements or {}
    if not sim:
        cats["correlation"] = _cat(None, "Not graded: no answer key for this data.", "Qiymətləndirilmir: bu məlumat üçün cavab açarı yoxdur.")
    elif judged:
        rows = dict(db.execute(select(Event.public_id, Event.simulation_id).where(Event.public_id.in_(list(judged)))).all())
        right = sum(1 for pid, j in judged.items() if pid in rows and bool(j.get("meaningful")) == (rows[pid] == sim.id))
        score = round(100 * right / len(judged))
        cats["correlation"] = _cat(score, f"{right} of {len(judged)} correlation judgement(s) matched how the events actually relate to the activity.",
                                   f"{len(judged)} korrelyasiya qərarından {right}-i hadisələrin fəaliyyətlə real əlaqəsinə uyğun gəlir.")
    else:
        beyond = any(e.event_id in sim_ids and e.event_id not in alert_event_ids for e in log_ev)
        cats["correlation"] = _cat(50 if beyond else 0,
                                   "No correlated events were judged; " + ("you did pivot beyond the alert." if beyond else "no evidence from beyond the alert either."),
                                   "Heç bir əlaqəli hadisə qiymətləndirilməyib; " + ("amma alertdən kənara pivot etmisiniz." if beyond else "alertdən kənar sübut da yoxdur."))

    # ---- 4. timeline: coverage of the activity's time span + a timeline section with concrete times/IDs
    concl = inv.conclusion or {}
    tl_text = (concl.get("timeline_findings") or "") if concl else (inv.justification or "")
    concrete = bool(_REF.search(tl_text) or _TIME.search(tl_text))
    if sim and sim_ids:
        times = dict(db.execute(select(Event.id, Event.timestamp).where(Event.id.in_(sim_ids))).all())
        lo, hi = min(times.values()), max(times.values())
        got = [times[e.event_id] for e in log_ev if e.event_id in times]
        span = (hi - lo).total_seconds()
        cov = 1.0 if got and span == 0 else ((max(got) - min(got)).total_seconds() / span if len(got) > 1 and span else 0.0)
        score = round(60 * min(1.0, cov) + (40 if concrete else 0))
        cats["timeline"] = _cat(score, f"Your evidence covers {round(100 * min(1.0, cov))}% of the activity's time span; "
                                + ("the timeline section cites concrete times or IDs." if concrete else "the timeline section has no concrete times or event IDs."),
                                f"Sübutlarınız fəaliyyətin zaman aralığının {round(100 * min(1.0, cov))}%-ni əhatə edir; "
                                + ("zaman xətti bölməsində konkret vaxt və ya ID var." if concrete else "zaman xətti bölməsində konkret vaxt və ya hadisə ID-si yoxdur."))
    else:
        cats["timeline"] = _cat(100 if concrete else 40, "Timeline section " + ("cites concrete times or IDs." if concrete else "has no concrete times or IDs."),
                                "Zaman xətti bölməsi " + ("konkret vaxt və ya ID-yə istinad edir." if concrete else "konkret vaxt və ya ID göstərmir."))

    # ---- 5. decision making
    from app.services.investigations import decision_family
    family = decision_family(db, inv)
    ds = dec.score(family, inv.decisions or {})
    cats["decision_making"] = _cat(ds["percent"], f"{ds['points']}/{ds['max']} points over {ds['total']} decision point(s): {ds['best']} best choice(s), "
                                   f"{ds['poor']} poor, {ds['total'] - ds['answered']} not answered, {ds['hints']} hint(s).",
                                   f"{ds['total']} qərar nöqtəsində {ds['points']}/{ds['max']} bal: {ds['best']} ən yaxşı seçim, {ds['poor']} zəif, "
                                   f"{ds['total'] - ds['answered']} cavabsız, {ds['hints']} ipucu.")

    # ---- 6. classification (with escalation)
    if classification_points is None:
        cats["classification"] = _cat(None, "Not graded: no answer key for this data.", "Qiymətləndirilmir: bu məlumat üçün cavab açarı yoxdur.")
    else:
        pen = {"missed": 30, "unnecessary": 10}.get(escalation_quality, 0)
        score = max(0, round(100 * classification_points / 40) - pen)
        single = len(evidence) <= 1
        if single:
            score = min(score, 60)
        cats["classification"] = _cat(score, f"Classification {classification_points}/40, escalation {escalation_quality}"
                                      + ("; based on a single evidence item, which is not enough to classify." if single else "."),
                                      f"Təsnifat {classification_points}/40, eskalasiya: {escalation_quality}"
                                      + ("; qərar tək sübuta əsaslanır, bu təsnifat üçün kifayət deyil." if single else "."))

    # ---- 7. reasoning: rubric for the justification + completeness of the structured conclusion
    filled = sum(1 for k, _l, n in CONCLUSION_PARTS if len((concl.get(k) or "").strip()) >= n) if concl else 0
    complete = filled / len(CONCLUSION_PARTS)
    score = round(70 * justification_points / 30 + 30 * complete)
    cats["reasoning"] = _cat(score, f"Justification rubric {justification_points}/30; {filled} of {len(CONCLUSION_PARTS)} conclusion sections complete.",
                             f"Əsaslandırma meyarı {justification_points}/30; nəticənin {len(CONCLUSION_PARTS)} bölməsindən {filled}-i tamdır.")

    for k, v in cats.items():
        v["label"] = _c(*CATEGORY_LABEL[k])
    graded = [v["score"] for v in cats.values() if v["score"] is not None]
    overall = round(sum(graded) / len(graded)) if graded else None

    # ---- details: decisions, missed evidence, unnecessary steps, topics
    decisions = []
    for d in family:
        st = (inv.decisions or {}).get(d.id) or {}
        o = next((o for o in d.options if o.id == st.get("choice")), None)
        best = next(o for o in d.options if o.quality == "best")
        decisions.append({"id": d.id, "prompt": d.prompt, "choice": o.text if o else None, "quality": st.get("quality"),
                          "points": st.get("points", 0), "hint_used": bool(st.get("hint_used")), "best_option": best.text})
    collected = {e.event_id for e in log_ev}
    missed = []
    if sim:
        for e in db.scalars(select(Event).where(Event.id.in_(sim_ids - collected)).order_by(Event.timestamp).limit(12)):
            missed.append({"event_id": e.public_id, "timestamp": e.timestamp.isoformat(), "summary": e.message or e.event_type,
                           "in_alert": e.id in alert_event_ids})
    unnecessary = []
    if sim:
        for e in log_ev:
            if e.event_id not in sim_ids:
                unnecessary.append(_c(f"{e.public_id} ({e.source_ref}) is unrelated to the activity" +
                                      (" but was marked important." if e.important else "."),
                                      f"{e.public_id} ({e.source_ref}) fəaliyyətlə əlaqəli deyil" + (", amma vacib kimi işarələnib." if e.important else ".")))
    for d in decisions:
        if d["quality"] == "poor":
            unnecessary.append(_c(f"Decision “{d['prompt']}”: the chosen step was not appropriate at that point.",
                                  f"Qərar “{d['prompt']}”: seçilən addım o mərhələdə uyğun deyildi."))
    from app.training import learning
    topics, seen = [], set()
    for k, v in sorted(cats.items(), key=lambda kv: (kv[1]["score"] if kv[1]["score"] is not None else 101)):
        if v["score"] is None or v["score"] >= WEAK:
            continue
        for t in TOPICS_FOR[k]:
            if t not in seen and t in learning.BY_KEY:
                seen.add(t)
                topics.append({"key": t, "title": learning.BY_KEY[t].title, "because": k})
    return {"categories": cats, "overall": overall, "decisions": decisions, "missed_evidence": missed,
            "unnecessary_steps": unnecessary[:12], "recommended_topics": topics[:4],
            "note": _c("All scores are rule-based and explained above; free text is checked for completeness and concrete references, not interpreted by AI.",
                       "Bütün ballar qaydalara əsaslanır və yuxarıda izah olunub; sərbəst mətn tamlıq və konkret istinadlar üçün yoxlanır, süni intellektlə şərh olunmur.")}

"""Capstone incident report: ten sections, graded on the server by a rubric.

The rubric checks facts and structure, not writing style: it is an automatic check, not a human or AI reviewer, and
the page says so. Each section has a weight (total 100) and returns points plus feedback naming what was missing.
The expected facts come from the module's ReportSpec and are revealed only in the result of a submission, together
with the mentor's model report. IOCs may be written defanged (example[.]com, hxxp://, 10.0.0[.]5).
"""
from __future__ import annotations

import re
from typing import Any

from app.training.tracks.engine import ReportSpec

PASS_MARK = 70
MAX_SECTION_CHARS = 6000

SECTIONS: tuple[tuple[str, str, str], ...] = (
    ("summary", "Incident Summary", "Nə baş verdi, nə vaxt, hansı sistemlər və hansı nəticə — 3–5 cümlə."),
    ("scope", "Investigation Scope", "Hansı host-lar, istifadəçilər, zaman aralığı və data mənbələri araşdırıldı."),
    ("evidence", "Evidence Collected", "Hansı loglar və artefaktlar toplanıb; hər birinin mənbəyi."),
    ("timeline", "Timeline of Events", "Bir sətirdə bir hadisə: vaxt (UTC) — nə baş verdi. Xronoloji ardıcıllıqla."),
    ("iocs", "Indicators of Compromise", "Bir sətirdə bir IOC: tip və dəyər (IP, domen, hash, fayl, hesab...)."),
    ("mitre", "MITRE ATT&CK Mapping", "Texnika ID-si və qısa əsaslandırma, məs. T1059.001 — PowerShell."),
    ("severity", "Severity Assessment", "Critical / High / Medium / Low və niyə."),
    ("findings", "Analyst Findings", "Sübutlara əsaslanan əsas tapıntılar və onların əlaqəsi."),
    ("actions", "Recommended Actions", "Bir sətirdə bir konkret addım: containment, eradication, recovery, monitoring."),
    ("conclusion", "Final Conclusion", "Yekun hökm (true positive / false positive...) və qısa əsaslandırma."),
)
KEYS = tuple(k for k, _, _ in SECTIONS)
WEIGHTS = {"summary": 8, "scope": 6, "evidence": 10, "timeline": 16, "iocs": 16, "mitre": 12, "severity": 8,
           "findings": 8, "actions": 8, "conclusion": 8}
assert sum(WEIGHTS.values()) == 100

_TECH = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)


def normalize(text: str) -> str:
    """Lower-case and re-fang, so that defanged IOCs (example[.]com, hxxp://) match their real form."""
    t = text.lower()
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":"), ("[@]", "@"), ("hxxps", "https"), ("hxxp", "http")):
        t = t.replace(a, b)
    return t


def _has(text: str, tokens: tuple[str, ...]) -> bool:
    return any(normalize(tok) in text for tok in tokens)


def _first_pos(text: str, tokens: tuple[str, ...]) -> int:
    pos = [text.find(normalize(t)) for t in tokens]
    pos = [p for p in pos if p >= 0]
    return min(pos) if pos else -1


def public(spec: ReportSpec | None) -> dict[str, Any] | None:
    """What the form shows before submission: the sections and the pass mark, never the expected facts."""
    if spec is None:
        return None
    return {"sections": [{"key": k, "title": t, "hint": h} for k, t, h in SECTIONS], "pass_mark": PASS_MARK,
            "min_actions": spec.min_actions}


def grade(spec: ReportSpec, sections: dict[str, str]) -> dict[str, Any]:
    text = {k: normalize(sections.get(k) or "") for k in KEYS}
    raw = {k: (sections.get(k) or "").strip() for k in KEYS}
    out: dict[str, dict[str, Any]] = {}

    def put(key: str, ratio: float, notes: list[str]) -> None:
        w = WEIGHTS[key]
        out[key] = {"points": round(max(0.0, min(1.0, ratio)) * w), "max": w, "notes": notes}

    # narrative sections: substance, not just a filled field
    for key, minimum in (("summary", 120), ("scope", 60)):
        n = len(raw[key])
        put(key, 1.0 if n >= minimum else n / minimum,
            [] if n >= minimum else [f"Bu bölmə çox qısadır ({n} simvol); ən azı {minimum} simvol gözlənilir."])

    found = [s for s in spec.sources if _has(text["evidence"], (s,))]
    put("evidence", len(found) / len(spec.sources) if spec.sources else 1.0,
        [f"Bu mənbə qeyd olunmayıb: {s}" for s in spec.sources if s not in found])

    # timeline: coverage of key events plus their order
    hits = [(label, _first_pos(text["timeline"], toks)) for label, toks in spec.timeline]
    seen = [(label, p) for label, p in hits if p >= 0]
    in_order = all(a[1] < b[1] for a, b in zip(seen, seen[1:]))
    notes = [f"Zaman xəttində yoxdur: {label}" for label, p in hits if p < 0]
    if seen and not in_order:
        notes.append("Hadisələrin ardıcıllığı səhvdir: zaman xətti xronoloji olmalıdır.")
    cover = len(seen) / len(hits) if hits else 1.0
    put("timeline", cover * 0.75 + (0.25 if seen and in_order else 0.0), notes)

    # IOCs: coverage minus decoys listed as IOCs
    got = [label for label, forms in spec.iocs if _has(text["iocs"], forms)]
    notes = [f"IOC siyahısında yoxdur: {label}" for label, _ in spec.iocs if label not in got]
    wrong = [(v, why) for v, why in spec.ioc_decoys if normalize(v) in text["iocs"]]
    notes += [f"{v} IOC deyil: {why}" for v, why in wrong]
    put("iocs", (len(got) / len(spec.iocs) if spec.iocs else 1.0) - 0.15 * len(wrong), notes)

    # MITRE: expected techniques, minus ones that do not fit
    listed = {m.upper() for m in _TECH.findall(raw["mitre"])}
    expected = {m.upper() for m in spec.mitre}
    ok = {e for e in expected if e in listed or any(x.startswith(e + ".") or e.startswith(x + ".") for x in listed)}
    bad = sorted(listed & {m.upper() for m in spec.mitre_wrong})
    notes = [f"Bu texnika göstərilməyib: {e}" for e in sorted(expected - ok)] + [f"{b} bu hadisəyə uyğun deyil." for b in bad]
    put("mitre", (len(ok) / len(expected) if expected else 1.0) - 0.25 * len(bad), notes)

    sev_ok = _has(text["severity"], spec.severity)
    put("severity", 1.0 if sev_ok and len(raw["severity"]) >= 40 else 0.5 if sev_ok else 0.0,
        [] if sev_ok and len(raw["severity"]) >= 40 else
        (["Severity düzgündür, amma əsaslandırma çox qısadır."] if sev_ok else [f"Gözlənilən severity: {' / '.join(spec.severity)}"]))

    got_f = [label for label, toks in spec.findings if _has(text["findings"], toks)]
    put("findings", len(got_f) / len(spec.findings) if spec.findings else 1.0,
        [f"Tapıntılarda yoxdur: {label}" for label, _ in spec.findings if label not in got_f])

    actions = [ln for ln in raw["actions"].splitlines() if len(ln.strip(" -•*\t")) >= 12]
    put("actions", len(actions) / spec.min_actions,
        [] if len(actions) >= spec.min_actions else [f"{len(actions)} konkret addım yazılıb; ən azı {spec.min_actions} gözlənilir (bir sətirdə bir addım)."])

    right = _has(text["conclusion"], spec.verdict)
    contra = [p for p in spec.verdict_wrong if normalize(p) in text["conclusion"]]
    put("conclusion", 1.0 if right and not contra else 0.5 if right else 0.0,
        ([] if right else [f"Yekun hökm gözlənilən nəticəni bildirmir ({' / '.join(spec.verdict[:2])})."])
        + [f"Nəticədə ziddiyyət var: \"{p}\"" for p in contra])

    score = sum(v["points"] for v in out.values())
    return {"score": score, "passed": score >= PASS_MARK, "pass_mark": PASS_MARK,
            "sections": [{"key": k, "title": t, **out[k]} for k, t, _ in SECTIONS]}


def revealed(spec: ReportSpec) -> dict[str, Any]:
    """Shown only with a graded submission: the mentor's model report and the decoys explained."""
    titles = {k: t for k, t, _ in SECTIONS}
    return {"model_report": [{"key": k, "title": titles.get(k, k), "text": v} for k, v in spec.model],
            "not_iocs": [{"value": v, "why": why} for v, why in spec.ioc_decoys]}

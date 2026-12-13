"""Sigma-inspired rule definitions: parsing, validation, compilation and rendering."""
from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import yaml

from app.core.enums import LogCategory, Severity
from app.detection.conditions import (
    Aggregation,
    RuleError,
    compile_condition,
    compile_selection,
    format_timeframe,
    parse_timeframe,
    resolve_field,
    split_condition,
)

MAX_YAML_BYTES = 32_000
LEVELS = {"informational": Severity.INFORMATIONAL, "low": Severity.LOW, "medium": Severity.MEDIUM,
          "high": Severity.HIGH, "critical": Severity.CRITICAL}
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
DEFAULT_MATCH_WINDOW = 3600  # how long matches of a non-aggregated rule are grouped into one alert
_TECHNIQUE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


@dataclass
class RuleSpec:
    title: str
    sigma_id: str
    status: str
    description: str
    author: str
    level: str
    logsource: dict[str, str]
    category: str
    implicit: dict[str, Any]                     # conditions implied by the log source (e.g. EventID 4688)
    detection: dict[str, Any]                    # selections only
    condition: str                               # boolean part
    aggregation: Aggregation
    timeframe_seconds: int
    tags: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)

    @property
    def mitre(self) -> list[str]:
        return sorted({m[1].upper() for t in self.tags if (m := _TECHNIQUE.match(t))})


def map_logsource(ls: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Map a Sigma logsource onto one of the platform's log categories (plus implied conditions)."""
    product = str(ls.get("product", "")).lower()
    service = str(ls.get("service", "")).lower()
    category = str(ls.get("category", "")).lower()
    if category == "process_creation" and product in ("windows", ""):
        return LogCategory.WINDOWS.value, {"event_code": "4688"}
    if category == "ps_script" and product in ("windows", ""):
        return LogCategory.WINDOWS.value, {"event_code": "4104"}
    if product == "windows":
        return LogCategory.WINDOWS.value, {}
    if product == "linux" or service in ("auth", "sshd", "sudo"):
        return LogCategory.LINUX_AUTH.value, {}
    if category == "firewall":
        return LogCategory.FIREWALL.value, {}
    if category in ("webserver", "proxy") or product in ("apache", "nginx", "iis"):
        return LogCategory.WEB.value, {}
    if category in ("network_connection", "dns", "network") or product == "zeek":
        return LogCategory.NETWORK.value, {}
    if category == "application" or product:
        return LogCategory.APPLICATION.value, {}
    raise RuleError("logsource must name a product, service or category the platform ingests "
                    "(windows, linux, firewall, webserver, network_connection, application)")


def _as_list(v: Any, name: str) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, list) and all(isinstance(x, (str, int, float)) for x in v):
        return [str(x) for x in v]
    raise RuleError(f"'{name}' must be a string or a list of strings")


def parse_rule(text: str) -> RuleSpec:
    if len(text.encode()) > MAX_YAML_BYTES:
        raise RuleError(f"rule definition exceeds {MAX_YAML_BYTES // 1000} KB")
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        raise RuleError(f"invalid YAML: {str(exc).splitlines()[0]}") from None
    docs = [d for d in docs if d is not None]
    if len(docs) != 1 or not isinstance(docs[0], dict):
        raise RuleError("expected exactly one YAML mapping (rule collections are not supported)")
    return spec_from_dict(docs[0])


def spec_from_dict(d: dict[str, Any]) -> RuleSpec:
    missing = [k for k in ("title", "logsource", "detection", "level") if k not in d]
    if missing:
        raise RuleError(f"missing required field(s): {', '.join(missing)}")
    title = str(d["title"]).strip()
    if not 3 <= len(title) <= 200:
        raise RuleError("title must be 3-200 characters")
    rid = str(d.get("id") or uuid.uuid4())
    try:
        rid = str(uuid.UUID(rid))
    except ValueError:
        raise RuleError("id must be a UUID") from None
    status = str(d.get("status", "experimental")).lower()
    if status not in STATUSES:
        raise RuleError(f"status must be one of {', '.join(sorted(STATUSES))}")
    level = str(d["level"]).lower()
    if level not in LEVELS:
        raise RuleError(f"level must be one of {', '.join(LEVELS)}")
    if not isinstance(d["logsource"], dict):
        raise RuleError("logsource must be a mapping")
    category, implicit = map_logsource(d["logsource"])
    det = d["detection"]
    if not isinstance(det, dict):
        raise RuleError("detection must be a mapping")
    det = dict(det)
    cond = det.pop("condition", None)
    if isinstance(cond, list):
        if len(cond) != 1:
            raise RuleError("only a single condition is supported")
        cond = cond[0]
    if not isinstance(cond, str):
        raise RuleError("detection.condition is required")
    timeframe = det.pop("timeframe", None)
    selections = {str(k): v for k, v in det.items()}
    if not selections:
        raise RuleError("detection needs at least one selection")
    for name, body in selections.items():
        compile_selection(name, body)
    expr, agg = split_condition(cond)
    _, used = compile_condition(expr, list(selections))
    unused = set(selections) - used
    if unused:
        raise RuleError(f"selection(s) not used by the condition: {', '.join(sorted(unused))}")
    if agg is None:
        agg = Aggregation(func="count", field=None, group_by=["hostname"], op=">=", value=1)
        window = parse_timeframe(timeframe) if timeframe else DEFAULT_MATCH_WINDOW
    else:
        if timeframe is None:
            raise RuleError("an aggregation condition needs detection.timeframe (e.g. 10m)")
        window = parse_timeframe(timeframe)
    return RuleSpec(
        title=title, sigma_id=rid, status=status, description=str(d.get("description", "")).strip()[:2000],
        author=str(d.get("author", "")).strip()[:200], level=LEVELS[level].value,
        logsource={k: str(v) for k, v in d["logsource"].items()}, category=category, implicit=implicit,
        detection=selections, condition=expr, aggregation=agg, timeframe_seconds=window,
        tags=_as_list(d.get("tags"), "tags"), falsepositives=_as_list(d.get("falsepositives"), "falsepositives"),
        references=_as_list(d.get("references"), "references"),
    )


@dataclass
class CompiledRule:
    category: str
    matches: Callable[[dict], bool]
    aggregation: Aggregation
    window: int
    fields: list[str]


def compile_rule(*, category: str, implicit: dict, detection: dict, condition: str, aggregation: Aggregation,
                 window: int) -> CompiledRule:
    sels = {name: compile_selection(name, body) for name, body in detection.items()}
    cond, _ = compile_condition(condition, list(sels))
    implicit_tests = [compile_selection("logsource", {k: v}) for k, v in implicit.items()]

    def matches(ev: dict) -> bool:
        if any(not t(ev) for t in implicit_tests):
            return False
        return cond({n: s(ev) for n, s in sels.items()})

    return CompiledRule(category, matches, aggregation, window, [])


def render_yaml(*, title: str, sigma_id: str, status: str, description: str, author: str, logsource: dict,
                detection: dict, condition: str, aggregation: Aggregation, timeframe_seconds: int, tags: list[str],
                falsepositives: list[str], level: str, references: list[str] | None = None) -> str:
    cond = condition
    agg = aggregation
    is_plain_match = agg.func == "count" and agg.field is None and agg.value == 1 and agg.op == ">="
    det: dict[str, Any] = dict(detection)
    if not is_plain_match:
        inner = agg.field or ""
        by = f" by {', '.join(agg.group_by)}" if agg.group_by else ""
        cond = f"{condition} | {agg.func}({inner}){by} {agg.op} {agg.value}"
    det["timeframe"] = format_timeframe(timeframe_seconds)
    det["condition"] = cond
    doc: dict[str, Any] = {"title": title, "id": sigma_id, "status": status, "description": description}
    if references:
        doc["references"] = references
    doc.update({"author": author, "logsource": logsource, "detection": det, "falsepositives": falsepositives or ["Unknown"],
                "level": level, "tags": tags})
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=110)


def normalize_group_by(fields: list[str]) -> list[str]:
    return [resolve_field(f) for f in fields]

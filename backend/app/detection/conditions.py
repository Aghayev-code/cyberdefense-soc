"""Sigma-style selection matching and condition expressions.

Supported (a practical subset of the Sigma specification):

* selections: a mapping (all fields must match) or a list of mappings (any must match)
* values: a scalar or a list (any value matches; with ``|all`` every value must match)
* ``null`` value: the field is absent/empty
* modifiers: contains, startswith, endswith, re, all, cidr, gt, gte, lt, lte
* conditions: and / or / not, parentheses, ``1 of sel*``, ``all of sel*``, ``1 of them``, ``all of them``
* aggregation (legacy Sigma syntax): ``<expr> | count([field]) [by f1, f2] >|>= N`` and ``sum(field)``

String comparison is case-insensitive, as in Sigma.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field as dc_field
from typing import Any

from app.ingestion.fields import _LOOKUP, norm_key

MODIFIERS = {"contains", "startswith", "endswith", "re", "all", "cidr", "gt", "gte", "lt", "lte"}

# Normalized event fields a rule may reference directly.
EVENT_FIELDS = {
    "category", "data_source", "event_type", "event_code", "action", "status", "severity", "source_ip", "source_port",
    "destination_ip", "destination_port", "protocol", "username", "hostname", "process_name", "command_line",
    "http_method", "url", "http_status", "user_agent", "bytes_out", "bytes_in", "message", "origin",
}
# Common Sigma / vendor field names mapped onto the normalized schema (beyond the ingestion aliases).
SIGMA_FIELD_MAP = {
    "eventid": "event_code", "image": "process_name", "newprocessname": "process_name", "commandline": "command_line",
    "processcommandline": "command_line", "computer": "hostname", "computername": "hostname",
    "targetusername": "username", "user": "username", "ipaddress": "source_ip", "sourceip": "source_ip",
    "destinationip": "destination_ip", "destinationport": "destination_port", "dstport": "destination_port",
    "csuriquery": "url", "curi": "url", "csuristem": "url", "curiquery": "url", "scstatus": "http_status",
    "cuseragent": "user_agent", "csmethod": "http_method", "csuseragent": "user_agent",
}


class RuleError(ValueError):
    """A rule definition cannot be compiled."""


def resolve_field(name: str) -> str:
    """Map a rule field name to a normalized column, or ``extra.<Name>`` for source-specific fields."""
    if name.startswith("extra."):
        return name
    key = norm_key(name)
    if name in EVENT_FIELDS:
        return name
    if key in SIGMA_FIELD_MAP:
        return SIGMA_FIELD_MAP[key]
    mapped = _LOOKUP.get(key)
    if mapped in EVENT_FIELDS:
        return mapped
    return f"extra.{name}"


def get_value(event: dict[str, Any], field_name: str) -> Any:
    if field_name.startswith("extra."):
        wanted = norm_key(field_name[6:])
        for k, v in (event.get("extra") or {}).items():
            if norm_key(k) == wanted:
                return v
        return None
    return event.get(field_name)


def _empty(v: Any) -> bool:
    return v is None or (isinstance(v, str) and v.strip() == "")


def _num(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _compile_value_test(mods: list[str], expected: Any) -> Callable[[Any], bool]:
    if expected is None:
        return _empty
    exp = str(expected)
    low = exp.lower()
    if "re" in mods:
        try:
            rx = re.compile(exp, re.IGNORECASE)
        except re.error as exc:
            raise RuleError(f"invalid regular expression {exp!r}: {exc}") from None
        return lambda v: not _empty(v) and rx.search(str(v)) is not None
    if "cidr" in mods:
        try:
            net = ipaddress.ip_network(exp, strict=False)
        except ValueError:
            raise RuleError(f"invalid CIDR {exp!r}") from None

        def in_net(v: Any) -> bool:
            try:
                return ipaddress.ip_address(str(v)) in net
            except ValueError:
                return False
        return in_net
    for op, fn in (("gte", lambda a, b: a >= b), ("gt", lambda a, b: a > b), ("lte", lambda a, b: a <= b), ("lt", lambda a, b: a < b)):
        if op in mods:
            target = _num(expected)
            if target is None:
                raise RuleError(f"modifier |{op} needs a number, got {exp!r}")
            return lambda v, fn=fn, target=target: (n := _num(v)) is not None and fn(n, target)
    if "contains" in mods:
        return lambda v: not _empty(v) and low in str(v).lower()
    if "startswith" in mods:
        return lambda v: not _empty(v) and str(v).lower().startswith(low)
    if "endswith" in mods:
        return lambda v: not _empty(v) and str(v).lower().endswith(low)
    if "*" in exp or "?" in exp:  # Sigma wildcards in plain values
        return lambda v: not _empty(v) and fnmatch.fnmatchcase(str(v).lower(), low)
    return lambda v: not _empty(v) and str(v).lower() == low


def compile_field(key: str, expected: Any) -> tuple[str, Callable[[dict], bool]]:
    parts = key.split("|")
    name, mods = parts[0].strip(), [m.strip().lower() for m in parts[1:]]
    if not name:
        raise RuleError(f"empty field name in {key!r}")
    unknown = [m for m in mods if m not in MODIFIERS]
    if unknown:
        raise RuleError(f"unsupported modifier(s) {', '.join('|' + m for m in unknown)} on field {name!r}")
    column = resolve_field(name)
    values = expected if isinstance(expected, list) else [expected]
    if not values:
        raise RuleError(f"field {name!r} has an empty value list")
    for v in values:
        if isinstance(v, (dict, list)):
            raise RuleError(f"field {name!r} has a nested value; only scalars or lists of scalars are supported")
    tests = [_compile_value_test(mods, v) for v in values]
    combine = all if "all" in mods else any
    return column, lambda ev: combine(t(get_value(ev, column)) for t in tests)


def compile_selection(name: str, body: Any) -> Callable[[dict], bool]:
    if isinstance(body, dict):
        if not body:
            raise RuleError(f"selection {name!r} is empty")
        tests = [compile_field(str(k), v)[1] for k, v in body.items()]
        return lambda ev: all(t(ev) for t in tests)
    if isinstance(body, list) and body and all(isinstance(x, dict) for x in body):
        alts = [compile_selection(name, x) for x in body]
        return lambda ev: any(a(ev) for a in alts)
    raise RuleError(f"selection {name!r} must be a mapping or a list of mappings (keyword lists are not supported)")


def selection_fields(body: Any) -> list[str]:
    out: list[str] = []
    items = body if isinstance(body, list) else [body]
    for item in items:
        if isinstance(item, dict):
            for k in item:
                out.append(resolve_field(str(k).split("|")[0]))
    return out


# ---------------------------------------------------------------- condition expressions

_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z_][A-Za-z0-9_*]*|\d+|\*)")


def _tokenize(text: str) -> list[str]:
    tokens, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise RuleError(f"unexpected text in condition at: {text[pos:pos + 20]!r}")
        tokens.append(m.group(1))
        pos = m.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
    return tokens


Matcher = Callable[[dict[str, bool]], bool]


class _Parser:
    def __init__(self, tokens: list[str], names: list[str]):
        self.t, self.i, self.names = tokens, 0, names
        self.used: set[str] = set()

    def peek(self) -> str | None:
        return self.t[self.i].lower() if self.i < len(self.t) else None

    def take(self) -> str:
        if self.i >= len(self.t):
            raise RuleError("condition ended unexpectedly")
        tok = self.t[self.i]
        self.i += 1
        return tok

    def parse(self) -> Matcher:
        m = self.or_expr()
        if self.i != len(self.t):
            raise RuleError(f"unexpected token {self.t[self.i]!r} in condition")
        return m

    def or_expr(self) -> Matcher:
        parts = [self.and_expr()]
        while self.peek() == "or":
            self.take()
            parts.append(self.and_expr())
        return parts[0] if len(parts) == 1 else (lambda r, p=parts: any(x(r) for x in p))

    def and_expr(self) -> Matcher:
        parts = [self.not_expr()]
        while self.peek() == "and":
            self.take()
            parts.append(self.not_expr())
        return parts[0] if len(parts) == 1 else (lambda r, p=parts: all(x(r) for x in p))

    def not_expr(self) -> Matcher:
        if self.peek() == "not":
            self.take()
            inner = self.not_expr()
            return lambda r: not inner(r)
        return self.atom()

    def atom(self) -> Matcher:
        tok = self.take()
        low = tok.lower()
        if tok == "(":
            m = self.or_expr()
            if self.take() != ")":
                raise RuleError("missing closing parenthesis in condition")
            return m
        if low in ("1", "any", "all") and self.peek() == "of":
            self.take()
            target = self.take()
            pattern = "*" if target.lower() == "them" else target
            matched = [n for n in self.names if fnmatch.fnmatchcase(n, pattern)]
            if not matched:
                raise RuleError(f"'{tok} of {target}' matches no selection")
            self.used.update(matched)
            return (lambda r, m=matched: all(r[n] for n in m)) if low == "all" else (lambda r, m=matched: any(r[n] for n in m))
        if tok not in self.names:
            raise RuleError(f"condition references unknown selection {tok!r}")
        self.used.add(tok)
        return lambda r: r[tok]


def compile_condition(text: str, names: list[str]) -> tuple[Matcher, set[str]]:
    if not text or not text.strip():
        raise RuleError("condition is empty")
    p = _Parser(_tokenize(text), names)
    return p.parse(), p.used


# ---------------------------------------------------------------- aggregation

_AGG = re.compile(
    r"^\s*(?P<func>count|sum)\(\s*(?P<field>[A-Za-z0-9_.]*)\s*\)\s*(?:by\s+(?P<by>[A-Za-z0-9_.,\s]+?))?\s*(?P<op>>=|>)\s*(?P<value>\d+)\s*$",
    re.IGNORECASE,
)


@dataclass
class Aggregation:
    func: str = "count"           # count = number of events; count(field) = distinct values; sum(field)
    field: str | None = None      # normalized field
    group_by: list[str] = dc_field(default_factory=list)
    op: str = ">="
    value: int = 1

    def describe(self) -> str:
        what = {"count": "events" if not self.field else f"distinct {self.field}", "sum": f"sum of {self.field}"}[self.func]
        by = f" per {', '.join(self.group_by)}" if self.group_by else ""
        return f"{what} {self.op} {self.value}{by}"


def split_condition(text: str) -> tuple[str, Aggregation | None]:
    if "|" not in text:
        return text.strip(), None
    expr, _, agg = text.partition("|")
    m = _AGG.match(agg)
    if not m:
        raise RuleError("unsupported aggregation; use e.g. 'selection | count() by TargetUserName >= 5', "
                        "'count(TargetUserName) by IpAddress >= 10' or 'sum(bytes_out) by source_ip > 100000000'")
    func = m["func"].lower()
    fld = resolve_field(m["field"]) if m["field"] else None
    if func == "sum" and not fld:
        raise RuleError("sum() needs a field")
    by = [resolve_field(b.strip()) for b in (m["by"] or "").split(",") if b.strip()]
    return expr.strip(), Aggregation(func=func, field=fld, group_by=by, op=m["op"], value=int(m["value"]))


_DURATION = re.compile(r"^\s*(\d+)\s*([smhd])\s*$", re.IGNORECASE)


def parse_timeframe(text: Any) -> int:
    m = _DURATION.match(str(text))
    if not m:
        raise RuleError(f"invalid timeframe {text!r}; use e.g. 30s, 10m, 1h, 1d")
    n = int(m[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2].lower()]
    if not 1 <= n <= 7 * 86400:
        raise RuleError("timeframe must be between 1 second and 7 days")
    return n


def format_timeframe(seconds: int) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"

"""Detection Rule Testing Lab: evaluate a rule against labeled synthetic datasets, in memory.

A dataset is lab background traffic (``app.ingestion.generator``) with every simulated activity
pattern (``app.simulation.patterns``) merged in. Because each pattern carries ground truth, every
event gets a label without anyone tagging it by hand:

* ``malicious``      - produced by a true-positive pattern
* ``benign``         - background traffic, or a benign-positive / false-positive look-alike pattern

For the rule under test, events are scored at event level:

* TP - malicious event the rule alerted on
* FP - benign event the rule alerted on
* FN - a target event the rule did not alert on. Target events are malicious events from a pattern the
  rule is designed for (the pattern lists the rule) that match the rule's selection - e.g. the failed
  logons of a brute-force attack, but not the successful logon that follows it
* TN - benign event the rule did not alert on
* other malicious events the rule did not alert on are "out of scope" and excluded from the confusion
  matrix (a password-spraying rule is not expected to catch C2 beacons).

Nothing is persisted and nothing is executed: records are text that is parsed and compared.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from types import SimpleNamespace
from zoneinfo import ZoneInfo

from app.core.enums import LogCategory
from app.detection.engine import aggregation_of, compiled, find_windows
from app.ingestion import generator
from app.ingestion.normalizers import NORMALIZERS, Context, RecordRejected
from app.ingestion.readers import read_records
from app.simulation.inject import record_line
from app.simulation.patterns import PATTERNS, TRUE_POSITIVE


@dataclass(frozen=True)
class Dataset:
    key: str
    name: str
    description: str
    seed: int
    hours: int
    intensity: str


DATASETS: tuple[Dataset, ...] = (
    Dataset("LAB-DS-01", "Baseline business day",
            "12 hours of normal-intensity lab traffic with every simulated pattern (attacks and legitimate look-alikes).",
            seed=7101, hours=12, intensity="normal"),
    Dataset("LAB-DS-02", "Busy day",
            "12 hours of high-intensity traffic: more background noise, the same simulated patterns.",
            seed=7202, hours=12, intensity="high"),
    Dataset("LAB-DS-03", "Quiet night shift",
            "8 hours of low-intensity traffic with every simulated pattern.",
            seed=7303, hours=8, intensity="low"),
)
DATASET_BY_KEY = {d.key: d for d in DATASETS}

# A fixed reference time keeps the datasets reproducible between runs.
_END = datetime(2026, 11, 2, 18, 0, tzinfo=timezone.utc)
_ID_BASE = 10_000_000


@lru_cache(maxsize=len(DATASETS))
def build(key: str) -> tuple[dict, ...]:
    """Return the dataset's normalized events (plain dicts with ``label`` and ``pattern`` keys)."""
    ds = DATASET_BY_KEY[key]
    end = _END
    start = end - timedelta(hours=ds.hours)
    files = generator.generate(ds.hours, ds.intensity, list(LogCategory), seed=ds.seed, end=end)
    rng = random.Random(ds.seed)
    # Pattern records, and the serialized line of each one so it can be labeled after parsing.
    extra: dict[LogCategory, list[tuple[str, str]]] = {}
    for p in PATTERNS.values():
        latest = end - timedelta(minutes=p.duration_minutes + 20)
        t0 = start + timedelta(seconds=rng.uniform(0.05, 0.95) * (latest - start).total_seconds())
        out = p.build(rng, t0)
        for cat, records in out.records.items():
            extra.setdefault(cat, []).extend((record_line(cat, r), p.key) for r in records)
    ctx = Context(default_tz=ZoneInfo("UTC"), default_hostname=None, now=end)
    events: list[dict] = []
    for f in files:
        cat = f.category
        pattern_lines = {line: key for line, key in extra.get(cat, [])}
        text = f.content.decode()
        lines = "\n".join(pattern_lines)
        if lines:
            text = text.rstrip("\n") + "\n" + lines + "\n"
        normalizer = NORMALIZERS[cat]
        for rec in read_records(text, f.file_format):
            if rec.error is not None:
                continue
            try:
                values = normalizer(rec.data, ctx)
            except RecordRejected:
                continue
            if cat is LogCategory.WEB and not values.get("hostname"):
                values["hostname"] = "WEB-01"
            pkey = pattern_lines.get(rec.raw)
            pattern = PATTERNS.get(pkey) if pkey else None
            values.update({
                "id": _ID_BASE + len(events), "public_id": f"LAB-{len(events) + 1:06d}", "category": cat.value,
                "origin": "synthetic", "pattern": pkey,
                "label": "malicious" if pattern and pattern.expected_verdict == TRUE_POSITIVE else "benign",
                "raw": rec.raw[:400],
            })
            events.append(values)
    events.sort(key=lambda e: (e["timestamp"], e["id"]))
    return tuple(events)


def tuned(rule, threshold: float | None, timeframe_seconds: int | None):
    """A read-only stand-in for the rule with test-only overrides (the stored rule is not changed)."""
    return SimpleNamespace(
        category=rule.category, implicit=rule.implicit, detection=rule.detection, condition=rule.condition,
        aggregation=rule.aggregation, threshold=threshold if threshold is not None else rule.threshold,
        timeframe_seconds=timeframe_seconds if timeframe_seconds is not None else rule.timeframe_seconds,
    )


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def _event_out(e: dict) -> dict:
    return {k: e.get(k) for k in ("public_id", "timestamp", "event_code", "action", "status", "username", "hostname",
                                  "source_ip", "destination_ip", "destination_port", "process_name", "command_line",
                                  "url", "http_status", "bytes_out", "message", "label")}


def run_test(rule, rule_id: str, dataset_key: str, *, threshold: float | None = None,
             timeframe_seconds: int | None = None, sample: int = 25) -> dict:
    events = [e for e in build(dataset_key) if e["category"] == rule.category]
    subject = tuned(rule, threshold, timeframe_seconds)
    c = compiled(subject)
    matched = [e for e in events if c.matches(e)]
    windows = find_windows(matched, aggregation_of(subject), c.window)
    alerted_ids = {e["id"] for _k, evs, _v in windows for e in evs}
    matched_ids = {e["id"] for e in matched}
    in_scope_patterns = {p.key for p in PATTERNS.values() if rule_id in p.rules}

    tp, fp, fn, tn, out_of_scope = [], [], [], [], []
    for e in events:
        alerted = e["id"] in alerted_ids
        malicious = e["label"] == "malicious"
        if alerted and malicious:
            tp.append(e)
        elif alerted:
            fp.append(e)
        elif malicious and e["pattern"] in in_scope_patterns and e["id"] in matched_ids:
            fn.append(e)
        elif malicious:
            out_of_scope.append(e)
        else:
            tn.append(e)

    alerts = []
    for key, evs, value in windows:
        labels = {e["label"] for e in evs}
        patterns = sorted({e["pattern"] for e in evs if e["pattern"]})
        alerts.append({
            "group": [str(k) for k in key], "events": len(evs), "value": value,
            "first_seen": evs[0]["timestamp"], "last_seen": evs[-1]["timestamp"],
            "classification": "true_positive" if labels == {"malicious"} else "false_positive" if labels == {"benign"} else "mixed",
            "background_events": sum(1 for e in evs if not e["pattern"]),
            "patterns": patterns,
        })
    precision = _ratio(len(tp), len(tp) + len(fp))
    recall = _ratio(len(tp), len(tp) + len(fn))
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision and recall else None
    return {
        "dataset": DATASET_BY_KEY[dataset_key].key,
        "events_examined": len(events),
        "events_matching_selection": len(matched),
        "threshold": subject.threshold, "timeframe_seconds": subject.timeframe_seconds,
        "tuned": threshold is not None or timeframe_seconds is not None,
        "confusion": {"tp": len(tp), "fp": len(fp), "fn": len(fn), "tn": len(tn)},
        "out_of_scope_malicious": len(out_of_scope),
        "precision": precision, "recall": recall, "f1": f1,
        "alerts": alerts,
        "samples": {
            "tp": [_event_out(e) for e in tp[:sample]], "fp": [_event_out(e) for e in fp[:sample]],
            "fn": [_event_out(e) for e in fn[:sample]],
            # Benign near-misses are the most instructive true negatives: they matched the selection but not the threshold.
            "tn": [_event_out(e) for e in [x for x in tn if x["id"] in matched_ids][:sample]],
        },
    }

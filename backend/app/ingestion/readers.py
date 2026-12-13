"""File decoding and record splitting for JSON, CSV and plain text."""
import csv
import io
import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from app.core.enums import LogFormat

MAX_RECORD_CHARS = 65_536
TOO_DEEP = "JSON nesting is too deep. Log records must be flat or shallow objects."


class FileValidationError(ValueError):
    """The whole file is unusable (wrong encoding, binary, wrong structure)."""


@dataclass
class RawRecord:
    number: int  # line number (text/CSV/NDJSON) or array index + 1 (JSON array)
    raw: str  # the original record text, preserved verbatim
    data: Any  # dict for JSON/CSV, str for text
    error: str | None = None  # structural problem with this record


def decode(content: bytes) -> str:
    if not content.strip():
        raise FileValidationError("The file is empty.")
    sample = content[:8192]
    if b"\x00" in sample:
        raise FileValidationError("The file appears to be binary. Only UTF-8 text logs are supported.")
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise FileValidationError(f"The file is not valid UTF-8 text (byte offset {exc.start}).") from None


def detect_format(filename: str, text: str) -> LogFormat:
    name = filename.lower()
    if name.endswith((".json", ".jsonl", ".ndjson")):
        return LogFormat.JSON
    if name.endswith(".csv"):
        return LogFormat.CSV
    if name.endswith((".log", ".txt")) or "." not in name.rsplit("/", 1)[-1]:
        stripped = text.lstrip()
        if stripped.startswith(("{", "[")):
            return LogFormat.JSON
        return LogFormat.TEXT
    raise FileValidationError("Unsupported file extension. Use .json, .jsonl, .ndjson, .csv, .log or .txt.")


def read_records(text: str, fmt: LogFormat) -> Iterator[RawRecord]:
    if fmt is LogFormat.JSON:
        yield from _read_json(text)
    elif fmt is LogFormat.CSV:
        yield from _read_csv(text)
    else:
        yield from _read_text(text)


def _read_json(text: str) -> Iterator[RawRecord]:
    stripped = text.strip()
    if stripped.startswith("["):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise FileValidationError(f"Invalid JSON document: {exc.msg} at line {exc.lineno}.") from None
        except RecursionError:
            raise FileValidationError(TOO_DEEP) from None
        yield from _json_items(doc)
        return
    if stripped.startswith("{") and "\n" not in stripped:
        doc = _loads_or_none(stripped)
        if isinstance(doc, dict):
            container = _find_container(doc)
            if container is not None:
                yield from _json_items(container)
            else:
                yield RawRecord(1, stripped[:2000], None, "JSON nesting is too deep") if _too_deep(doc) else RawRecord(1, stripped, doc)
            return
    # A multi-line JSON object wrapping an array ({"events": [...]})
    if stripped.startswith("{"):
        doc = _loads_or_none(stripped)
        if isinstance(doc, dict):
            container = _find_container(doc)
            if container is None:
                yield RawRecord(1, stripped[:2000], None, "JSON nesting is too deep") if _too_deep(doc) else RawRecord(1, stripped, doc)
                return
            yield from _json_items(container)
            return
    # JSON Lines: one object per line; malformed lines are rejected individually.
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if len(line) > MAX_RECORD_CHARS:
            yield RawRecord(number, line[:2000], None, "record exceeds the maximum size of 64 KB")
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            yield RawRecord(number, line, None, f"invalid JSON: {exc.msg}")
            continue
        except RecursionError:
            yield RawRecord(number, line[:2000], None, "JSON nesting is too deep")
            continue
        if not isinstance(obj, dict):
            yield RawRecord(number, line, None, "JSON record must be an object")
            continue
        if _too_deep(obj):
            yield RawRecord(number, line[:2000], None, "JSON nesting is too deep")
            continue
        yield RawRecord(number, line, obj)


MAX_RECORD_DEPTH = 32


def _too_deep(obj: Any, limit: int = MAX_RECORD_DEPTH) -> bool:
    """Iterative nesting check, so later normalisation never recurses on hostile input."""
    stack = [(obj, 1)]
    while stack:
        cur, depth = stack.pop()
        if depth > limit:
            return True
        if isinstance(cur, dict):
            stack.extend((v, depth + 1) for v in cur.values())
        elif isinstance(cur, list):
            stack.extend((v, depth + 1) for v in cur)
    return False


def _loads_or_none(s: str) -> Any:
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        return None
    except RecursionError:
        raise FileValidationError(TOO_DEEP) from None


def _find_container(doc: dict) -> list | None:
    for key in ("events", "records", "logs", "data", "Events", "Records"):
        if isinstance(doc.get(key), list):
            return doc[key]
    return None


def _json_items(items: Any) -> Iterator[RawRecord]:
    if not isinstance(items, list):
        raise FileValidationError("JSON must be an array of objects, JSON Lines, or an object with an 'events' array.")
    for i, obj in enumerate(items, 1):
        if _too_deep(obj):
            yield RawRecord(i, "(record omitted)", None, "JSON nesting is too deep")
            continue
        raw = json.dumps(obj, ensure_ascii=False, separators=(", ", ": "))
        if not isinstance(obj, dict):
            yield RawRecord(i, raw[:2000], None, "JSON record must be an object")
        elif len(raw) > MAX_RECORD_CHARS:
            yield RawRecord(i, raw[:2000], None, "record exceeds the maximum size of 64 KB")
        else:
            yield RawRecord(i, raw, obj)


def _read_csv(text: str) -> Iterator[RawRecord]:
    lines = text.splitlines()
    if not lines:
        raise FileValidationError("The CSV file is empty.")
    try:
        dialect = csv.Sniffer().sniff(lines[0], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    reader = csv.reader(io.StringIO(text), dialect)
    try:
        header = next(reader)
    except StopIteration:
        raise FileValidationError("The CSV file has no header row.") from None
    header = [h.strip() for h in header]
    if len(header) < 2 or len(set(header)) != len(header) or any(not h for h in header):
        raise FileValidationError("The CSV header row must contain at least two unique, non-empty column names.")
    prev_line = reader.line_num
    while True:
        try:
            row = next(reader)
        except StopIteration:
            break
        except csv.Error as exc:
            yield RawRecord(reader.line_num, "\n".join(lines[prev_line:reader.line_num]), None, f"malformed CSV: {exc}")
            prev_line = reader.line_num
            continue
        raw = "\n".join(lines[prev_line : reader.line_num])
        number = prev_line + 1
        prev_line = reader.line_num
        if not any(c.strip() for c in row):
            continue
        if len(row) != len(header):
            yield RawRecord(number, raw, None, f"expected {len(header)} columns, found {len(row)}")
            continue
        yield RawRecord(number, raw, {h: v for h, v in zip(header, row)})


def _read_text(text: str) -> Iterator[RawRecord]:
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if len(line) > MAX_RECORD_CHARS:
            yield RawRecord(number, line[:2000], None, "record exceeds the maximum size of 64 KB")
            continue
        yield RawRecord(number, line, line.rstrip("\r"))

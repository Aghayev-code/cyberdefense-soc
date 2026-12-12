"""Timestamp parsing for heterogeneous log sources.

Timestamps without an explicit offset are interpreted in the batch's
`default_timezone` (UTC unless the analyst chooses otherwise) and stored as UTC.
"""
import re
from datetime import datetime, timedelta, timezone, tzinfo

_SYSLOG = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})$")
_CLF = re.compile(r"^(?P<day>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<year>\d{4}):(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<off>[+-]\d{4})$")
_MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

# Plausibility window: reject obviously corrupt timestamps.
_MIN = datetime(1990, 1, 1, tzinfo=timezone.utc)
_MAX_FUTURE = timedelta(days=2)


class TimestampError(ValueError):
    pass


def _check(dt: datetime, now: datetime) -> datetime:
    dt = dt.astimezone(timezone.utc)
    if dt < _MIN or dt > now + _MAX_FUTURE:
        raise TimestampError(f"timestamp {dt.isoformat()} is outside the plausible range")
    return dt


def parse_timestamp(value: object, default_tz: tzinfo, now: datetime | None = None) -> datetime:
    now = now or datetime.now(timezone.utc)
    if value is None:
        raise TimestampError("missing timestamp")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _from_epoch(float(value), now)
    text = str(value).strip()
    if not text or text == "-":
        raise TimestampError("missing timestamp")
    if re.fullmatch(r"\d{9,13}(\.\d+)?", text):
        return _from_epoch(float(text), now)

    m = _SYSLOG.match(text)
    if m:
        # Classic syslog has no year: assume the current year, or the previous
        # year if that would place the event in the future (year rollover).
        mon = _MONTHS.get(m["mon"])
        if mon is None:
            raise TimestampError(f"unrecognised month in {text!r}")
        local_now = now.astimezone(default_tz)
        hh, mm, ss = (int(x) for x in m["time"].split(":"))
        dt = datetime(local_now.year, mon, int(m["day"]), hh, mm, ss, tzinfo=default_tz)
        if dt > local_now + _MAX_FUTURE:
            dt = dt.replace(year=dt.year - 1)
        return _check(dt, now)

    m = _CLF.match(text)
    if m:
        mon = _MONTHS.get(m["mon"])
        if mon is None:
            raise TimestampError(f"unrecognised month in {text!r}")
        off = m["off"]
        sign = 1 if off[0] == "+" else -1
        tz = timezone(sign * timedelta(hours=int(off[1:3]), minutes=int(off[3:5])))
        hh, mm, ss = (int(x) for x in m["time"].split(":"))
        return _check(datetime(int(m["year"]), mon, int(m["day"]), hh, mm, ss, tzinfo=tz), now)

    iso = text.replace(",", ".", 1) if re.search(r"\d{2}:\d{2}:\d{2},\d", text) else text
    if iso.endswith(("Z", "z")):
        iso = iso[:-1] + "+00:00"
    iso = re.sub(r"(\.\d{6})\d+", r"\1", iso)  # Windows emits 7 fractional digits
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        raise TimestampError(f"unrecognised timestamp format {text[:60]!r}") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=default_tz)
    return _check(dt, now)


def _from_epoch(value: float, now: datetime) -> datetime:
    if value > 1e11:  # milliseconds
        value /= 1000.0
    try:
        return _check(datetime.fromtimestamp(value, tz=timezone.utc), now)
    except (OverflowError, OSError, ValueError):
        raise TimestampError(f"invalid epoch timestamp {value}") from None

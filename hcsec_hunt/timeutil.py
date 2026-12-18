"""Timestamp handling. Every timestamp in the toolkit is a timezone-aware UTC datetime."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

_FRACTION = re.compile(r"\.(\d+)(?=(Z|[+-]\d{2}:?\d{2})?$)")


class TimestampError(ValueError):
    pass


def parse_ts(value) -> datetime:
    """Parse ISO 8601 strings, epoch seconds or epoch milliseconds into aware UTC.

    Accepts the forms the supported platforms emit: '2026-12-05T13:59:01Z',
    '2026-12-05T13:59:01.1234567Z' (Azure, 7 digits), '2026-12-05 13:59:01 UTC',
    '2026-12-05T13:59:01+05:30', 1796481449000 (GitHub @timestamp, ms) and 1796481449.
    Naive inputs are treated as UTC because every supported audit source logs in UTC.
    """
    if value is None or value == "":
        raise TimestampError("empty timestamp")
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = value / 1000.0 if value > 1e11 else float(value)
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    text = str(value).strip()
    if re.fullmatch(r"\d{10}(\.\d+)?", text):
        return parse_ts(float(text))
    if re.fullmatch(r"\d{13}", text):
        return parse_ts(int(text))
    if text.endswith(" UTC"):
        text = text[:-4] + "Z"
    if "T" not in text and " " in text:
        text = text.replace(" ", "T", 1)
    if text[-1:] in ("z", "Z"):
        text = text[:-1] + "+00:00"
    match = _FRACTION.search(text)
    if match:  # Python's parser wants at most 6 fractional digits.
        text = text[: match.start(1)] + match.group(1)[:6].ljust(6, "0") + text[match.end(1):]
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise TimestampError(f"unrecognised timestamp: {value!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def try_parse(value) -> datetime | None:
    try:
        return parse_ts(value)
    except TimestampError:
        return None


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def widen(start: datetime, end: datetime | None, minutes: int) -> tuple[datetime, datetime]:
    delta = timedelta(minutes=minutes)
    return start - delta, (end or start) + delta


def hour_bucket(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:00Z")

"""Timestamp conversions. Every converter returns an aware UTC datetime or None."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)
_UNIX = datetime(1970, 1, 1, tzinfo=timezone.utc)
MIN_PLAUSIBLE = datetime(1980, 1, 1, tzinfo=timezone.utc)
MAX_PLAUSIBLE = datetime(2100, 1, 1, tzinfo=timezone.utc)


def _plausible(dt: datetime | None) -> datetime | None:
    if dt is None or dt < MIN_PLAUSIBLE or dt > MAX_PLAUSIBLE:
        return None
    return dt


def filetime(v: int | None) -> datetime | None:
    """Windows FILETIME: 100 ns intervals since 1601-01-01 UTC."""
    if not v:
        return None
    try:
        return _plausible(_1601 + timedelta(microseconds=int(v) // 10))
    except (OverflowError, ValueError):
        return None


def webkit(v: int | None) -> datetime | None:
    """Chromium time: microseconds since 1601-01-01 UTC."""
    if not v:
        return None
    try:
        return _plausible(_1601 + timedelta(microseconds=int(v)))
    except (OverflowError, ValueError):
        return None


def prtime(v: int | None) -> datetime | None:
    """Mozilla PRTime: microseconds since 1970-01-01 UTC."""
    if not v:
        return None
    try:
        return _plausible(_UNIX + timedelta(microseconds=int(v)))
    except (OverflowError, ValueError):
        return None


def unix(v: float | int | None) -> datetime | None:
    if not v:
        return None
    try:
        return _plausible(_UNIX + timedelta(seconds=float(v)))
    except (OverflowError, ValueError):
        return None


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def parse_iso(s: str | None) -> datetime | None:
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    # EVTX SystemTime has 7 fractional digits; Python accepts at most 6.
    if "." in s:
        head, _, rest = s.partition(".")
        frac = ""
        tz = ""
        for i, ch in enumerate(rest):
            if not ch.isdigit():
                tz = rest[i:]
                break
            frac += ch
        s = f"{head}.{frac[:6]}{tz}"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return _plausible(dt.astimezone(timezone.utc))

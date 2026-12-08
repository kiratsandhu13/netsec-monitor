"""Parser for OpenSSH authentication logs (/var/log/auth.log, /var/log/secure).

Handles both the classic syslog timestamp ("Dec  8 10:15:02") and the
RFC 3339 timestamp newer rsyslog configs write ("2026-12-08T10:15:02.123456-05:00").
Classic syslog lines carry no year, so the caller supplies one.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterable, Iterator, Optional

from .models import AuthEvent, AuthOutcome

_SYSLOG_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<rest>.*)$")
_ISO_TS = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+(?P<rest>.*)$")

# Message bodies we care about (after "sshd[pid]: ")
_IP = r"(?P<ip>[0-9a-fA-F:.]+)"
_PATTERNS: list[tuple[re.Pattern[str], AuthOutcome]] = [
    (re.compile(rf"Failed (?P<method>\S+) for invalid user (?P<user>\S*) from {_IP} port \d+"), AuthOutcome.INVALID_USER),
    (re.compile(rf"Failed (?P<method>\S+) for (?P<user>\S+) from {_IP} port \d+"), AuthOutcome.FAILED),
    (re.compile(rf"Invalid user (?P<user>\S*) from {_IP}(?: port \d+)?"), AuthOutcome.INVALID_USER),
    (re.compile(rf"Accepted (?P<method>\S+) for (?P<user>\S+) from {_IP} port \d+"), AuthOutcome.ACCEPTED),
]
_SSHD = re.compile(r"^sshd(?:-session)?\[\d+\]:\s+(?P<msg>.*)$")


def _parse_ts(ts: str, year: int, tz) -> Optional[datetime]:
    try:
        if ts[0].isdigit():
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=tz)
        dt = datetime.strptime(f"{year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=tz)
    except ValueError:
        return None


def parse_line(line: str, year: int, line_no: int = 0, tz=timezone.utc) -> Optional[AuthEvent]:
    line = line.rstrip("\n")
    m = _ISO_TS.match(line) or _SYSLOG_TS.match(line)
    if not m:
        return None
    sshd = _SSHD.match(m.group("rest"))
    if not sshd:
        return None
    msg = sshd.group("msg")
    for pattern, outcome in _PATTERNS:
        pm = pattern.search(msg)
        if pm:
            ts = _parse_ts(m.group("ts"), year, tz)
            if ts is None:
                return None
            groups = pm.groupdict()
            return AuthEvent(
                timestamp=ts,
                source_ip=groups["ip"],
                username=groups.get("user") or "",
                outcome=outcome,
                method=groups.get("method") or "none",
                host=m.group("host"),
                raw=line,
                line_no=line_no,
            )
    return None


def parse_lines(lines: Iterable[str], year: Optional[int] = None, tz=timezone.utc) -> Iterator[AuthEvent]:
    """Yield AuthEvents from log lines, skipping lines that aren't SSH auth events.

    OpenSSH logs "Invalid user X" and then "Failed password for invalid user X" for
    the same attempt; the second line is dropped so one attempt counts once.
    """
    year = year or datetime.now(tz).year
    last_invalid: Optional[AuthEvent] = None
    for i, line in enumerate(lines, start=1):
        ev = parse_line(line, year, i, tz)
        if ev is None:
            continue
        if (
            ev.outcome is AuthOutcome.INVALID_USER
            and last_invalid is not None
            and last_invalid.source_ip == ev.source_ip
            and last_invalid.username == ev.username
            and "Failed" in ev.raw
            and "Failed" not in last_invalid.raw
            and abs((ev.timestamp - last_invalid.timestamp).total_seconds()) <= 5
        ):
            last_invalid = None
            continue
        last_invalid = ev if ev.outcome is AuthOutcome.INVALID_USER else None
        yield ev


def parse_text(text: str, year: Optional[int] = None, tz=timezone.utc) -> list[AuthEvent]:
    return list(parse_lines(text.splitlines(), year, tz))

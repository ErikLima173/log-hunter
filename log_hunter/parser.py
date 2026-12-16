"""Parsing of Linux authentication logs (auth.log / secure).

Supports the two most common rsyslog timestamp formats:
- traditional:  "Dec 16 02:14:07 server sshd[1234]: ..."
- ISO 8601:     "2026-12-16T02:14:07.123456-03:00 server sshd[1234]: ..."
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator, Optional

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

RE_TRADITIONAL = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
RE_ISO = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+"
    r"(?P<host>\S+)\s+(?P<process>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)

RE_FAILED = re.compile(
    r"Failed (?:password|publickey) for (?:(?P<invalid>invalid user) )?(?P<user>\S*) "
    r"from (?P<ip>[\d.a-fA-F:]+) port \d+"
)
RE_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>[\d.a-fA-F:]+) port \d+"
)
RE_INVALID_USER = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[\d.a-fA-F:]+)")
RE_SUDO = re.compile(r"^\s*(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<command>.+)$")


@dataclass(frozen=True)
class Event:
    """An authentication event, already parsed."""

    when: datetime
    host: str
    kind: str  # failed | accepted | invalid_user | sudo
    user: str
    ip: Optional[str] = None
    detail: str = ""
    line: int = 0


def _timestamp(m: re.Match, year: int) -> datetime:
    if "date" in m.groupdict() and m.group("date"):
        return datetime.fromisoformat(m.group("date"))
    h, mi, s = (int(x) for x in m.group("time").split(":"))
    return datetime(year, MONTHS[m.group("month")], int(m.group("day")), h, mi, s)


def parse_line(text: str, year: int, number: int = 0) -> Optional[Event]:
    """Turn one log line into an Event, or return None if the line is not relevant."""
    m = RE_TRADITIONAL.match(text) or RE_ISO.match(text)
    if not m:
        return None
    try:
        when = _timestamp(m, year)
    except (KeyError, ValueError):
        return None
    host, process, msg = m.group("host"), m.group("process"), m.group("msg")

    if process == "sudo":
        s = RE_SUDO.match(msg)
        if s:
            return Event(when, host, "sudo", s.group("user"), None,
                         f'{s.group("target")}: {s.group("command").strip()}', number)
        return None
    if not process.startswith("sshd"):
        return None

    if f := RE_FAILED.search(msg):
        detail = "nonexistent user" if f.group("invalid") else ""
        return Event(when, host, "failed", f.group("user"), f.group("ip"), detail, number)
    if a := RE_ACCEPTED.search(msg):
        return Event(when, host, "accepted", a.group("user"), a.group("ip"), a.group("method"), number)
    if i := RE_INVALID_USER.search(msg):
        return Event(when, host, "invalid_user", i.group("user"), i.group("ip"), "", number)
    return None


def read_events(lines: Iterable[str], year: int) -> Iterator[Event]:
    """Read log lines and yield only the recognized events, in file order."""
    for n, line in enumerate(lines, start=1):
        ev = parse_line(line.rstrip("\n"), year, n)
        if ev:
            yield ev

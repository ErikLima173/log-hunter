"""Detection rules over authentication events.

Each rule is a plain function that takes the list of events and returns alerts.
Technique IDs come from MITRE ATT&CK (https://attack.mitre.org).
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List

from .parser import Event

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class Config:
    failure_threshold: int = 5      # failures from one IP that count as brute force
    window: timedelta = timedelta(seconds=60)
    user_threshold: int = 4         # distinct usernames from one IP that count as password spraying
    success_window: timedelta = timedelta(hours=1)


@dataclass
class Alert:
    severity: str
    title: str
    mitre: List[str]
    ip: str = "-"
    user: str = "-"
    detail: str = ""
    first: datetime | None = None
    last: datetime | None = None
    count: int = 1
    lines: List[int] = field(default_factory=list)

    def as_dict(self) -> dict:
        d = self.__dict__.copy()
        d["first"] = self.first.isoformat() if self.first else None
        d["last"] = self.last.isoformat() if self.last else None
        return d


def _by_ip(events: List[Event], kind: str) -> Dict[str, List[Event]]:
    groups: Dict[str, List[Event]] = defaultdict(list)
    for ev in events:
        if ev.kind == kind and ev.ip:
            groups[ev.ip].append(ev)
    return groups


def brute_force(events: List[Event], cfg: Config) -> List[Alert]:
    """Many failed logins from the same IP within a short window (T1110.001)."""
    alerts = []
    for ip, failures in _by_ip(events, "failed").items():
        failures.sort(key=lambda e: e.when)
        start, peak = 0, 0
        for end in range(len(failures)):
            while failures[end].when - failures[start].when > cfg.window:
                start += 1
            peak = max(peak, end - start + 1)
        if peak >= cfg.failure_threshold:
            users = sorted({f.user for f in failures})
            alerts.append(Alert(
                "HIGH", "SSH brute force", ["T1110.001"], ip,
                ", ".join(users[:3]) + ("…" if len(users) > 3 else ""),
                f"{len(failures)} failures, peak of {peak} in {int(cfg.window.total_seconds())}s",
                failures[0].when, failures[-1].when, len(failures), [f.line for f in failures],
            ))
    return alerts


def password_spraying(events: List[Event], cfg: Config) -> List[Alert]:
    """The same IP trying many different usernames (T1110.003)."""
    alerts = []
    attempts = defaultdict(list)
    for ev in events:
        if ev.kind in ("failed", "invalid_user") and ev.ip:
            attempts[ev.ip].append(ev)
    for ip, evs in attempts.items():
        users = sorted({e.user for e in evs if e.user})
        if len(users) >= cfg.user_threshold:
            alerts.append(Alert(
                "HIGH", "Password spraying / user enumeration", ["T1110.003"], ip,
                ", ".join(users[:4]) + ("…" if len(users) > 4 else ""),
                f"{len(users)} different usernames tried",
                min(e.when for e in evs), max(e.when for e in evs), len(evs), [e.line for e in evs],
            ))
    return alerts


def success_after_failures(events: List[Event], cfg: Config) -> List[Alert]:
    """A login accepted from an IP that has just failed several times (T1110 + T1078)."""
    alerts = []
    failures = _by_ip(events, "failed")
    for ev in events:
        if ev.kind != "accepted" or ev.ip not in failures:
            continue
        before = [f for f in failures[ev.ip] if ev.when - cfg.success_window <= f.when <= ev.when]
        if len(before) >= cfg.failure_threshold:
            alerts.append(Alert(
                "CRITICAL", "Login accepted after multiple failures", ["T1110", "T1078"], ev.ip, ev.user,
                f"{len(before)} failures before the success ({ev.detail})",
                before[0].when, ev.when, len(before) + 1, [f.line for f in before] + [ev.line],
            ))
    return alerts


SUDO_RULES = [
    (re.compile(r"/etc/shadow"), "HIGH", "Password hashes accessed via sudo", "T1003.008"),
    (re.compile(r"visudo|/etc/sudoers"), "HIGH", "Sudo permissions changed", "T1548.003"),
    (re.compile(r"\b(useradd|adduser)\b"), "MEDIUM", "Local account created via sudo", "T1136.001"),
    (re.compile(r"\b(usermod|chpasswd|passwd)\b"), "MEDIUM", "Account modified via sudo", "T1098"),
]


def sensitive_sudo(events: List[Event], cfg: Config) -> List[Alert]:
    """sudo commands that touch credentials, accounts or sudo itself."""
    alerts = []
    for ev in events:
        if ev.kind != "sudo":
            continue
        for pattern, severity, title, technique in SUDO_RULES:
            if pattern.search(ev.detail):
                alerts.append(Alert(severity, title, [technique], "-", ev.user, ev.detail,
                                    ev.when, ev.when, 1, [ev.line]))
                break
    return alerts


RULES = [success_after_failures, brute_force, password_spraying, sensitive_sudo]


def analyze(events: List[Event], cfg: Config | None = None) -> List[Alert]:
    """Run every rule and return the alerts, most severe first."""
    cfg = cfg or Config()
    alerts = [a for rule in RULES for a in rule(events, cfg)]
    return sorted(alerts, key=lambda a: (SEVERITY_ORDER[a.severity], a.first or datetime.min))

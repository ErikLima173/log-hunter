"""Command line: python -m log_hunter <file> [options]"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from datetime import datetime, timedelta

from . import __version__
from .detectors import Config, analyze
from .parser import read_events

COLORS = {"CRITICAL": "\033[1;97;41m", "HIGH": "\033[1;31m", "MEDIUM": "\033[33m", "LOW": "\033[36m"}
GREY, BOLD, RESET = "\033[90m", "\033[1m", "\033[0m"

BANNER = r"""
  _                    _                 _
 | | ___   __ _       | |__  _   _ _ __ | |_ ___ _ __
 | |/ _ \ / _` |_____ | '_ \| | | | '_ \| __/ _ \ '__|
 | | (_) | (_| |_____|| | | | |_| | | | | ||  __/ |
 |_|\___/ \__, |      |_| |_|\__,_|_| |_|\__\___|_|
          |___/
"""


def _color(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{RESET}" if enabled else text


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="log-hunter",
        description="Hunts for signs of attack in Linux authentication logs (auth.log / secure).",
    )
    p.add_argument("file", help="path to the log, or - to read from standard input")
    p.add_argument("--json", action="store_true", help="JSON output (to feed other tools)")
    p.add_argument("--year", type=int, default=datetime.now().year,
                   help="year of the events, for logs without a year in the timestamp (default: current year)")
    p.add_argument("--threshold", type=int, default=5, help="failures from one IP before alerting (default: 5)")
    p.add_argument("--window", type=int, default=60, help="brute force time window, in seconds (default: 60)")
    p.add_argument("--no-color", action="store_true", help="disable terminal colors")
    p.add_argument("--fail-on-alerts", action="store_true",
                   help="exit with code 1 if there is any alert (useful in scripts and CI)")
    p.add_argument("--version", action="version", version=f"log-hunter {__version__}")
    a = p.parse_args(argv)

    if a.file == "-":
        lines = sys.stdin.readlines()
    else:
        with open(a.file, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()

    events = list(read_events(lines, a.year))
    cfg = Config(failure_threshold=a.threshold, window=timedelta(seconds=a.window))
    alerts = analyze(events, cfg)

    if a.json:
        json.dump({
            "lines": len(lines),
            "events": len(events),
            "alerts": [al.as_dict() for al in alerts],
        }, sys.stdout, ensure_ascii=False, indent=2)
        print()
        return 1 if (a.fail_on_alerts and alerts) else 0

    color = not a.no_color and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    print(_color(BANNER, "\033[31m", color))
    kinds = Counter(e.kind for e in events)
    failing_ips = Counter(e.ip for e in events if e.kind in ("failed", "invalid_user"))
    print(f"{BOLD if color else ''}summary{RESET if color else ''}  "
          f"{len(lines)} lines · {len(events)} events · "
          f"{kinds['failed']} failures · {kinds['accepted']} accepted logins · {kinds['sudo']} sudo uses")
    if failing_ips:
        top = ", ".join(f"{ip} ({n})" for ip, n in failing_ips.most_common(3))
        print(_color(f"         top failing IPs: {top}", GREY, color))
    print()

    if not alerts:
        print("no alerts. all quiet.")
        return 0

    print(f"{len(alerts)} alert(s):\n")
    for al in alerts:
        sev = _color(f" {al.severity:<8} ", COLORS[al.severity], color)
        when = al.first.strftime("%b %d %H:%M:%S") if al.first else "-"
        print(f"{sev} {al.title}  {_color('[' + ', '.join(al.mitre) + ']', GREY, color)}")
        print(f"           {when} · ip {al.ip} · user {al.user}")
        print(_color(f"           {al.detail} · lines {', '.join(map(str, al.lines[:6]))}"
                     f"{'…' if len(al.lines) > 6 else ''}", GREY, color))
        print()
    return 1 if a.fail_on_alerts else 0


if __name__ == "__main__":
    sys.exit(main())

import io
import json
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from pathlib import Path

from log_hunter.cli import main
from log_hunter.detectors import Config, analyze
from log_hunter.parser import parse_line, read_events

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "auth.log"


def events_from(text):
    return list(read_events(text.strip().splitlines(), 2026))


class TestParser(unittest.TestCase):
    def test_failure_with_nonexistent_user(self):
        ev = parse_line(
            "Dec 16 02:20:31 web01 sshd[1210]: Failed password for invalid user admin "
            "from 198.51.100.7 port 40001 ssh2", 2026)
        self.assertEqual((ev.kind, ev.user, ev.ip, ev.detail),
                         ("failed", "admin", "198.51.100.7", "nonexistent user"))
        self.assertEqual((ev.when.month, ev.when.day, ev.when.hour), (12, 16, 2))

    def test_iso_timestamp(self):
        ev = parse_line(
            "2026-12-16T03:03:58.123456-03:00 web01 sshd[1301]: Accepted password for deploy "
            "from 192.0.2.66 port 33005 ssh2", 2000)
        self.assertEqual((ev.kind, ev.user, ev.when.year), ("accepted", "deploy", 2026))

    def test_sudo(self):
        ev = parse_line(
            "Dec 16 03:05:12 web01 sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; "
            "COMMAND=/usr/bin/cat /etc/shadow", 2026)
        self.assertEqual((ev.kind, ev.user), ("sudo", "deploy"))
        self.assertIn("/etc/shadow", ev.detail)

    def test_ignores_irrelevant_lines(self):
        self.assertIsNone(parse_line("Dec 16 02:10:01 web01 CRON[901]: session opened", 2026))
        self.assertIsNone(parse_line("random garbage", 2026))


class TestDetectors(unittest.TestCase):
    def test_brute_force_respects_window(self):
        fast = "\n".join(
            f"Dec 16 02:14:{s:02d} h sshd[1]: Failed password for root from 203.0.113.42 port 1 ssh2"
            for s in range(0, 25, 5))
        self.assertIn("SSH brute force", [a.title for a in analyze(events_from(fast))])
        slow = "\n".join(
            f"Dec 16 02:{m:02d}:00 h sshd[1]: Failed password for root from 203.0.113.42 port 1 ssh2"
            for m in range(0, 25, 5))
        self.assertNotIn("SSH brute force", [a.title for a in analyze(events_from(slow))])

    def test_success_after_failures_is_critical(self):
        log = "\n".join(
            [f"Dec 16 03:0{i}:00 h sshd[1]: Failed password for deploy from 192.0.2.66 port 1 ssh2" for i in range(5)]
            + ["Dec 16 03:06:00 h sshd[1]: Accepted password for deploy from 192.0.2.66 port 1 ssh2"])
        alerts = analyze(events_from(log), Config(window=timedelta(minutes=10)))
        self.assertEqual(alerts[0].severity, "CRITICAL")
        self.assertEqual(alerts[0].mitre, ["T1110", "T1078"])

    def test_spraying(self):
        log = "\n".join(
            f"Dec 16 02:20:{i:02d} h sshd[1]: Failed password for invalid user {u} from 198.51.100.7 port 1 ssh2"
            for i, u in enumerate(["admin", "test", "oracle", "ubuntu"]))
        self.assertIn("T1110.003", [t for a in analyze(events_from(log)) for t in a.mitre])

    def test_normal_login_raises_no_alert(self):
        log = "Dec 16 09:16:44 h sshd[1]: Accepted publickey for erik from 192.0.2.10 port 1 ssh2"
        self.assertEqual(analyze(events_from(log)), [])


class TestSample(unittest.TestCase):
    def test_full_sample(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main([str(SAMPLE), "--json", "--year", "2026", "--fail-on-alerts"])
        data = json.loads(out.getvalue())
        techniques = {t for a in data["alerts"] for t in a["mitre"]}
        self.assertEqual(code, 1)
        self.assertEqual(data["alerts"][0]["severity"], "CRITICAL")
        self.assertTrue({"T1110.001", "T1110.003", "T1078", "T1003.008", "T1136.001"} <= techniques)


if __name__ == "__main__":
    unittest.main()

<h1 align="center">🔎 log-hunter</h1>

<p align="center">
  Hunts for signs of attack in Linux authentication logs (<code>auth.log</code> / <code>secure</code>)<br />
  and maps each finding to its <a href="https://attack.mitre.org">MITRE ATT&CK</a> technique.
</p>

<p align="center">
  <a href="https://github.com/ErikLima173/log-hunter/actions/workflows/tests.yml"><img src="https://github.com/ErikLima173/log-hunter/actions/workflows/tests.yml/badge.svg" alt="tests" /></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-0D0D0D?logo=python&logoColor=E63946" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/dependencies-none-0D0D0D" alt="no dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-0D0D0D" alt="MIT license" />
</p>

<p align="center">
  <img width="100%" src="docs/demo.svg" alt="log-hunter output on the sample log" />
</p>

## What it detects

| severity | detection | how it decides | MITRE ATT&CK |
| --- | --- | --- | --- |
| 🔴 critical | login accepted after multiple failures | an IP fails the password N times and then gets in (within an hour) | [T1110](https://attack.mitre.org/techniques/T1110/), [T1078](https://attack.mitre.org/techniques/T1078/) |
| 🟠 high | SSH brute force | N failures from the same IP within the window (default: 5 in 60s) | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| 🟠 high | password spraying / user enumeration | the same IP tries 4 or more different usernames | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| 🟠 high | password hashes accessed | `sudo` touching `/etc/shadow` | [T1003.008](https://attack.mitre.org/techniques/T1003/008/) |
| 🟠 high | sudo permissions changed | `visudo` or `/etc/sudoers` | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) |
| 🟡 medium | local account created | `useradd` / `adduser` via sudo | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) |
| 🟡 medium | account modified | `usermod`, `passwd`, `chpasswd` via sudo | [T1098](https://attack.mitre.org/techniques/T1098/) |

## Usage

Requires Python 3.11 or newer. No dependencies.

```bash
git clone https://github.com/ErikLima173/log-hunter.git
cd log-hunter

# try it on the sample log
python -m log_hunter samples/auth.log

# on a Linux server (reading auth.log usually requires sudo)
sudo python -m log_hunter /var/log/auth.log

# JSON output, to feed another tool
python -m log_hunter samples/auth.log --json

# tune the sensitivity: 10 failures in 2 minutes
python -m log_hunter /var/log/auth.log --threshold 10 --window 120
```

| option | what it does |
| --- | --- |
| `--json` | JSON output |
| `--threshold N` | failures from one IP before alerting (default: 5) |
| `--window S` | brute force window, in seconds (default: 60) |
| `--year YYYY` | year of the events, for logs whose timestamps have no year |
| `--no-color` | disables colors |
| `--fail-on-alerts` | exits with code 1 if there is any alert (useful in scripts and CI) |

Both rsyslog timestamp formats are supported: traditional (`Dec 16 02:14:07`) and ISO 8601 (`2026-12-16T02:14:07-03:00`).

## How it works

```
log_hunter/
├── parser.py      turns each line into an Event (failed, accepted, invalid user, sudo)
├── detectors.py   detection rules, one function per rule
└── cli.py         command line, colored summary and JSON output
```

To add a rule, write a function that takes the list of events and returns alerts, then add it to `RULES` at the end of `detectors.py`.

## Tests

```bash
python -m unittest discover -s tests -t .
```

The tests run on every push via GitHub Actions.

## About the sample log

[`samples/auth.log`](samples/auth.log) is **synthetic**: it was written to exercise the rules and only uses IP ranges reserved for documentation ([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)).

## Limitations

- It only looks at SSH and sudo. It does not replace a SIEM or fail2ban.
- The rules are simple heuristics: a legitimate user who mistypes their password a lot will also trigger an alert.
- Only use it on logs you are authorized to analyze.

## License

[MIT](LICENSE)

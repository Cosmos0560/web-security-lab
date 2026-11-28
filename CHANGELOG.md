# Changelog

## 1.0.0 - 2026-11-28

First release. Educational lab, never use against real systems.

### Classes

- Six vulnerability classes on a stdlib-only toy WSGI app that runs in-process: SQL injection,
  cross-site scripting (reflected and stored), brute force, insecure direct object reference, path
  traversal and command injection.
- Per class: a vulnerable and a fixed variant with a generated diff, tests over both, synthetic
  attack, benign and evasion logs, a Python detector, Sigma rules, an example alert and a writeup
  with a triage checklist.
- Nine detection rules; Sigma rules where a web server rule can see the attack.

### Command line

- `detect`: text output with one line per alert group (rule, session or client address, time
  window), JSON output with every alert and its group id. Values that come from a log are escaped
  before they reach the terminal.
- `demo CLASS`: payload, vulnerable outcome, fixed outcome and detector verdict.
- `gen-logs`, `diff`, `eval`: regenerate the committed logs, diffs and tables, or check them for
  drift.

### Evidence and safety

- Metrics and OWASP mapping tables generated into the README, with evasion samples split into
  those that work on the toy app (real blind spots when missed) and those that do not. Samples that
  also get through on the fixed app are marked as needing controls outside the fix.
- A mixed demo log with its expected output.
- Gate with lint, strict typing on two platforms, AST bans, content invariants, drift checks, Sigma
  validation, hook self-test and branch coverage; CI on Linux and Windows with Python 3.11 to 3.13.
- [Threat model](THREAT_MODEL.md) and [security policy](SECURITY.md).

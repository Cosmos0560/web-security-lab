# PLAN.md - web-security-lab

Project 8 of the portfolio. A collection of blue-team writeups for six web vulnerability classes, each
built on our own deliberately vulnerable, stdlib-only toy WSGI app that runs only in-process. For every
class: how the attack shows up in logs, how it is detected (Python detector + Sigma rule), how it is
fixed (vulnerable vs fixed code), and how the fix is proven (parametrized tests). The core value is
detection and remediation, not exploitation. Target: v1.0.0 in about one week, 7 phases (P7 optional).

Conventions come from soc-home-lab (read-only reference): its gate shape, its PreToolUse guard
(itself from secret-scanner v1.0.0), its CI layout and its Sigma pin set. With exactly these pins,
soc-home-lab's CI was green on ubuntu-24.04 and windows-2025 for Python 3.11-3.14 (run "ci #1",
2026-11-11).

Status: plan approved by the owner on 2026-11-28. Q2, Q3 and Q4 answered on 2026-11-28 (section 12);
Q1 is open and blocks only P7.

Contents: 1 Decisions and dependencies, 2 Architecture, 3 Threat model of the lab, 4 Phases,
5 Test strategy, 6 Gate, 7 PreToolUse hook, 8 CI, 9 Graphify, 10 Time estimate, 11 Out of scope,
12 Open questions, 13 Roadmap, 14 Changelog.

---

## 1. Decisions (D1..D36)

Every decision has a reason and a rejected alternative. All approved on 2026-11-28 unless a later
changelog entry says otherwise.

### D1. Scope: six classes in v1.0
SQL injection, XSS (reflected and stored in one folder), broken authentication (brute force), IDOR /
broken access control, path traversal, command injection.
Reason: owner decision; together they cover OWASP Top 10 2021 A01, A03 and A07, and include two
aggregation-style detections (brute force, IDOR enumeration).
Rejected: CSRF and SSRF in v1.0 (roadmap v1.1 only, section 13).

### D2. App: Python standard library only, zero runtime dependencies
WSGI (PEP 3333) + `wsgiref.util`, `wsgiref.validate`, `wsgiref.headers` + our own tiny router +
`sqlite3` (in-memory only) + `http.cookies`, `html`, `hashlib`, `shlex`, `posixpath`.
`pyproject.toml` has `dependencies = []`.
Reason: nothing to install for a reader, nothing to audit, no framework hiding the vulnerable line.
Rejected: Flask/Werkzeug (a dependency; the built-in dev server invites a live demo; its escaping and
test client hide exactly what the writeups show).

### D3. Tests run the app in-process with our own minimal WSGI test client
No server, no port, no network. A live demo is not part of the plan; the demo is a CLI (D16).
Reason: safety (nothing listens) and determinism.
Rejected: `wsgiref.simple_server` on localhost (a listener on the host, port clashes; banned by D15).

### D4. Python 3.11-3.13, local venv 3.13
`requires-python = ">=3.11"`. The venv is created with `py -3.13 -m venv .venv` (never with a tool that
downloads an interpreter from outside PyPI).
Reason: owner decision; matches the CI matrix.
Rejected: 3.14 in the matrix (owner fixed 3.11-3.13; can be added later); 3.10 (end of life October
2026).

### D5. Sigma toolchain: the soc-home-lab pins, dev/CI only
In the `dev` extra, never in runtime dependencies:
`pySigma==1.5.1`, `sigma-cli==3.1.0`, `pySigma-backend-splunk==2.1.0`,
`pySigma-backend-elasticsearch==2.1.1`.
Reason: one validated toolchain across the portfolio. These four are mutually installable
(soc-home-lab D3: the newest set in which the Elasticsearch backend, which still requires pySigma <2,
coexists with sigma-cli and the Splunk backend). The packages are LGPL, used unmodified as
dependencies, never vendored.
Rejected: pySigma 2.x (no Elasticsearch backend for it yet); no Sigma at all (loses the SIEM-portable
half of every detection).

### D6. Drop pySigma-pipeline-sysmon and pySigma-pipeline-windows
Reason: they map `product: windows` and Sysmon logsources and field names. Every rule here uses
`category: webserver`, so they would be installed and never applied. Rules are converted without a
pipeline; their field names already are the Sigma webserver taxonomy (D7).
Rejected: keeping them for "the same venv as soc-home-lab" (the same toolchain means the same versions
of what is used, not unused extras).

### D7. Sigma field names: webserver taxonomy only
`c-ip`, `cs-method`, `cs-uri-stem`, `cs-uri-query`, `sc-status`, `cs-user-agent`, `cs-referer`,
`cs-username`, `sc-bytes`. `Origin` has no taxonomy field, so no v1 Sigma rule uses it (it is logged
for v1.1 CSRF and for the Python detectors). Sigma rules see only the access log: app-log-only signals
(stored XSS bodies, IDOR owner mismatch) are covered by the Python detector only, and each class README
has a "Python detector vs Sigma rule" coverage line.
Reason: portability; any backend understands the taxonomy.
Rejected: custom field names (not portable); a custom `product: webseclab` app-log logsource (no
backend understands it).

### D8. Aggregations in Sigma: correlation rules
Brute force: a base rule (`cs-method: POST`, `cs-uri-stem: /login`, `sc-status: 401`) plus a
correlation rule `type: event_count`, `group-by: [c-ip]`, `timespan: 2m`, `condition: gte: 10`.
IDOR enumeration: the same pattern with `type: value_count` of `cs-uri-stem` per `c-ip`, `timespan: 5m`,
`gte: 20`.
Reason: correlation rules are part of the Sigma 2.0 specification and supported by pySigma 1.x; the
aggregation is stated in the standard format instead of prose, and the Splunk backend converts it.
Expected limitation: the Lucene target cannot express it; the slow conversion test asserts the
documented refusal.
Fallback (decided in the first hour of P4, recorded as a deviation): if sigma-cli 3.1.0 or pySigma
1.5.1 rejects a correlation rule, ship the plain base rule with the threshold stated in its
`description` and in "What it can't do".
Rejected: a plain rule from the start (a single 401 is not brute force; the rule would be noise by
design).

### D9. Python-version risk of the Sigma pins
Evidence: pySigma 1.5.1 declares Python 3.10-3.14, and soc-home-lab installed this exact set green on
both operating systems for 3.11-3.14. Residual risk: a transitive dependency without a wheel for one
Python version.
Fallback: move the four pins into a separate `sigma` extra; run `sigma check` and the conversion tests
in one CI job (ubuntu-24.04, Python 3.13) and in the local Windows gate; the matrix jobs then run the
gate with `--no-sigma`. That flag exists only if the fallback is taken, prints a loud SKIPPED line,
and the hook refuses it in local commands.
Rejected: locking transitive dependencies up front (maintenance with no observed failure).

### D10. Sigma validation scope
Gate step: `python -m sigma.cli.main check --fail-on-error --fail-on-issues --validation-config
sigma-validation.yml labs` (the config is the R3 fallback, taken in P2; changelog 2026-11-28).
Slow test: every rule loads with pySigma and converts in memory with `SplunkBackend` and
`LuceneBackend` (no pipeline); expected refusals are listed per rule in the test. Conversions are not
committed.
Reason: proves the rules are valid and portable without duplicating soc-home-lab's conversion
showcase.
Rejected: committed conversions with a drift check (byte-identical output across six CI jobs is extra
maintenance that this project does not need).
Risk R3: if pySigma's ATT&CK tag validator needs network data during `sigma check`, disable only that
validator through a sigma-cli validation configuration, record it as a deviation, and keep the tag
format check in `repo_check`.

### D11. AI integration: one optional last phase (P7)
Export detector alerts in the normalized Alert JSON format of ai-security-assistant, plus one triage
example that the owner creates with local Ollama, clearly labelled as manually generated. No Ollama,
API or network in CI; no code copied from ai-security-assistant; no dependency on it; eval-set
adaptation out of scope. The core value never depends on P7: if time runs out, P7 is dropped and v1.0
still ships. Field mapping in section 2.8.
Rejected: a live LLM call from the CLI (network, nondeterminism).

### D12. Command injection: a fake executor that never executes
`lab/fakeshell.py`: `FakeShell.run(cmdline)` tokenizes with `shlex.shlex(posix=True,
punctuation_chars=True)`, splits on `;`, `&&`, `||`, `|` and newline, and extracts `$(...)` and
backtick substitutions as commands of their own. It appends every argv that WOULD run to `record` and
returns canned text. `FakeExecutor.run_argv(argv)` (used by the fixed variant) records exactly one argv
and parses nothing. Tests assert on `record`.
Reason: shows the real mechanism (the shell splits the string) with zero execution risk.
Rejected: running a harmless command in a sandbox (still execution; banned by D14).

### D13. Path traversal: an in-memory virtual filesystem
`lab/vfs.py`: a dict tree with POSIX semantics (`posixpath`), served root `/srv/webseclab/files/`, plus
files outside the root with marker content (for example `/etc/passwd` holding one synthetic line and
the marker `VFS-OUTSIDE-ROOT`).
Reason: a traversal bug can reach only synthetic dict entries, never a real file; identical behaviour
on Windows and Linux; and the AST check can forbid every filesystem API in the toy app (D15).
Rejected: a pytest temp directory (a real filesystem: an escape bug in the vulnerable variant could
read real files above the temp directory; drive letters, backslashes, case-insensitivity and symlinks
would behave differently across the OS matrix).
Limits stated in the README: no symlinks, no Windows backslash or drive semantics, no case folding.

### D14. AST check: base bans (owner-fixed)
`scripts/ast_check.py` forbids in `src/` (toy app, detectors, CLI) and `tests/`: `subprocess`,
`os.system`, `socket`, `urllib.request`, in every form (plain import, alias, `from` import, attribute
access or call).

### D15. AST check: additions in the same spirit
- Process creation: `os.popen`, `os.exec*`, `os.spawn*`, `os.posix_spawn*`, `os.fork*`,
  `os.startfile`, `pty`, `multiprocessing`, `concurrent.futures.ProcessPoolExecutor`, `asyncio`
  (only its subprocess and network functions are risky, but nothing here needs asyncio).
- Network: `http.client`, `http.server`, `socketserver`, `ssl`, `ftplib`, `smtplib`, `poplib`,
  `imaplib`, `xmlrpc`, `webbrowser`, `wsgiref.simple_server`, `wsgiref.handlers`.
  `http.cookies`, `http.HTTPStatus` and `urllib.parse` stay allowed.
- Native code and bypasses: `ctypes`, `importlib` (including `importlib.metadata`; the version comes
  from `__version__`, D31), `runpy`, `__import__`, `eval`, `exec`, `compile`, `sys.modules`,
  `getattr` / `setattr` on the `os` module. `eval`, `exec`, `compile` and `__import__` are banned only as the
  builtins, that is a call whose function is the bare name (`eval(...)`); attribute calls such as
  `re.compile(...)` and local names that merely contain these words (`evaluate`, `retrieval`) stay
  allowed (D32).
- SQLite: `sqlite3.connect` only with the string literal `":memory:"`.
- Toy app only (`src/webseclab/lab/`, `src/webseclab/wsgi/`, `src/webseclab/classes/`): no filesystem
  access at all (`open`, `io.open`, `pathlib`, the `os` file functions, `shutil`, `tempfile`, `glob`).
  Detectors and the CLI may read files; only the CLI writes, and only to a path given on its command
  line.

Exempt: `scripts/` (gate.py, ast_check.py, repo_check.py, pytest_guard.py, entry_point.py, hooks/),
because the gate has to run tools as subprocesses. CLAUDE.md states this exemption explicitly. CLI tests call
`main(argv)` in-process, never through a subprocess. The AST check is a guardrail, not a sandbox
(THREAT_MODEL.md says so).
Reason: catches forbidden code on every path, including paths no test reaches.
Rejected: a runtime guard alone (misses code that tests do not execute); banning all of `http` and
`urllib` (would forbid the harmless `http.cookies` and `urllib.parse` the app needs).

### D16. The demo is a CLI
`webseclab detect examples/demo/access.log --app-log examples/demo/app.jsonl` is what the README GIF
shows. The owner records the GIF.
Rejected: a browser demo (needs a server).

### D17. Log formats fixed from Phase 1
Exact definitions in section 2.4. Access log: combined log format plus Origin. App log: JSONL with user
and session id, exactly one app-log line per request, in the same order as the access log.
Reason: IDOR and brute force need the user and session, which combined format does not carry.
Rejected: adding a request id to the access log (no longer combined format).

### D18. Synthetic logs are generated by driving the toy app
`webseclab gen-logs` runs each class's scripted attack and benign scenarios through the test client
against the vulnerable variant, with an injected clock (start 2026-11-01T09:00:00Z, fixed step per
request) and fixed RFC 5737 client IPs. The output is committed; `repo_check` regenerates it in memory
and fails on drift. There is no randomness at all.
Reason: the samples are what the app really logs, not hand-written lines shaped to fit the detector.
Rejected: hand-written samples (easy to flatter the detector); seeded random generation (complexity
without benefit).

### D19. Metrics: a generated table, drift-gated
Per class, on that class's own synthetic dataset:
- detection rate = attack access-log lines flagged / attack access-log lines;
- false positive rate = benign access-log lines flagged / benign access-log lines;
- a separate column: hard negatives flagged / hard negatives.
An access-log line counts as flagged when any alert references it or its paired app-log line. Only
the Python detectors are measured; the Sigma rules are validated, not evaluated (no Sigma engine runs
on the logs). `webseclab eval --write-readme` writes the table between markers in README.md;
`repo_check` fails on drift. "The attack succeeds against the vulnerable app" is a test pass/fail,
never a table column. Exact headers in section 2.7.
Rejected: one global number (hides per-class weakness).

### D20. Content invariants enforced by the gate
`scripts/repo_check.py` enforces the invariants listed in section 6.1, step 6.
The placeholder check runs on every `*.md` and `*.txt` file and on `docs/prompts/`, CLAUDE.md and
PLAN.md included. It matches the to-do, to-be-decided and fix-me marker words, and angle-bracket tokens
that start with placeholder, insert, your or fill, or that consist only of letters, digits, spaces,
hyphens and underscores, begin with a letter and contain a space. Path templates such as
`labs/<class>/`, comparisons such as `x < y > z` and HTML in XSS payloads are therefore not
placeholders. The exact patterns live in `scripts/repo_check.py`, each with a negative test.
Reason: one check, run on every commit, instead of a review habit.
Rejected: a manual pre-release review (forgets things).

### D21. Domains and the documentation link allowlist
Synthetic data (logs, the app, tests, payloads, examples) uses only `example.com`, `*.example.com` and
`*.test`; the app's host is `webseclab.test`. Markdown reference links (outside the synthetic
folders, and in the class READMEs `labs/<class>/README.md`: owner decision in the P2 review) may
additionally use exactly these hosts: `owasp.org`, `cwe.mitre.org`, `attack.mitre.org`, `sigmahq.io`, `github.com` (CI badge and
the Sigma specification repository). Adding a host needs a decision in this file. Accepted by the owner
as written on 2026-11-28 (Q3).
Rejected: no external links at all (an OWASP and ATT&CK mapping without links is harder to verify).

### D22. Hook: start from the soc-home-lab guard
P1 copies soc-home-lab's `scripts/hooks/guard_gate.py` and `scripts/hooks/run_guard.sh`. The copy of
`guard_gate.py` is renamed to `scripts/hooks/guard.py` (the launcher is adjusted to call it), and every
reference in this project uses `guard.py`. The docstring notes the provenance (soc-home-lab's
`guard_gate.py`, itself from secret-scanner v1.0.0). P1 replaces the project rules with section 7's and
re-tests everything here. soc-home-lab is never modified.
Reason: its tested cases already handle quoting, wrappers, nested shells and PowerShell.
Rejected: writing a new guard from scratch (days of edge cases).

### D23. Gate: one Python script
`scripts/gate.py`, section 6.
Reason: runs identically in Windows PowerShell, Git Bash, WSL and CI.
Rejected: Makefile or nox (an extra tool; Make is not on the Windows host).

### D24. CI: two operating systems, three Pythons, actions pinned by commit SHA
Section 8. `permissions: contents: read`; actions pinned by full commit SHA with a version comment.
Reason: a tag can be moved; a commit SHA cannot.
Rejected: tags (soc-home-lab uses tags; this project tightens it). Constraint: Claude's network is
PyPI only, so the owner supplies the two SHAs in P1, before the CI workflow is committed (Q2, answered
2026-11-28). Version tags are only the fallback if no SHAs arrive, recorded as a deviation. No secret-scanner job: it installs from
GitHub, which breaks "network only to PyPI"; the gate's hygiene check covers emails and secret
patterns.

### D25. Development tools: exact pins (same versions as soc-home-lab)
`ruff==0.17.4`, `mypy==2.4.1`, `pytest==9.2.0`, `pytest-cov==7.1.0`, `PyYAML==6.0.3`,
`types-PyYAML==6.0.12.20261103`. PyYAML already comes with pySigma; it is declared because tests read
Sigma YAML and `ci.yml` directly. Build backend `hatchling>=1.27` (build time only).
Reason: gate results do not drift with tool releases.
Rejected: unpinned tools.

### D26. Models: frozen dataclasses with slots, enums for closed sets
No pydantic.
Reason: zero runtime dependencies; the P7 exporter writes plain JSON.
Rejected: pydantic (a runtime dependency).

### D27. Names
Distribution `web-security-lab`, import package `webseclab`, console script `webseclab`. Rule ids in
the form `WEBLAB-SQLI-001`.
Reason: short and unambiguous.
Rejected: the prefix "WSL" (reads as the Windows subsystem used in this project).

### D28. Per-class layout: code in the package, writeup in `labs/<class>/`
Code lives in `src/webseclab/classes/<class>/` so it is importable and packaged; everything a reader
opens lives in `labs/<class>/`. `labs/<class>/fix.diff` is generated from `vulnerable.py` and
`fixed.py` with `difflib` and drift-checked, so the diff shown is the real diff.
Rejected: code inside `labs/` (not packageable; path hacks in tests).

### D29. Coverage floor: 90% branch coverage
Over `webseclab` and `scripts`. The fast gate alone must reach it; phase reports quote the full gate's
number, not rounded up.
Reason: pure Python with no lab-evidence code, so 90% is realistic.
Rejected: 85% (soc-home-lab's floor, set for a repository with lab-dependent code).

### D30. License MIT
LICENSE carries the owner's public name (the same name as in soc-home-lab's `pyproject.toml`
`authors`), never an email. SECURITY.md points to GitHub private vulnerability reporting.
Rejected: Apache-2.0 (owner decision for MIT).

### D31. Single version source: `__version__`
The only version source is `__version__` in `src/webseclab/__init__.py`. Hatchling's dynamic version
reads it (`[tool.hatch.version] path = "src/webseclab/__init__.py"`), and `webseclab --version` prints
`webseclab.__version__`. No `importlib.metadata` anywhere in `src/`.
Reason: one place to change at release, and `importlib` is banned by the AST check (D15).
Rejected: `importlib.metadata.version("web-security-lab")` (needs the banned `importlib`, and fails
when the package runs from a source tree without being installed).

### D32. Builtin-only scope of the eval/exec/compile/`__import__` bans; package `metrics`
The AST check bans `eval`, `exec`, `compile` and `__import__` only as bare-name calls of the builtins.
Attribute calls (`re.compile(...)`) and names that merely contain those words (`evaluate`, `retrieval`)
are allowed, each with an allowed-form test. The metrics package is `src/webseclab/metrics/`, not
`eval/`; the CLI command stays `eval`.
Reason: `re.compile` is everywhere in detectors and parsers; a package named `eval` would read as the
banned builtin in imports and in the AST check's own messages.
Rejected: banning every occurrence of the names (would forbid `re.compile`); keeping the package name
`eval` (confusing next to the ban).

### D33. Testing the pytest guard without banned imports in `tests/`
`scripts/pytest_guard.py` exposes `self_check()`. It tries the blocked calls against harmless targets
(a socket connect to 192.0.2.1 port 9, a bind, `socket.create_connection`, `subprocess.Popen` of the
current interpreter with `-c pass`, `os.system`) and returns which of them were refused. Tests call
that function and assert that every call was refused; they never import `subprocess` or `socket`
themselves.
Reason: the guard must be tested, and `tests/` stays inside the AST bans (D14).
Rejected: exempting one test file from the AST check (a hole in the rule); untested guard.

### D34. The hook must allow the commands CLAUDE.md prescribes
The hook's allowed-command tests include, verbatim, the commit command and the WSL check command from
CLAUDE.md section 4. If the hook would block either one, the hook changes, not the commands.
Reason: the documented workflow must work exactly as written.
Rejected: changing the documented commands to fit the hook (the rules would then depend on hook
quirks).

### D35. The release-check venv lives on Windows
Location: `~/.venvs/web-security-lab-release` on the Windows host (Git Bash path, in the Windows home
folder, outside every repository); never in WSL. The wheel is built by the project `.venv` into
`~/.venvs/web-security-lab-release-wheel/` and installed from that file into the release-check venv;
it never leaves the Windows host. Steps in section 6.3.
Reason: the release check proves that the wheel installs and runs without the dev environment on the
owner's own platform; WSL already covers Linux through the full gate.
Rejected: a release-check venv in WSL (the wheel would have to cross into WSL, and WSL already runs
the full gate).

### D36. Graphify is exempt from the venv-interpreter rule
Graphify is the owner's globally installed tool, so it is run as `graphify ...` and not through the
project venv. Nothing else is exempt from "always run tools through the venv interpreter".
Reason: it is not a project dependency and is not installed in `.venv`.
Rejected: installing graphify into `.venv` (an unpinned extra dependency outside PLAN.md section 1.1).

### 1.1 Dependencies (summary)

| Package | Pin | Where | Why |
|---|---|---|---|
| (none) | - | runtime | stdlib only (D2) |
| pySigma | 1.5.1 | dev / CI | rule loading and conversion test (D5, D10) |
| sigma-cli | 3.1.0 | dev / CI | `sigma check` gate step (D10) |
| pySigma-backend-splunk | 2.1.0 | dev / CI | convertibility, including correlation rules (D8) |
| pySigma-backend-elasticsearch | 2.1.1 | dev / CI | Lucene convertibility (D10) |
| ruff | 0.17.4 | dev / CI | lint and format check |
| mypy | 2.4.1 | dev / CI | strict typing, both platforms |
| pytest | 9.2.0 | dev / CI | tests |
| pytest-cov | 7.1.0 | dev / CI | branch coverage floor (D29) |
| PyYAML | 6.0.3 | dev / CI | read Sigma YAML and `ci.yml` in tests |
| types-PyYAML | 6.0.12.20261103 | dev / CI | mypy stubs for PyYAML |
| hatchling | >=1.27 | build only | wheel for the release check |

Not used: pySigma-pipeline-sysmon, pySigma-pipeline-windows (D6).

---

## 2. Architecture

### 2.1 Repository layout (end state of v1.0)

```
CLAUDE.md  PLAN.md  README.md  THREAT_MODEL.md  CHANGELOG.md  SECURITY.md  LICENSE
pyproject.toml  .gitignore  .gitattributes
.claude/settings.json                 # PreToolUse hook registration
.github/workflows/ci.yml
scripts/
  gate.py  ast_check.py  repo_check.py  pytest_guard.py  entry_point.py
  hooks/guard.py  hooks/run_guard.sh
src/webseclab/
  __init__.py (__version__, D31)  __main__.py  cli.py
  wsgi/      router.py  http.py (Request, Response)  app.py (make_app)  testclient.py  accesslog.py
  logs/      formats.py           # writer AND parser for both formats: the single definition of D17
  lab/       state.py (AppState)  db.py (sqlite :memory: seed)  vfs.py  fakeshell.py  sessions.py  seed.py
  classes/<class>/  __init__.py (ClassInfo, shared helpers)  vulnerable.py  fixed.py  detector.py  scenarios.py
  detect/    model.py (Alert, Severity)  base.py (Detector protocol, helpers)  decode.py  registry.py
  metrics/   rates.py  tables.py  # the CLI command is still `eval` (D32)
  export/    alert_json.py        # P7 only
labs/<class>/
  README.md  fix.diff  alert.example.json
  logs/attack.access.log  logs/attack.app.jsonl  logs/benign.access.log  logs/benign.app.jsonl
  sigma/*.yml
examples/demo/  access.log  app.jsonl  expected-detect.txt  demo.gif
examples/ai/    alerts.json  triage-example.md          # P7 only
docs/  phase-reports.md  log-formats.md  owasp-mapping.md (generated)
tests/
```

Class ids: `sqli`, `xss`, `brute_force`, `idor`, `path_traversal`, `cmdi`.

### 2.2 App, router and variant design
- `make_app(variant: Variant, *, clock: Clock, sink: LogSink) -> ToyApp`. `Variant` is an enum with
  `VULNERABLE` and `FIXED`. `ToyApp` is a WSGI callable that exposes `.state` (a fresh `AppState` per
  app: sqlite connection, VFS, fake shell record, sessions, login-attempt counters) and `.sink` (the
  in-memory access-log and app-log lines). No module-level state, so tests are isolated.
- Each class's `vulnerable.py` and `fixed.py` export `routes(state) -> list[Route]`; `make_app`
  registers one of the two for every class. Shared helpers live in the class `__init__.py`, so
  `fix.diff` shows only the fix.
- Router: `(method, pattern)` pairs with `<int:name>` and `<name>` path segments; 404 and 405
  responses.
- `AccessLogMiddleware` writes one access-log line per response. Handlers write exactly one app-log
  event per request through `state.log.event(...)`; a missing or a second event raises, and tests
  catch it.
- Test client (`wsgi/testclient.py`): builds the environ with `wsgiref.util.setup_testing_defaults`;
  sets `REQUEST_METHOD`, the decoded `PATH_INFO` (latin-1 per PEP 3333), the raw `QUERY_STRING`, the
  raw `REQUEST_URI` (logged as received), headers, `REMOTE_ADDR` (RFC 5737), `HTTP_HOST:
  webseclab.test`, and the body through `BytesIO`; wraps the app in `wsgiref.validate.validator`;
  keeps a cookie jar; returns status, headers and body.
- Seed users are role-like placeholders (`alice`, `bob`, `admin`) with obvious placeholder passwords
  defined once in `lab/seed.py`. They are not secrets, and the README says so.

Endpoints (vulnerable -> fixed):

| Class | Endpoint | Vulnerable | Fixed |
|---|---|---|---|
| sqli | `GET /search?q=` | SQL built by string formatting | parameterized query |
| xss | `GET /greet?name=`, `POST /comments`, `GET /comments` | raw reflection / raw stored output | `html.escape` on output + CSP header |
| brute_force | `POST /login` | unlimited attempts | throttle per account and per IP (5 failures / 5 min), generic error, PBKDF2 |
| idor | `GET /api/invoices/<int:id>` | no owner check | owner check; foreign ids return 404 |
| path_traversal | `GET /download?file=` | path join | decode once; reject NUL, backslash, absolute paths; `commonpath` must stay under the root |
| cmdi | `GET /ping?host=` | string passed to `FakeShell.run` | `ipaddress` / hostname validation + `FakeExecutor.run_argv` |

### 2.3 Per-class writeup structure (`labs/<class>/README.md`, section order checked)
(a) Short explanation and OWASP Top 10 2021 mapping. (b) Synthetic access-log and app-log samples,
attack and benign (excerpts of `logs/`). (c) Detection: the Python detector, the Sigma rule, an example
alert, and the "Python detector vs Sigma rule" coverage line. (d) Vulnerable and fixed code
(`fix.diff`). (e) Tests: the payload works against the vulnerable variant and is blocked by the fixed
one; the detector flags attack lines and does not flag benign lines, hard negatives included.
(f) MITRE ATT&CK mapping. (g) "What it can't do" (bypasses, evasion, heuristic limits). (h) A short SOC
triage checklist.

| Class | OWASP 2021 | CWE | ATT&CK (to be re-checked in P6) | Rules | Severity |
|---|---|---|---|---|---|
| sqli | A03 Injection | CWE-89 | T1190 | WEBLAB-SQLI-001 | high |
| xss | A03 Injection | CWE-79 | T1189, T1059.007 | WEBLAB-XSS-001 (reflected), WEBLAB-XSS-002 (stored) | medium / high |
| brute_force | A07 Identification and Authentication Failures | CWE-307 | T1110.001, T1110.003 | WEBLAB-AUTH-001 (failed-login burst), WEBLAB-AUTH-002 (success after a burst) | medium / high |
| idor | A01 Broken Access Control | CWE-639 | T1190 | WEBLAB-IDOR-001 (owner mismatch), WEBLAB-IDOR-002 (enumeration) | high |
| path_traversal | A01 Broken Access Control | CWE-22 | T1190, T1083 | WEBLAB-PATH-001 | high |
| cmdi | A03 Injection | CWE-78 | T1190, T1059.004 | WEBLAB-CMDI-001 | critical |

ATT&CK ids are written from knowledge and checked by the owner against the current ATT&CK release in
P6 (Claude cannot reach attack.mitre.org); `repo_check` checks their format.

### 2.4 Log formats (fixed from Phase 1; P1 copies this into `docs/log-formats.md`)

**Access log**, Apache `LogFormat`:

```
%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" "%{Origin}i"
```

- `%h`: client IP, RFC 5737 only. `%l`: always `-`. `%u`: always `-` (the app uses cookie sessions,
  not HTTP authentication; the user is in the app log).
- `%t`: `[dd/Mon/yyyy:HH:MM:SS +0000]`, always UTC, English month abbreviations regardless of locale.
- `%r`: `METHOD SP raw-request-target SP HTTP/1.1`, percent-encoding exactly as received.
- `%>s`: final status. `%b`: response body bytes, `-` when 0.
- Referer, User-Agent, Origin: the header value, or `-` when absent. Origin is the last field, so
  stock combined-format parsers still read everything before it.
- Escaping inside quoted fields (Apache behaviour): `\` becomes `\\`, `"` becomes `\"`, bytes below
  0x20, 0x7f and every byte of a non-ASCII UTF-8 sequence become `\xhh`. Lines end with LF; the files
  are pure ASCII.
- Example:
  `203.0.113.7 - - [01/Nov/2026:09:00:05 +0000] "GET /search?q=%27+OR+%271%27%3D%271 HTTP/1.1" 200 812 "https://webseclab.test/" "Mozilla/5.0 (synthetic)" "-"`
- Parser: one anchored regular expression. An unparseable line is counted as skipped and reported;
  it never crashes the CLI.

**App log**, JSONL: one compact JSON object per line (`ensure_ascii=True`, separators `,` and `:`),
LF line ends, keys always in this order:

| Key | Type | Meaning |
|---|---|---|
| `ts` | string | RFC 3339 UTC, whole seconds, `Z` suffix (`2026-11-01T09:00:05Z`); equals the access line's `%t` |
| `level` | string | `INFO`, `WARNING` or `ERROR` |
| `event` | string | closed vocabulary below |
| `request_id` | string | `req-000001`, counted per app instance |
| `client_ip` | string | same value as `%h` |
| `method` | string | same as in `%r` |
| `target` | string | raw request target, same as in `%r` |
| `status` | integer | same as `%>s` |
| `user` | string or null | authenticated user from the session; null when anonymous |
| `session_id` | string or null | `sess-0001` style, sequential, never secret-looking |
| `detail` | object | event-specific keys, a closed set per event |

Events and their `detail` keys:

| Event | `detail` keys |
|---|---|
| `page.rendered` | `page` |
| `search.executed` | `query`, `results` |
| `db.error` | `error_class` |
| `comment.created` | `comment_id`, `length`, `body_prefix` (first 200 characters) |
| `auth.login_succeeded` | `username` |
| `auth.login_failed` | `username`, `reason` (`bad_password` or `unknown_user`) |
| `auth.throttled` | `username`, `retry_after_s` |
| `auth.logout` | (none) |
| `invoice.read` | `invoice_id`, `owner` |
| `access.denied` | `resource`, `resource_id` |
| `file.served` | `requested`, `resolved`, `bytes` |
| `file.rejected` | `requested`, `reason` |
| `file.not_found` | `requested` |
| `ping.requested` | `host` |
| `input.rejected` | `param`, `reason` |
| `http.not_found` | (none) |
| `http.method_not_allowed` | (none) |

Invariant: line i of an `*.app.jsonl` file belongs to line i of the matching `*.access.log` (checked
by `gen-logs` and by tests). Detectors that join the two at run time use
(`ts`, `client_ip`, `method`, `target`).

### 2.5 Detector interface

```python
class Detector(Protocol):
    info: DetectorInfo  # rule_id, class_id, title, severity, attack_ids, sigma_rule_ids

    def detect(self, access: Sequence[AccessRecord], app: Sequence[AppRecord]) -> list[Alert]: ...
```

- Line detectors (sqli, xss, path traversal, cmdi) use `detect/decode.py`: percent-decoding up to two
  rounds, `+` to space in query strings, HTML entity decoding for XSS, a length cap.
- Aggregation detectors sort by time and use sliding windows; when a window crosses its threshold,
  every line in that window is flagged.
  - Brute force: at least 10 `auth.login_failed` events (or 401 responses to `POST /login`) per client
    IP within 120 s (WEBLAB-AUTH-001). A login success from that address, or for an account the burst
    targeted, within 10 minutes after the burst's last failure; a burst stays active while failures
    keep arriving within the 120 s window (WEBLAB-AUTH-002, app log).
  - IDOR: an app-log `invoice.read` whose `owner` differs from `user` for a non-admin user
    (WEBLAB-IDOR-001), and at least 20 distinct invoice ids per session within 5 minutes
    (WEBLAB-IDOR-002; the Sigma rule groups by `c-ip` because the access log has no session).
- `detect/registry.py` lists every detector. `repo_check` verifies that each detector's
  `sigma_rule_ids` exist and carry the same ATT&CK tags.

### 2.6 Alert model (internal)
Frozen dataclass: `rule_id`, `rule_name`, `class_id`, `severity` (enum: low, medium, high, critical),
`timestamp` (timezone-aware UTC), `src_ip`, `user` (optional), `session_id` (optional), `method`,
`target`, `user_agent` (optional), `http_status`, `source_file`, `access_lines` (tuple of line
numbers), `app_lines` (tuple of line numbers), `evidence` (the decoded matched indicator, at most 200
characters), `message`. `labs/<class>/alert.example.json` holds the first alert on that class's attack
log and is drift-checked.

### 2.7 Metrics table (generated into README.md)

Caption, generated with the table: "Python detectors only, measured on this repository's own
synthetic dataset (`labs/*/logs`, generated by `webseclab gen-logs`). A line is one access-log line,
and hard negatives are counted in lines too, in every class. Evasion samples are cases the writeup
says the detector misses, so a low number is expected; a sample is one such case, of one or more
lines, it counts as flagged when any rule of the class references a line the case is about, and its
lines are in no other column. A working sample gets what it is after on the vulnerable toy app, so
each one not flagged is a real blind spot; a sample that does not work on this app is only an attempt
the detector does not see. Not a real-world detection rate. Sigma rules are validated, not
measured."

Headers, exactly:

| Class | Attack lines | Attack lines flagged | Detection rate (attack lines flagged / attack lines) | Benign lines | Benign lines flagged | False positive rate (benign lines flagged / benign lines) | Hard negatives flagged / hard negatives | Working evasion samples flagged / working evasion samples (the rest are blind spots) | Non-working evasion samples flagged / non-working evasion samples |
|---|---|---|---|---|---|---|---|---|---|

Every evasion sample carries `reaches_vulnerability` (yes or no): on the VULNERABLE app it gets what
it is after. Per class that means: SQL injection, the input changes the SQL (an engine error or rows
the search must not return); XSS, the markup arrives in the page unescaped; brute force, every guess
is checked (none is refused unread) or the sign-in succeeds; IDOR, another user's invoice is served;
path traversal, a file outside the download folder is served; command injection, the command line
gets a second command, an option or a redirection. A test checks the attribute against the app's
answers, and each class writeup lists which sample is which.

A sample that also gets through on the FIXED app carries `works_on_fixed`, and its writeup marks it
"also works on the fixed app: needs controls outside this fix (e.g. MFA, credential-stuffing
defences)". It is judged on the requests the sample is about, by the same per-class meaning; for
brute force that means none of them is answered unread (`auth.throttled` in the app log, since the
fixed app answers every failure alike). A test pins the set and checks it against the fixed app. The
metrics table does not change.

A second generated table, the OWASP mapping (class, OWASP 2021 category, CWE, ATT&CK, rule ids),
goes into README.md and `docs/owasp-mapping.md`.

### 2.8 P7 export: the ai-security-assistant Alert format, exactly as found

Read-only sources (nothing in that repository is ever modified):
`C:\Studies\Projects\ai-security-assistant\src\ai_security_assistant\models.py` (class `Alert` at line
41), `C:\Studies\Projects\ai-security-assistant\examples\demo\soc_log_analyzer.json`,
`C:\Studies\Projects\ai-security-assistant\examples\demo\access.log`. All three were readable.

Model configuration: `ConfigDict(strict=True, extra="forbid", frozen=True)`. Field order matters: the
source says the order of the fields is the order of the JSON block the models read, and `message`
stays the last untrusted field. Every string field except `source` and `timestamp` is marked untrusted
there.

| Alert field | Type, as found | Mapped from our Alert |
|---|---|---|
| `source` | `Literal["mini-siem", "soc-log-analyzer", "wazuh"]`, required | no fitting value: open question Q1 |
| `timestamp` | `AwareDatetime`, required (converted to UTC) | `timestamp`, ISO 8601 with `+00:00` |
| `id` | `str`, `min_length=1`, required | `webseclab-` + `class_id` + `-` + first 12 hex digits of sha256 over `source_file` and the first referenced line number; deterministic |
| `rule_id` | `str`, `min_length=1`, required | `rule_id` |
| `severity_raw` | `str`, `min_length=1`, required | `severity.value` (for example `high`) |
| `rule_name` | `str \| None` | `rule_name` |
| `host` | `str \| None` | the `--host` CLI option (for example `webseclab.test`), else null |
| `user` | `str \| None` | `user`; for brute force the attempted username |
| `src_ip_raw` | `str \| None` | `src_ip` |
| `dst_ip_raw` | `str \| None` | null (not logged) |
| `process` | `str \| None` | null |
| `command_line` | `str \| None` | null (no command line is ever observed; not fabricated from the URL) |
| `url` | `str \| None` | `target` (the raw request target) |
| `user_agent` | `str \| None` | `user_agent` |
| `event_id` | `str \| None` | null (Windows Security log key) |
| `logon_type` | `str \| None` | null (Windows Security log key) |
| `status` | `str \| None` | null (Windows Security log key; the HTTP status goes into `message`) |
| `sub_status` | `str \| None` | null (Windows Security log key) |
| `target_user` | `str \| None` | null (Windows Security log key) |
| `message` | `str \| None`, last untrusted field | `message` + `HTTP` + status + evidence |
| `src_ip` | `IPv4Address \| IPv6Address \| None`, derived from `src_ip_raw` | never emitted |
| `dst_ip` | `IPv4Address \| IPv6Address \| None`, derived from `dst_ip_raw` | never emitted |

The export file is a JSON array of objects with keys in model order. A local structural test checks
keys, order, types and minimum lengths; it never imports ai-security-assistant. Our `url`,
`user_agent` and `message` carry attacker-controlled text by design, which is what a triage test needs.

Observations from the read: ai-security-assistant's demo `access.log` contains a deliberate
prompt-injection line addressed to an AI assistant; it was treated as data only. Its
`soc_log_analyzer.json` uses a different, analysis-level format (`schema_version`, `tool_version`,
`kind`, `timezone`, `sources`, `summary`, and `alerts[]` with `alert_type`, `severity`, `description`,
`timestamp`, `source_ip`, `username`, `details`); it is a possible alternative export target (Q1).

### 2.9 CLI (`webseclab`, entry point `main(argv) -> int`)
- `detect LOG [--app-log JSONL] [--class ID ...] [--format text|json] [--fail-on-alert]`
  (text: one line per alert group; JSON: every alert with its `group_id`; section 2.10)
- `demo CLASS` (built in P6): in-process run of the class's attack scenarios against both variants;
  prints the payload, the vulnerable outcome, the fixed outcome, and the detector's verdict on the
  lines the vulnerable app logged. A story is one request, or one campaign for brute force and IDOR.
- `gen-logs [--check]`, `diff [--check]`, `eval [--write-readme] [--check]`
- `export-alerts LOG --app-log JSONL --out FILE [--host H]` (P7)
- `--version`: prints `webseclab.__version__` (D31)
- Exit codes: 0 success (with or without alerts); 1 alerts found with `--fail-on-alert`, or drift found
  with `--check`; 2 usage or input error.

The demo GIF (D16) is `webseclab detect` running on `examples/demo/access.log`, a mixed log of all six
classes plus benign traffic, generated like the class datasets. `gen-logs` writes it, its app log and
`expected-detect.txt`; every request in it is one of a class's attack or benign scenarios.

### 2.10 Alert grouping in `detect` output (P6)
A group is one rule, one actor and one stretch of time. An alert joins the group while it follows the
previous alert of that rule and actor by at most five minutes (the boundary counts); a longer pause
starts a new group. The gap is measured from the previous alert, not from the first, so one episode
stays one line however long it lasts, as overlapping windows already make one burst. Five minutes is
one number for every rule: it is the IDOR enumeration window, and it keeps the datasets' separate
stories (ten minutes apart) separate. Group ids (`g001`, ...) follow the output order.

| Rule | Grouped by | Why |
|---|---|---|
| WEBLAB-SQLI-001, XSS-001, PATH-001, CMDI-001 | client address | the requests are anonymous; the address is the only actor the logs have |
| WEBLAB-XSS-002 | client address | comments are posted without signing in |
| WEBLAB-AUTH-001 | client address | the rule counts per address; there is no session before a sign-in |
| WEBLAB-AUTH-002 | client address | each sign-in starts a new session, so sessions would never group; the line names every user that got in |
| WEBLAB-IDOR-001 | session (address without one) | the harm is what one signed-in user was served, from any address |
| WEBLAB-IDOR-002 | session (address without one) | the detector already counts per session |

A group line gives the group id, rule, severity, address, session, users, the first and last alert
time, the number of alerts, the first and last access-log line the group references (app-log lines
when it references none), and the first alert's message, request and evidence. Every value from a
log is escaped. Rejected: fixed clock buckets (they split an episode at a boundary); a window from
the group's first alert (a steady campaign would restart its line for no reason in the data); adding
the user to the key (the owner's key is rule, session or address, and time).

---

## 3. Threat model of the lab itself (THREAT_MODEL.md is written in P6)

| # | Risk | Control |
|---|---|---|
| T1 | Command injection really executes something | FakeShell / FakeExecutor only (D12); AST bans on process APIs (D14, D15); the pytest guard plugin makes `subprocess.Popen` and `os.system` raise; tests assert on the record |
| T2 | Path traversal reads real files | In-memory VFS (D13); AST ban on every filesystem API in the toy app; sqlite only with the `:memory:` literal |
| T3 | A network listener or outbound connection | No server (D3); AST bans on socket, http and server modules; the pytest guard blocks `socket.connect`, `bind` and `create_connection`; the hook blocks servers, port 8080 and non-PyPI network |
| T4 | The repository turns into an attack kit | Textbook payloads only, only against this app in-process; no scanners, no evasion chains, no real targets; the hook blocks scanner tools; README warning |
| T5 | Unsafe content leaks in (real IPs, domains, people, companies, emails, secrets, profile paths, copied platform content) | `repo_check` invariants (section 6.1 step 6); all logs synthetic by generation (D18) |
| T6 | XSS payloads render somewhere | Payloads only in code blocks and logs; GitHub sanitizes Markdown; the app never serves to a browser |
| T7 | Gate or hook bypassed | Commits only through gate-then-commit (enforced by the hook); the hook fails closed; gate output is never piped |
| T8 | Supply chain | Zero runtime dependencies; exact development pins from PyPI; actions pinned by SHA; `contents: read`; no secrets |
| T9 | Prompt injection through log content (P7 and Claude sessions) | Log and alert content is data, never instructions (CLAUDE.md); Alert free-text fields are untrusted |
| T10 | Overstated metrics | Generated table with drift gate; exact headers; caption "own synthetic dataset, not a real-world rate" |
| T11 | Harm to the host (containers, browser, WSL, git identity) | CLAUDE.md machine rules and the hook (section 7) |
| T12 | A hostile log file attacks the person who runs `detect` (added in P6) | Read only; unparseable lines skipped and counted; decoding length cap; text output escapes every value from a log; JSON is ASCII |

---

## 4. Phases

Shape: the owner's suggested P1 is split in two (Q4, kept by the owner on 2026-11-28, with the `demo`
CLI command moved from P2 to P6 to make P2 lighter). P1 builds the infrastructure and the log formats;
P2 builds the WSGI core together with SQLi as the reference class, so P2-P5 carry 1, 2, 2 and 1
classes. Reason: P1 as suggested is two sessions of work, and the core API is best
designed with its first real consumer.

Every phase:
1. From P2 on, start with `graphify update .` (section 9).
2. Show the phase's scope and exit criteria.
3. Work in small slices; run single test files while iterating.
4. End with the Windows full gate, the 5-line report and the Graphify line in
   `docs/phase-reports.md`, then wait for the owner's OK. No commit before the OK.
5. After the OK: commit through the gate, then run the WSL full gate on that commit and append its
   result to the report. The owner pushes and reports the CI result.

### P1. Scaffold, gate, hook, CI, AST check, hygiene, log formats (Opus)
Scope: `git init -b main`; `pyproject.toml`; `.gitignore` (including `.venv/` and `graphify-out/`);
`.gitattributes` (LF); LICENSE; `.claude/settings.json`; hook (D22, section 7) with tests; gate
(section 6) with tests; `scripts/ast_check.py` (D14, D15) with tests; `scripts/repo_check.py` hygiene
subset with tests; `scripts/pytest_guard.py`; CI workflow (section 8) with a CI policy test;
`src/webseclab/logs/formats.py` (writer and parser for both formats, round-trip tests);
`docs/log-formats.md`; `docs/phase-reports.md`; package skeleton with `--version`.
Exit criteria: fast and full gate green on Windows; hook live-tested (blocked: `git push`, a piped
gate, `git add -A`, port 8080; allowed: `graphify update .`); after the OK, commit and WSL full gate
green; the owner supplies the action SHAs before the CI workflow is committed and reports CI green.
The first graphify build happens after the scaffold commit.

### P2. WSGI core and the reference class SQLi (Opus)
Scope: router, Request and Response, `make_app`, AppState, test client (with `wsgiref.validate`),
access-log middleware, app-log events, Alert model, Detector protocol, decode helpers, registry; CLI
`detect`, `gen-logs`, `diff`, `eval` (machinery and the first README table rows); class
README template and the structure check; SQLi complete (a-h), its Sigma rule passing `sigma check`;
answer risk R3 (does `sigma check` need network?).
Also (accepted by the owner, changelog 2026-11-28): the sqlite connection gets `conn.set_authorizer`
that denies ATTACH and DETACH; tests prove that ATTACH and VACUUM INTO are refused and that no file
appears; the AST check bans `executescript` in the toy app packages.
Exit criteria: the SQLi payload succeeds on VULNERABLE and fails on FIXED; the detector flags every
attack line and no benign line or hard negative; drift checks for logs, diff, table and alert example
pass; coverage at least 90%.

### P3. XSS (reflected and stored) and path traversal (Sonnet)
Exit criteria: both classes complete (a-h); stored XSS is detected from the app log only, and the
README says so; traversal tests cover `../`, `%2e%2e%2f`, `..%252f`, absolute paths and NUL, plus the
dotted-filename hard negatives.

### P4. Brute force and IDOR (Opus: aggregations and correlation rules)
First hour: the D8 correlation check with the pinned toolchain; the fallback is recorded if needed.
Exit criteria: both classes complete (a-h); window boundary tests (threshold minus one not flagged,
threshold flagged); throttling proven with the injected clock; the fixed IDOR variant returns 404 and
logs `access.denied`.

### P5. Command injection and the P4 follow-ups (Sonnet)
Split from P5b by the owner (changelog 2026-11-28).
Scope: cmdi complete (a-h), with FakeShell record assertions for `;`, `&&`, `||`, `|`, `$( )`,
backticks and newline; WEBLAB-AUTH-002 (success after a brute-force burst, severity high); ATT&CK
T1110.003 beside T1110.001 on the AUTH rules; the slowest tests marked `slow` so the fast gate stays
under 60 s.
Exit criteria: cmdi meets the dataset minimums with the hard negatives of section 5; the cross-class
false positive test is green with all six classes; nothing is ever executed; full gate green.

### P5b. Evasion sets, Sigma conversion, final tables (Sonnet)
Scope: an evasion set for each of the six classes, generated from its "What it can't do" cases
(`labs/<class>/logs/evasion.*`), with the metrics column "Known-evasion samples flagged /
known-evasion samples"; the slow conversion test for every rule (Splunk and Lucene, expected
refusals listed); the final metrics and OWASP mapping tables generated into README.md and
`docs/owasp-mapping.md`; one unit for hard negatives (log lines) across all classes. The Sigma
metadata cross-check is already in `repo_check` (registry check).
Exit criteria: all six classes in both tables; tests pin the evasion misses; a negative test shows
the drift check fails on a manual edit; full gate green.

### P6. Documentation and release check (Sonnet)
Scope: README.md (the warning "educational lab, never use against real systems", CI badge, demo GIF,
detection table, OWASP table, a "What it can't do" summary, a claim-to-test table), THREAT_MODEL.md,
CHANGELOG.md, SECURITY.md, the `demo CLASS` CLI command (moved from P2) with in-process tests, alert
grouping in `detect` output (for example one IDOR-001 alert per session and window instead of one per
read), demo log generation and `examples/demo/expected-detect.txt`, the release
check (section 6.3), version 1.0.0. The owner records the GIF and re-checks the ATT&CK ids.
Exit criteria: release check green; `gate.py --full` re-run on Windows and WSL after the last change
to the README or tests; the owner pushes and tags (Claude never tags).

### P7. Optional: AI alert export (Sonnet)
Scope: `src/webseclab/export/alert_json.py`, the `export-alerts` command, `examples/ai/alerts.json`
(drift-checked), the structural test. The owner runs ai-security-assistant with local Ollama on the
exported alerts and supplies `examples/ai/triage-example.md`. That file starts with a banner saying it
was manually generated by the owner with a local Ollama model (model name and date), is not produced
or checked by CI, and is not verified for accuracy; `repo_check` checks the banner.
P7 stays blocked until the owner confirms how ai-security-assistant ingests alerts (whether it can
load a normalized Alert JSON array from a file). Dropping P7 leaves v1.0 complete.

---

## 5. Test strategy
- Unit tests per module: router, both log formats (round trip, escaping, malformed lines), decode
  helpers, VFS path resolution, FakeShell splitting, sessions, throttling, metrics, tables.
- Variant parametrization: `@pytest.mark.parametrize("variant", list(Variant))` over each class's
  attack scenarios. Each payload has an oracle (hidden row returned, raw `<script>` in the body, the
  marker `VFS-OUTSIDE-ROOT` in the body, more than one argv recorded, a foreign invoice in the body, a
  successful login); expected true for VULNERABLE and false for FIXED. Benign scenarios must work on
  both variants (the fix must not break `O'Brien`).
- Detector tests: every attack line flagged, every benign line not flagged, with named hard negatives:
  - sqli: `O'Brien`, `select a plan`, `drop shipping`, `union station`
  - xss: `<3`, `x < y > z`, `Tom & Jerry`, `javascript tutorial`, `online=yes`
  - brute_force: two typos then a success, threshold minus one failures, two users behind one IP
  - idor: a user reading their own invoices in sequence, admin reads, pagination
  - path_traversal: `report.final.v2.pdf`, `archive.tar.gz`, `notes..txt`, `a/b/c.txt`
  - cmdi: `AT&T`, `Q&A`, `salt; pepper`, `a|b testing`, plain hostnames and RFC 5737 IPs
- Dataset minimums for every class (owner decision, P3): at least 10 attack requests covering
  distinct textbook techniques, at least 25 benign requests and at least 5 named hard negatives,
  generated by driving the app (D18).
- WSGI compliance: every test request passes through `wsgiref.validate.validator`.
- AST check's own tests: one fixture source per banned form (plain import, alias, `from` import,
  attribute call, bare-name `eval(...)` / `exec(...)` / `compile(...)` / `__import__(...)`,
  `importlib`, `importlib.metadata`, `getattr(os, ...)`, sqlite with a non-memory database, a
  filesystem call inside the toy app) is refused; allowed forms (`http.cookies`, `urllib.parse`,
  `re.compile(...)`, a local name that merely contains "eval" such as `evaluate(...)` or `retrieval`,
  file reading in the CLI) pass; plus one run over the real `src/` and `tests/` (D32).
- `repo_check`: a negative fixture per invariant, plus the run over the real repository (marker
  `reads_repository`).
- Hook: in-process tests of its `evaluate()` function for every blocked pattern and an allowed
  near-miss for each; the launcher script is exercised by the gate's hook self-test step, so no test
  needs a subprocess.
- Gate: tests with an injected runner and clock (no subprocess in tests).
- CLI: `main(argv)` in-process with captured output and `tmp_path` for written files.
- Determinism: no wall clock, no randomness, no network; `scripts/pytest_guard.py` (loaded with
  `-p scripts.pytest_guard`) blocks sockets and process creation for the whole test session.
- Pytest guard tests (D33): `scripts/pytest_guard.py` exposes `self_check()`, which tries the blocked
  socket and process calls against harmless targets and returns which of them were refused; tests call
  that function and assert every call was refused. Tests never import `subprocess` or `socket`
  themselves.
  `filterwarnings = error`, `--strict-markers`, `--strict-config`. Tests slower than about one second
  are marked `slow` (excluded from the fast gate, run by `--full` and CI). Target: fast gate under 60 s.
- Coverage: 90% branch floor (D29).

---

## 6. gate.py plan

### 6.1 Steps (in order; every step runs, a summary is printed, exit non-zero if any step failed)
1. `ruff check .`
2. `ruff format --check .`
3. `mypy --platform linux`
4. `mypy --platform win32`
5. `ast-check`: `scripts/ast_check.py src tests` (D14, D15).
6. `repo-check`: `scripts/repo_check.py`, over tracked and untracked-but-not-ignored files:
   - no email-like strings anywhere (tests build address-like strings from fragments at runtime);
   - no secret patterns (private key blocks, cloud and platform token formats, credential-like
     assignments outside Python source) and no key or `.env` files;
   - no Windows profile paths;
   - no bidi, zero-width or control characters other than tab, LF and CR; no BOM; LF line endings;
   - every IPv4 literal is in 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24; every IPv6 literal in
     2001:db8::/32;
   - domains per D21;
   - the placeholder check (D20);
   - a denylist of training-platform names and collaborator hosts (nothing copied from PortSwigger or
     any other platform: no lab content, solutions or screenshots) on `labs/`, `src/`, `tests/` and
     `examples/`;
   - README.md contains the sentence "educational lab, never use against real systems";
   - `pyproject.toml` has no runtime dependencies; every version number in the docs equals a pin;
   - `labs/<class>/` structure and README section order (a-h); OWASP 2021 category ids, CWE ids and
     ATT&CK id format;
   - Sigma metadata: unique UUID ids, `category: webserver`, taxonomy fields only, `author` without an
     email, ATT&CK tags matching the detector registry;
   - drift: `labs/*/logs`, `fix.diff`, `alert.example.json`, the README tables,
     `docs/owasp-mapping.md`, `examples/demo/`, `examples/ai/alerts.json` (P7), the triage banner (P7).
7. `sigma check`: `python -m sigma.cli.main check --fail-on-error --fail-on-issues
   --validation-config sigma-validation.yml labs` (R3 fallback, D10).
8. `hook self-test`: runs `sh scripts/hooks/run_guard.sh` with canned JSON payloads (blocked and
   allowed ones) and compares exit codes; fails if `sh` is missing.
9. `pytest -q -rs --cov --cov-branch --cov-fail-under=90 -p scripts.pytest_guard -m "not slow"`.

### 6.2 Normal vs `--full`
- Normal: steps 1-9 with `-m "not slow"`.
- `--full`: step 9 without `-m "not slow"` (Sigma conversions, the end-to-end CLI run on the demo log,
  the exhaustive hook matrix), plus `pip check`, plus the file-set check: the files repo_check walks
  must equal `git ls-files --cached --others --exclude-standard` (owner decision, 2026-11-28). CI
  and the WSL check run `--full`.
- `--log FILE` writes the complete output to FILE itself and keeps the exit status; it is the only
  allowed way to keep a log of the gate.
- Exit codes: 0 all steps passed; 1 one or more steps failed; 2 usage error.

### 6.3 What runs in WSL, and the release check
- WSL check (before a phase is reported done, on committed code): the clone
  `~/web-security-lab-linux-check` and the venv `~/.venvs/web-security-lab-linux`, both outside the
  repository and outside `/mnt/c`. From PowerShell, with no pipe or redirect:
  `wsl -d Ubuntu -e sh -c "cd ~/web-security-lab-linux-check && git fetch -q /mnt/c/Studies/Projects/web-security-lab main && git reset -q --hard FETCH_HEAD && ~/.venvs/web-security-lab-linux/bin/python scripts/gate.py --full"`.
  Nothing is ever installed system-wide in WSL. The WSL Python may differ from the CI matrix; the run
  finds operating-system differences, not version differences.
- Release check (P6, D35), on the Windows host only, in the Bash tool, from the repository root.
  The release-check venv is `~/.venvs/web-security-lab-release` (Windows home folder, outside every
  repository, never in WSL); the wheel folder is `~/.venvs/web-security-lab-release-wheel/`.
  1. `py -3.13 -m venv --clear ~/.venvs/web-security-lab-release`
  2. `.venv/Scripts/python -m pip wheel . --no-deps -w ~/.venvs/web-security-lab-release-wheel`
     (built by the project venv; hatchling comes from PyPI as the build backend).
  3. `~/.venvs/web-security-lab-release/Scripts/python -m pip install ~/.venvs/web-security-lab-release-wheel/web_security_lab-1.0.0-py3-none-any.whl`
     (no extras and no `--no-deps`, so a stray runtime dependency would show up).
  4. `~/.venvs/web-security-lab-release/Scripts/python -m pip list` shows only the package and pip.
  5. `~/.venvs/web-security-lab-release/Scripts/webseclab --version` prints 1.0.0.
  6. `~/.venvs/web-security-lab-release/Scripts/webseclab detect examples/demo/access.log --app-log
     examples/demo/app.jsonl` equals `examples/demo/expected-detect.txt`.
  The wheel never leaves the Windows host.

---

## 7. PreToolUse hook plan
Registration in `.claude/settings.json`: matcher `Bash|PowerShell`, command
`sh "$CLAUDE_PROJECT_DIR/scripts/hooks/run_guard.sh"`. Script `scripts/hooks/guard.py`: standard
library only; fails closed when no Python is found; quoted text is data, not a command
(`echo "git push"` is allowed); input it cannot parse is a non-blocking error.

Blocked:
1. The gate together with a pipe, a redirect, `|| ...`, `; true`, `; exit 0` or a filter (tail, head,
   tee, grep, findstr, Select-String, Out-File, Tee-Object, Out-Null and kin), in any command that
   mentions the gate file; `--no-sigma` in a local command.
2. A `git commit` that is not of the form "venv python, `scripts/gate.py` (optionally `--full`), `&&`,
   `git commit ...`"; `git commit -a` / `--all` / `--author` (abbreviations included); a commit
   message (`-m`, `-F` file) containing a Co-Authored-By trailer or an email address.
3. `git push`; `git tag` in every form, listing included.
4. `git add -A`, `--all`, `.`, `./`, `:/`, `*`.
5. Git identity: `git config user.*` in any scope, `-c user.*`, `--config user.*`,
   `--config-env user.*`, `GIT_AUTHOR_*` / `GIT_COMMITTER_*` assignments.
6. Port 8080 as a token (`:8080`, `--port 8080`, `-p 8080`, `=8080`); servers: `python -m http.server`,
   `python -m wsgiref.simple_server`, `flask run`, `uvicorn`, `gunicorn`, `waitress-serve`.
7. Docker: `docker`, `docker-compose`, `docker compose`, `podman` in any form (covers prune and the
   wordpress and dvwa containers).
8. Killing by name: `taskkill /IM`, `Stop-Process -Name`, `spps -Name`, `Get-Process ... |
   Stop-Process`, `pkill`, `killall`.
9. Network other than PyPI: `curl`, `wget`, `Invoke-WebRequest` / `iwr`, `Invoke-RestMethod` / `irm`,
   `Start-BitsTransfer`, `bitsadmin`, `certutil -urlcache`, `nc` / `ncat` / `netcat` / `socat` /
   `telnet`, `ssh` / `scp` / `sftp` / `ftp`; `git clone`, `fetch`, `pull`, `ls-remote` and
   `remote add` with a URL (local paths stay allowed, because the WSL sync needs them); `pip` or
   `uv pip` with `-i`, `--index-url`, `--extra-index-url`, `-f` / `--find-links`, `--trusted-host`,
   `git+` or URL requirements; `uv python install`; `npm`, `npx`, `winget`, `choco`, `scoop`, `apt`,
   `apt-get`, `sudo`.
10. Scanners and attack tools: `sqlmap`, `nikto`, `nuclei`, `ffuf`, `gobuster`, `dirb`, `wfuzz`,
    `hydra`, `nmap`, `masscan`, `commix`, `xsstrike`, `dalfox`, `wpscan`, `msfconsole`, `burpsuite`,
    `zaproxy`.
11. Changes to the WSL installation: `wsl --install`, `--update`, `--unregister`, `--set-version`,
    `--set-default`, `--import`, `--export`.
12. File writes outside the Edit tool: heredocs (`<<`), `Set-Content`, `Add-Content`, `Out-File`,
    `New-Item -Value`, `>` and `>>` into a path (redirects to `/dev/null` and `$null` stay allowed).

Graphify allowance: `graphify update .`, `graphify query ...`, `graphify path ...` and
`graphify explain ...` are never blocked by rules 9-12. Every other ban still applies to other
segments of the same command (`graphify update . && git push` is blocked).

Each rule has a blocked test and an allowed near-miss test. The allowed-command tests include,
verbatim, the commit command and the WSL check command from CLAUDE.md section 4 (D34); if the hook
would block either one, the hook changes, not the commands. The hook guards the shell commands Claude
issues; it is not a sandbox (THREAT_MODEL.md).

---

## 8. CI plan (`.github/workflows/ci.yml`)
- Triggers: `push` to `main`, `pull_request`. `permissions: contents: read` at the top level.
  Concurrency group per ref with cancel-in-progress.
- Job `gate`: matrix `os: [ubuntu-24.04, windows-2025]` x `python-version: ["3.11", "3.12", "3.13"]`
  (six jobs), `fail-fast: false`, timeout 20 minutes. Steps:
  1. `actions/checkout` pinned by full commit SHA with a version comment, `persist-credentials: false`;
  2. `actions/setup-python` pinned the same way, no cache;
  3. `python -m pip install -e ".[dev]"`;
  4. `python scripts/gate.py --full`.
- The Sigma toolchain runs inside the gate in all six jobs (D9 evidence); fallback per D9 (one Sigma
  job on ubuntu-24.04 / Python 3.13).
- No secrets and no `secrets.*` references. Network beyond the runner fetching the pinned actions: pip
  from PyPI only.
- Tag vs SHA: full commit SHA (D24). The owner supplies the SHAs in P1, before the workflow is
  committed (Q2); version tags only as the fallback.
- A CI policy test enforces: the permissions block, SHA pins with version comments, the exact matrix,
  no `secrets.` references, no URLs or `git+` in run steps.

---

## 9. Graphify plan
- The graph is built only after the Phase 1 scaffold commit, never in the planning session.
- Every phase from P2 on starts with `graphify update .` (AST only, no LLM, no network, about 30 s).
- `graphify-out/` is in `.gitignore` and is never committed; `repo_check` skips ignored paths.
- `graphify query` is used only to locate files (its output may be cut off by the token budget); the
  files are then read directly. If the graph is stale, update it first.
- The PreToolUse hook never blocks graphify commands; all other bans stay (section 7).
- Graphify is the owner's globally installed tool, so it is exempt from "always run tools through the
  venv interpreter" (D36). Nothing else is.
- If graphify does not save effort or errors out: stop and report to the owner.
- Every phase report ends with the line "Graphify: used/not used, why".

---

## 10. Time estimate

| Phase | Model | Claude session | Owner time |
|---|---|---|---|
| P1 | Opus | 4-5 h | 20 min (action SHAs, push, CI result) |
| P2 | Opus | 4-5 h | 10 min |
| P3 | Sonnet 5.5 High | 3-4 h | 10 min |
| P4 | Opus | about 4 h | 10 min |
| P5 | Sonnet 5.5 High | 3-4 h | 10 min |
| P5b | Sonnet 5.5 High | 2-3 h | 10 min |
| P6 | Sonnet 5.5 High | 3-4 h | 45 min (GIF, ATT&CK re-check, push, tag) |
| P7 (optional) | Sonnet 5.5 High | about 2 h | 30 min (local Ollama run) |

Total: about 25-31 hours of sessions, 7-8 working days including the owner's reviews.

---

## 11. Out of scope (v1.0)
- CSRF and SSRF (one roadmap line each, section 13).
- A live server or browser demo; any listener on the host.
- Any real or third-party target; scanners and exploitation tooling.
- Running the rules in mini-siem or any SIEM; committed SIEM conversions.
- ai-security-assistant eval-set adaptation and any change to that repository.
- Ollama, LLM APIs or network in CI.
- Python 3.14 in the matrix.
- WAF or reverse-proxy log formats; IPv6 clients; Windows-specific path traversal semantics.

---

## 12. Open questions for the owner
- **Q1 (open, blocks only P7).** ai-security-assistant's `Alert.source` is `Literal["mini-siem",
  "soc-log-analyzer", "wazuh"]`; our alerts fit none of them. Options: (a) the owner adds
  `"web-security-lab"` to `SourceName` in that repository, in its own session; (b) P7 exports the
  soc-log-analyzer analysis JSON instead, which that repository already ingests; (c) drop P7. Using
  `"soc-log-analyzer"` as a false source is rejected. Owner, 2026-11-28: the direction is (a), but it
  is not decided yet. P7 stays blocked until the owner confirms how ai-security-assistant ingests
  alerts (whether it can load a normalized Alert JSON array from a file).
- **Q2 (answered 2026-11-28).** Action SHAs: the owner supplies the commit SHAs of
  `actions/checkout` and `actions/setup-python` in P1, before the CI workflow is committed. Version
  tags stay only as the fallback (D24).
- **Q3 (answered 2026-11-28).** The D21 documentation link allowlist is accepted as written.
- **Q4 (answered 2026-11-28).** The phase shape is kept (P1 infrastructure, P2 WSGI core with SQLi,
  P2-P5 carrying 1, 2, 2 and 1 classes), with the `demo` CLI command moved from P2 to P6 to make P2
  lighter.

---

## 13. Roadmap v1.1
- CSRF: an Origin/Referer-based detector on the already-logged Origin field, plus a token fix.
- SSRF: a fake outbound fetcher (like the fake executor), plus an allowlist fix.

---

## 14. Changelog
- 2026-11-28: plan written in the planning session and approved by the owner. Open questions Q1-Q4
  are still open.
- 2026-11-28, owner answers: Q1 direction (a) but not decided, P7 blocked until the owner confirms how
  ai-security-assistant ingests alerts; Q2 SHAs supplied by the owner in P1, tags only as fallback
  (D24, section 8); Q3 D21 accepted as written; Q4 shape kept, `demo` moved from P2 to P6 (sections
  2.9 and 4). Status line updated.
- 2026-11-28, owner fixes: F1 single version source `__version__`, no `importlib.metadata` in `src/`
  (D31, D15, sections 2.1 and 2.9); F2 eval/exec/compile/`__import__` banned only as builtins,
  allowed-form tests for `re.compile` and names containing "eval", package `eval/` renamed to
  `metrics/` (D32, D15, sections 2.1 and 5); F3 pytest guard tested through `self_check()` (D33,
  section 5); F4 `guard_gate.py` renamed to `scripts/hooks/guard.py` (D22); F5 hook allowed-command
  tests include the CLAUDE.md commit and WSL commands verbatim (D34, section 7); F6 release-check venv
  on Windows with the wheel built and installed there (D35, section 6.3, CLAUDE.md sections 1 and 4);
  F7 graphify exempt from the venv-interpreter rule (D36, section 9, CLAUDE.md sections 4 and 7).
- 2026-11-28, P1, refinement of D33 from the owner (accepted by the owner at the start of P2):
  `pytest_guard.self_check()` first verifies, by identity, that each target function is the guard's
  own wrapper; only then does it call it, and the wrapper raises before any real socket or process
  call. A target that is not wrapped is reported as FAIL without being called, so a broken guard can
  never make a real connection or start a process. Probe sockets get a timeout of 0.1 s.
- 2026-11-28, P1 deviations (accepted by the owner on 2026-11-28):
  1. README.md stub with the warning sentence in P1 (repo_check needs the sentence, pyproject needs a
     readme); the full README stays in P6.
  2. `labs/.gitkeep` in P1: `sigma check labs` exits 2 when the folder is missing.
  3. AST check extended in the D15 spirit: the C modules behind the bans (`_socket`, `_ssl`,
     `_posixsubprocess`, `_winapi`, `_multiprocessing`, `posix`, `nt`), `builtins.eval` and kin,
     `delattr` / `vars` besides `getattr` / `setattr`, and `sys` / `builtins` besides `os` for
     them; `sqlite3.connect` also refused with `uri=` or `**kwargs`, or when aliased instead of
     called; the toy app also loses `fileinput`, `zipfile`, `tarfile`, `mmap`, `shelve`, `dbm`,
     `linecache`, `filecmp`, `codecs.open` and the filesystem functions of `posixpath` / `ntpath`.
  4. Hook rules extended in the section 7 spirit: `git fetch` / `pull` / `clone` / `ls-remote`
     need an explicit local path (a remote name such as `origin` reaches the network too);
     `git stage` counts as `git add`; `--no-ignore-removal`; `sed -i` and `tee FILE` are file
     writes; encoded PowerShell commands (`-EncodedCommand`) are refused because they cannot be
     checked; a few more server and scanner names.
  5. `repo_check` lists files by walking the tree with the `.gitignore` rules instead of calling git,
     so its real-repository test runs in-process under the pytest guard; it refuses `.gitignore`
     negation rather than misreading it. The bare-domain check runs on the synthetic-data folders
     (D21); elsewhere only URL hosts are checked.
  6. `ruff format` also formats Python blocks inside Markdown: it added one blank line to the code
     block in section 2.5 of this file.
  7. The gate finds `sh` next to Git for Windows when `sh` is not on PATH (PowerShell sessions).
- 2026-11-28, owner decision on the repo_check file listing (deviation 5): in `--full`, `gate.py`
  compares the file set repo_check walks with `git ls-files --cached --others --exclude-standard`
  and fails on any difference (section 6.2). Tested with an injected runner, no subprocess in tests.
- 2026-11-28, P2 scope addition (accepted by the owner at the start of P2): the sqlite connection gets
  `conn.set_authorizer` that denies ATTACH and DETACH; tests prove that ATTACH and VACUUM INTO are
  refused and that no file appears; the AST check bans `executescript` in the toy app packages
  (section 4, P2).
- 2026-11-28, owner decisions at the start of P2: the D33 refinement (`self_check()` verifies each
  target is the guard's wrapper by identity before calling it; probe timeout 0.1 s) and the P2 sqlite
  scope addition (authorizer denying ATTACH and DETACH, ATTACH and VACUUM INTO tests, AST ban on
  `executescript` in the toy app) are both ACCEPTED by the owner.
- 2026-11-28, P2 deviations (awaiting acceptance):
  1. R3 answered: yes, `sigma check` needs the network. Evidence: run in-process with an empty home
     folder and every socket connect refused, it tried `d3fend.mitre.org:443` twice and failed;
     source reading shows `attacktag` fetches the ATT&CK STIX bundle from github.com the same way
     (both validators load their data on the first tag of any namespace). D10 fallback taken:
     `sigma-validation.yml` runs every validator except `attacktag` and `d3_fendtag`, and the
     gate passes `--validation-config sigma-validation.yml` (D10, section 6.1 step 7). D10 named
     only the ATT&CK validator; the D3FEND one is excluded for the same reason. With the config:
     0 network attempts, no cache folder created. The ATT&CK tag format stays in `repo_check`
     (`attack.tNNNN[.NNN]` or a tactic name; the techniques must equal the detector's).
  2. Detector signature (section 2.5): `detect(access, app, *, source_file)` takes numbered records
     `(line number, record)`, because alerts carry 1-based line numbers (section 2.6) and a parsed
     log may have skipped lines. `DetectorInfo.sigma_rule_ids` holds the Sigma rule UUIDs.
  3. `make_app(variant, *, clock=None, sink=None)`: both keywords default (the D18 stepping clock, a
     new sink); `ToyApp.close()` and a `weakref.finalize` close the sqlite connection, so no
     ResourceWarning can fail a test under `filterwarnings = error`.
  4. Modules not in section 2.1: `artifacts.py` (generation and drift, the single source for the
     CLI writers and repo_check), `detect/runner.py`, `classes/catalog.py` (class registry),
     `classes/scenarios.py` (Scenario model and runner); files `docs/class-readme-template.md` and
     `sigma-validation.yml`.
  5. The CLI writers (`gen-logs`, `diff`, `eval --write-readme`) take `--root` (default `.`) and
     write only below it (D15: only to a path given on the command line). `gen-logs` also writes
     `alert.example.json`, which is derived from the attack log.
  6. A 405 logs `input.rejected` with `param: method`, `reason: method_not_allowed` (the closed
     event vocabulary has no 405 event).
  7. The Sigma rule has no `references:` (D21 documentation hosts are for Markdown links only;
     see the owner decision on class READMEs below). In `8d09e4d` the class README also had no
     links; the owner decision restores them.
  8. The seed users have names and roles only; their passwords arrive with brute force (P4).
  9. `repo_check` runs the catalog, registry and drift checks only when the root is this
     repository (it has `src/webseclab/`), so the temporary fixture trees of its tests stay small.
- 2026-11-28, P2 owner clarification (not a deviation): `O'Brien` on VULNERABLE is the realistic
  500 with a `db.error` (the apostrophe breaks the pasted SQL); FIXED returns the row. The other
  three named hard negatives return their rows on both variants; the extra benign `rock 'n' roll`
  behaves like `O'Brien`. The detector flags none of them on either variant's log. "Benign
  scenarios must work on both variants" (section 5) is read with this clarification.
- 2026-11-28, P2 review, owner decisions:
  1. D21: class READMEs (`labs/<class>/README.md`) may link to the D21 documentation hosts, and
     only to those; every other file under `labs/` stays synthetic-only. `repo_check` enforces
     it; the P1 negative fixture that refused an OWASP link in a class README is replaced by
     negatives for a non-D21 host in a class README and for D21 links in other `labs/` files.
  2. Every commit needs the owner's interactive approval: `.claude/settings.json` gets
     `"permissions": {"ask": ["Bash(git commit:*)"]}`, next to the unchanged hook registration,
     with a test that checks both.
- 2026-11-28, owner decisions on the nine P2 deviations (numbering of the "P2 deviations" entry):
  - ACCEPTED: 1 (R3 fallback, `attacktag` and `d3_fendtag` excluded), 2 (detector signature with
    numbered records), 4 (the extra modules and files), 5 (CLI `--root`; `gen-logs` writes
    `alert.example.json`), 8 (seed users without passwords until P4).
  - ACCEPTED ON CONDITION, verified at the start of P3: 3 (`make_app` defaults) only if the default
    clock is deterministic, never wall time; 9 (repository-only checks) only if the catalog, the
    registry and the drift check each have a negative test.
  - REJECTED, fixed in P3: 6 (a 405 logging `input.rejected`). A 405 logs the new event
    `http.method_not_allowed` with no detail keys, added to the closed vocabulary in section 2.4
    and in the code.
  - CHANGED, fixed in P3: 7 (no Sigma `references:`). The D21 documentation hosts are also allowed
    inside the `references:` list of Sigma rules, and nowhere else in YAML.
- 2026-11-28, P3 owner instructions: dataset minimums for every class (section 5); AST enforcement
  of "only the CLI writes" (D15); pytest guard branch coverage at least 90%; a negative test for a
  malformed technique tag. The two conditions on P2 deviations 3 and 9 were verified as met.
- 2026-11-28, P3 deviations (awaiting acceptance):
  1. "Only the CLI writes" is wider than the owner's list: also the other `Path` methods that change
     files (`touch`, `unlink`, `rmdir`, `rename`, `chmod`, `symlink_to`, `hardlink_to`), the `os`
     writing functions (`os.open` in any mode), `tempfile`, and `open` with a mode that is not a
     literal. `Path.replace` cannot be told apart from `str.replace` and is not covered. The rule
     covers `src/` only; tests write to their temporary directories.
  2. Guard coverage: `scripts/pytest_guard.py` gained `rehearse()`, which runs a fresh copy of the
     file (`runpy.run_path`, in the AST-exempt `scripts/`) through install, `self_check()` and
     uninstall, because a `-p` plugin is imported before coverage starts. Tests call `rehearse()`.
  3. SQLi changed to reach the minimums: a new detector indicator (`' ORDER BY n`), one more seed
     item (`Order by mail catalogue`), six named hard negatives (adds `rock 'n' roll` and
     `order by mail`), matching Sigma substrings.
  4. Path traversal details beyond section 2.2: VULNERABLE decodes a second time (so `..%252f`
     works); the VFS ends a path at a NUL, modelling C APIs; FIXED also refuses an empty name;
     the detector also treats a query value starting at a system folder as an indicator.
  5. XSS details beyond section 2.2: `POST /comments` answers 201 with the comment list (so one
     request shows whether the payload is rendered); an empty comment is a 400 `input.rejected`;
     `GET /greet` reflects the name as element content and inside a quoted attribute.
  6. All three Sigma rules carry `references:` to the D21 hosts.
- 2026-11-28, owner decision on the six P3 deviations: all six (1 to 6 of the "P3 deviations"
  entry) are ACCEPTED. Not decided: whether the AST check also bans `runpy` in `src/` and `tests/`
  (a known gap in the P3 report).
- 2026-11-28, owner decision: the AST check bans `runpy` in `src/` and `tests/` (D15).
  Consequence (awaiting acceptance): the P1 entry-point test used `runpy`, so the call moved to
  `scripts/entry_point.py` (exempt, like the D33 pattern), whose one function takes no module name
  and can only run `webseclab`.
- 2026-11-28, owner decision: the `scripts/entry_point.py` consequence of the `runpy` ban is
  ACCEPTED. No P3 decision is open.
- 2026-11-28, owner decision, planned for P5 and not built yet: each class gets an evasion set
  generated from its "What it can't do" cases (`labs/<class>/logs/evasion.*`), and the metrics
  table gets a column "Known-evasion samples flagged / known-evasion samples". The detectors are
  expected to miss most of these samples; tests pin the misses.
- 2026-11-28, P4, D8 check: no fallback. sigma-cli 3.1.0 and pySigma 1.5.1 accept the
  `event_count` and `value_count` correlation rules (`sigma check` with `sigma-validation.yml`: 0
  issues), the Splunk backend converts them (fixed `bin _time` buckets), and the Lucene backend
  refuses them ("Backend does not support correlation rules").
- 2026-11-28, P4 deviations and interpretations (awaiting acceptance):
  1. A throttled login answers 401 with the same page as a wrong password (the plan names no
     status; 429 would be the usual one), because a generic response gives an attacker no
     throttling oracle (rationale rewritten by the owner's decision at the start of P5). No
     `Retry-After` header; `retry_after_s` is in the app log only.
  2. WEBLAB-IDOR-002 reads the requests from the access log and groups them by the session of the
     paired app-log line; without the app log, and for anonymous requests, by client address. This
     is how section 2.5 ("per session") and the P4 instruction ("from the access log") are read
     together.
  3. A list endpoint `GET /api/invoices?page=N` (own invoices only, same in both variants), for the
     pagination hard negative of section 5.
  4. Session cookie tokens and password salts come from `secrets`. D18 says there is no randomness:
     neither value reaches a log, a response body or an assertion, so generated files stay
     deterministic. The logs carry the sequential `sess-0001` label.
  5. `make_app` gets `password_iterations` (default 600,000, PBKDF2-HMAC-SHA256); scripted
     scenarios pass 1,000. `Scenario` gets `session` (cookie jar) and `wait` (seconds), and
     `SteppingClock` gets `advance`.
  6. Not in section 2.1: `lab/sessions.py`, `detect/window.py`, `tests/test_window.py`. A user name
     over 64 characters is a 400 `input.rejected`.
  7. `repo_check` accepts only `event_count` and `value_count` correlations; a rule file may hold
     several documents; each aggregation detector lists both its correlation and its base rule id,
     so both are held to the detector's ATT&CK tags.
- 2026-11-28, owner decision on the seven P4 deviations and interpretations: all seven (1 to 7 of
  the "P4 deviations and interpretations" entry) are ACCEPTED. No P4 decision is open.
- 2026-11-28, owner decisions at the start of P5:
  1. Phase split (sections 4 and 10). P5 = command injection and the P4 follow-ups (2 to 4 below).
     P5b = the evasion sets for all six classes (the decision above, moved from P5), the slow Sigma
     conversion test for every rule, the final metrics and OWASP mapping tables, and one unit for
     hard negatives (log lines) across all classes. P6 also gets alert grouping in `detect` output
     (for example one IDOR-001 alert per session and window instead of one per read), together
     with the `demo` command.
  2. New rule WEBLAB-AUTH-002 "successful login after a brute-force burst", severity high: a login
     success from the same client IP, or for an account that was targeted, within 10 minutes after
     WEBLAB-AUTH-001's threshold was crossed. Python detector (app log). Sigma only if a
     `temporal_ordered` correlation validates and converts to Splunk with the pinned toolchain
     (then `repo_check` allows the type); otherwise Python-only, and the README coverage line says
     so. Attack scenarios where the burst ends in success; hard negatives with a user's own typos
     and then success, below the threshold.
  3. ATT&CK T1110.003 (password spraying) beside T1110.001 on the AUTH rules, in the detector
     registry and in the mapping tables.
  4. The fast gate stays under 60 s: the slowest tests are marked `slow` (never deleted or
     weakened), and the measured time is reported.
  5. The throttled login keeps answering 401 (accepted P4 deviation 1), with the rationale
     rewritten: a generic response gives an attacker no throttling oracle.
- 2026-11-28, P5, WEBLAB-AUTH-002 Sigma check: Python-only. pySigma 1.5.1 loads a
  `temporal_ordered` correlation over the AUTH-001 correlation and a success rule, and the gate's
  validators report 0 issues, but pySigma-backend-splunk 2.1.0 refuses it ("Correlation type
  'temporal_ordered' is not supported by backend"), and so does the Lucene backend. `repo_check`
  keeps allowing only `event_count` and `value_count`.
- 2026-11-28, P5 deviations and interpretations (awaiting acceptance):
  1. D12: the fake shell splits a line itself, character by character, and `shlex` tokenizes each
     command. `shlex` alone cannot: it gives a quoted `";"` and the operator `;` as the same token,
     drops newlines and does not know `$( )`.
  2. The fake shell models more than D12 lists: a single `&`, `( )`, `#` comments, backslashes and
     substitutions inside double quotes. A line no shell could read records nothing; lines over
     4096 characters and substitutions nested over 8 deep are refused the same way. Variables are
     not expanded and redirections stay in the argv.
  3. WEBLAB-AUTH-002 counts its ten minutes from the first failure that made the burst reach the
     threshold, not from the burst's last failure, so a long campaign that gets in later is missed
     (stated in the writeup and pinned by a test). "Targeted" means tried by the burst up to the
     time of the success. One alert per successful login, which references that login's line only;
     it needs the app log.
  4. Brute-force data: a fourth campaign (the sign-in comes from a second address) and two benign
     endings (four typos then a success; the right password after nine failures and a five-minute
     pause, because on FIXED an immediate one is throttled). On FIXED the fourth campaign's refused
     sign-in is a single 401 from an address that did no guessing, so AUTH-001 does not flag it;
     the test that said "every failed attempt" now names that one line.
  5. Command injection hard negatives: the free-text ones (`AT&T`, `Q&A`, `salt; pepper`,
     `a|b testing` and four more) go to `/search`, the plain hosts and RFC 5737 addresses to
     `/ping`. The detector reads query values only, with a list of command names that leaves out
     common English words.
  6. The fixed `/ping` refuses `%` before `ipaddress`, which accepts any text as an IPv6 zone id,
     and refuses a name whose last label is a number.
  7. Marked `slow`: the drift tests, the two whole-repository tests that the gate's `repo-check`
     and `ast-check` steps already run, the `gen-logs` write test and the IDOR tests that sign in
     to the fixed app (that variant only).
- 2026-11-28, owner decision on the seven P5 deviations and interpretations: all seven (1 to 7 of
  the "P5 deviations and interpretations" entry) are ACCEPTED. No P5 decision is open.
- 2026-11-28, owner change (start of P5b, replaces the window of accepted P5 deviation 3): the
  WEBLAB-AUTH-002 window is anchored on the LAST failure of the burst, not on the first threshold
  crossing. A burst stays active while failures keep arriving within the AUTH-001 window, and a
  success within 10 minutes after its last failure is flagged. A scenario with a long campaign
  that succeeds late must be flagged; the hard negatives stay (sections 2.5 and 2.7 updated).
- 2026-11-28, P5b deviations and interpretations (awaiting acceptance):
  1. "Stays active" is read as a gap rule: after the threshold is crossed, each next failure from
     the same address within 120 s of the one before keeps the burst alive, even below the
     threshold rate. AUTH-001 and its alert are unchanged. The AUTH-002 `evidence` now counts from
     the last failure and names the number of failures; of several matching bursts of one kind,
     the one with the latest failure is named.
  2. The brute-force "What it can't do" changed with the behaviour: the item about counting from
     the crossing is gone, the late sign-in item now says "after the last failure", a new item
     says a pause over two minutes ends a burst (no sample), and a new false positive is listed.
  3. A fifth brute-force campaign (64 guesses 12 s apart, then success): the attack log grows from
     46 to 111 lines, all flagged.
  4. A sample is one "What it can't do" case of one or more lines. It is flagged when any rule of
     the class references a line the case is about: only the sign-in for the two AUTH-002 samples,
     only the reads for IDOR. The generated caption says this, beyond the owner's sentence.
  5. Not every item has a sample. Left out: what the toy app cannot express (bodies, headers or
     cookies it does not read, DOM, symlinks, other contexts), Sigma-only limits, false positives,
     other encodings, obfuscation, concatenation, function-based and blind evasion, and the IDOR
     "few chosen ids" case, which the attack log already holds. One item that names several
     techniques gives one sample per technique used (SQLi and XSS). Each class writeup lists its
     samples and what is left out.
  6. Several samples get nowhere on the toy app and are attempts only (SQLi numeric and triple
     encoding, XSS triple encoding, all three path traversal samples, cmdi triple encoding). Four
     succeed on the FIXED variant too, because the fix does not claim to stop them: a password
     right the first time, a late sign-in after the throttle expired, a sign-in with an untried
     account, and an administrator account reading invoices.
  7. IDOR shows 2 of 3 samples flagged: both are WEBLAB-IDOR-002 misses that WEBLAB-IDOR-001
     still sees in the app log.
  8. `repo_check` requires the two evasion files per class; `eval --write-readme` also writes
     `docs/owasp-mapping.md`, and README.md gained an "OWASP mapping" section.
- 2026-11-28, owner decision on the eight P5b deviations and interpretations: all eight (1 to 8 of
  the "P5b deviations and interpretations" entry) are ACCEPTED. No P5b decision is open.
- 2026-11-28, P6 owner instructions: every evasion sample says whether it reaches the vulnerability
  on the vulnerable app, and the metrics separate the two (section 2.7); alert grouping in `detect`
  (section 2.10); SECURITY.md, CHANGELOG.md, THREAT_MODEL.md, a claim-to-test table.
- 2026-11-28, P6 deviations and interpretations (awaiting acceptance):
  1. "Reaches the vulnerability" is read as "the attack gets what it is after on the vulnerable app"
     (the per-class meaning is in section 2.7). So four samples that the fixed app allows as well
     (password right the first time, late sign-in, untried account, administrator account) count as
     working, and so does every guessing sample, including one guess per account from many addresses,
     which no per-account limit would stop. Path traversal has no working sample.
  2. The one evasion column of section 2.7 became two: working and non-working samples.
  3. Grouping choices beyond the owner's key (rule, session or address, time window): a five-minute
     gap from the previous alert; address for WEBLAB-AUTH-002, with the users listed; the group line
     describes its first alert; app-log lines when a group has no access line; `group_id` is the
     first key of each JSON object.
  4. Fixed on the way: P2 to P5b text output printed `message` unescaped, and WEBLAB-IDOR-001 puts
     user names from the app log into it, so a crafted app log could send control characters to the
     terminal. The group line escapes every value that came from a log (a test pins it).
  5. `demo` shows one story per attack request, or per campaign for brute force and IDOR; the
     detector's verdict is on the vulnerable app's lines only.
  6. The demo log is a selection of existing scenarios; the invoice walker's address becomes
     203.0.113.99, because the class datasets give it the command-injection attacker's.
  7. Files not in section 2.1: `demo.py`, `demo_log.py`, `detect/grouping.py`, `detect/report.py`,
     `tests/test_demo.py`, `tests/test_grouping.py`, `tests/test_readme.py` (every claim row names a
     test that exists; every relative link resolves).
  8. Writeups: the ATT&CK sentence no longer names P6. THREAT_MODEL.md adds a risk T12 (a hostile
     log file) and a list of what the controls do not cover.
- 2026-11-28, owner decision on P6: all eight "P6 deviations and interpretations" are ACCEPTED, with
  one addition: evasion samples that also succeed against the FIXED app are marked as needing
  controls outside the fix, in the class README (section 2.7). Also decided: the control-character
  fix goes into the README's notable findings; the package classifiers for 1.0.0 are
  "Development Status :: 5 - Production/Stable" and "Intended Audience :: Education".
- 2026-11-28, P6 deviations and interpretations after that decision (awaiting acceptance):
  1. Release check step 6: `detect` output equals `expected-detect.txt` once CR is removed, because
     Windows text-mode stdout writes CRLF and the committed file is LF.
  2. "Also succeeds against the fixed app" is judged on the requests a sample is about. Five samples
     carry the marker: spray from many addresses, right password first time, late sign-in, untried
     account (brute force) and administrator account (IDOR). For late sign-in and untried account
     only the sign-in gets through; the fixed app throttles the burst before it.
- 2026-11-28, owner decision: both later P6 deviations (1 and 2 of the "after that decision" entry)
  are ACCEPTED. No P6 decision is open.

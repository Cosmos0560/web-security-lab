# Phase reports

One entry per phase (CLAUDE.md section 3): the 5-line report, the Graphify line, then the WSL
full-gate result on the committed code.

## P1. Scaffold, gate, hook, CI, AST check, hygiene, log formats (2026-11-28)

Built: git repository (main); pyproject (zero runtime dependencies, exact dev pins, hatch version from `__version__`), .gitignore, .gitattributes, README stub with the warning; package skeleton with `webseclab --version` (D31); `logs/formats.py` (writer and strict parser for the access log and the app-log JSONL, pairing check) and `docs/log-formats.md`; `scripts/ast_check.py` (D14, D15, D32); `scripts/pytest_guard.py` (D33 with the identity-check refinement); `scripts/repo_check.py` (P1 hygiene subset); hook `scripts/hooks/guard.py` + `run_guard.sh` + `.claude/settings.json` (D22, section 7, D34); `scripts/gate.py` (section 6); `.github/workflows/ci.yml` with the owner's SHA pins; `labs/.gitkeep`.
Tests added: 693 (683 fast + 10 slow): CLI 7, log formats 106, AST check 144, pytest guard 7, repo_check 100, hook 306 (blocked cases and allowed near-misses for every rule, the CLAUDE.md commands verbatim, main() protocol, the slow wrapper matrix), gate 16, CI policy 7, plus the real-tree runs marked reads_repository.
Real coverage: 93.91% branch (Windows full gate; fast gate 93.57%).
Known gaps: LICENSE not written yet (needs the owner's public name, D30; pyproject has no `authors` yet); `scripts/pytest_guard.py` shows 59% because pytest imports the plugin before coverage starts, so its module-level lines are not measured; repo_check per-class structure, id formats, Sigma metadata and drift checks come with the classes (P2+); the "only the CLI writes files" rule (D15) is not enforced by the AST check; for P2: the vulnerable SQLi variant could execute an injected `ATTACH DATABASE` and create a real file, so the connection must refuse ATTACH (authorizer or SQLITE_LIMIT_ATTACHED 0); the WSL clone and venv do not exist yet and are built after the commit.
Deviations from PLAN.md: seven, listed in the PLAN.md changelog entry "2026-11-28, P1 deviations" and awaiting acceptance: README stub; `labs/.gitkeep`; extra AST bans (C modules behind the bans, builtins.eval, delattr/vars, more toy-app filesystem modules); extra hook rules (remote-name fetch/pull, git stage, sed -i, tee FILE, encoded PowerShell); repo_check walks the tree instead of calling git; ruff format added one blank line in PLAN.md section 2.5; the gate finds `sh` next to Git for Windows. Also recorded there: the owner's D33 refinement.
Graphify: not used, no code graph exists before the scaffold commit

Hook live test (after the owner reloaded hooks): blocked `git push` (Bash and PowerShell), `.venv/Scripts/python scripts/gate.py | tail -5`, `git add -A`, `echo http://webseclab.test:8080/`; allowed the CLAUDE.md commit command verbatim (stopped at the gate, which did not exist yet, so nothing was committed) and the CLAUDE.md WSL check command verbatim (stopped at `cd`, the WSL clone does not exist yet); `graphify update .` exits 0 through the launcher and is run live only after the scaffold commit (CLAUDE.md section 7).

Committed after the owner's OK: `51c8ab6` (through the gate, fast gate passed, 683 passed and 10
deselected, 93.57%). LICENSE is not in that commit; it follows once the owner supplies the name.

WSL full gate on `51c8ab6` (2026-11-28): PASSED, all 10 steps. Linux, Python 3.14.4 (the WSL
distribution's Python; CI covers 3.11-3.13); 693 passed; coverage 93.91%. The clone
`~/web-security-lab-linux-check` and the venv `~/.venvs/web-security-lab-linux` were created for
this run (the venv with the distribution's `python3`, which has `ensurepip`; dev pins from PyPI).

First graph build after the commit: `graphify update .` worked (exit 0) in 13 s, AST only, no LLM:
575 nodes, 1119 edges, 30 communities. `graphify-out/` is ignored by git.

### P1 follow-up (2026-11-28, after the owner's review)

Built: LICENSE (MIT, Otabek Yakubov) and pyproject `authors` (name only); `repo_check --list-files`; a `--full` gate step "file-set check" that compares repo_check's file walk with `git ls-files --cached --others --exclude-standard` and fails on any difference; PLAN.md: the seven P1 deviations marked accepted on 2026-11-28, the file-set decision in section 6.2 and the changelog, the P2 sqlite scope addition (authorizer denies ATTACH and DETACH, ATTACH and VACUUM INTO tests, AST ban on `executescript` in the toy app) marked awaiting acceptance.
Tests added: 4 (697 total: 687 fast + 10 slow): the file-set check passing, failing on differences in both directions, failing when a listing fails (all with an injected runner, repo_check in-process, no subprocess), and `--list-files`; two gate step-list tests updated for the new step.
Real coverage: 93.99% branch (Windows full gate).
Known gaps: `scripts/pytest_guard.py` coverage stays at 59% for the reason above; the P2 sqlite hardening is planned, not built; "only the CLI writes files" (D15) is still not enforced by the AST check.
Deviations from PLAN.md: none new. The D33 refinement entry stays "awaiting acceptance" because the owner's acceptance covered the P1 deviations.
Graphify: not used, the follow-up touched known files only (gate.py, repo_check.py, test_gate.py, PLAN.md)

Committed after the owner's OK: `a73d818` (through the gate, fast gate passed, 687 passed and 10
deselected, 93.66%). WSL full gate on `a73d818` (2026-11-28): PASSED, all 11 steps. Linux, Python
3.14.4; 697 passed; coverage 93.99%; file-set check 34 walked, 34 listed, 0 differences.

## P2. WSGI core and the reference class SQLi (2026-11-28)

Built: WSGI core (`wsgi/`: router with `<int:name>` / `<name>` and 404/405, Request/Response, `make_app` with Variant and the injected SteppingClock, access-log middleware, exactly-one-event-per-request EventLog, in-process test client behind `wsgiref.validate` with a cookie jar); `lab/` (AppState, seed data, `db.connect()`: `:memory:` with an authorizer refusing ATTACH/DETACH, which also refuses `VACUUM INTO`); AST ban on `executescript` in the toy app; `detect/` (Alert model, Detector protocol, decode helpers, app-log join, registry, runner); `metrics/` (D19 rates, the section 2.7 table); `artifacts.py` (logs driven through the VULNERABLE app, `fix.diff`, `alert.example.json`, README table: one source for the CLI and the drift check); CLI `detect`, `gen-logs`, `diff`, `eval` with `--check`; SQLi complete a-h (`labs/sqli/`: README, Sigma rule WEBLAB-SQLI-001, generated logs, fix.diff, alert example); `docs/class-readme-template.md`; repo_check class structure, README section order, id formats, Sigma metadata, registry cross-check and drift; R3 answered (yes, network) with `sigma-validation.yml` in the gate; README metrics table (sqli: 4/4 attack lines, 0/11 benign, 0/4 hard negatives).
Tests added: 247 (944 total, all in the full gate: 934 fast + 10 slow): WSGI core 39, lab db 11 (ATTACH, VACUUM INTO, VACUUM main INTO refused with no file in tmp_path, relative ATTACH leaves the working directory empty, DETACH, in-memory, second statement refused), SQLi 82 (payloads on both variants with oracles, benign and hard negatives on both variants, O'Brien, LIKE escaping, detector on both variants' logs, indicator and hard-negative units, encoded variants, the triple-encoding miss), detect plumbing 21, artifacts and metrics 26 (determinism, pairing, drift on every generated file), CLI 13 new, repo_check classes 42, Sigma 2 (the gate config validates the real rules in-process under the pytest guard, so a network attempt would fail it), AST check 11 new, gate 1 changed.
Real coverage: 96.02% branch (Windows full gate; all 11 steps passed).
Known gaps: a lone-quote probe (`q=%27`) is not detected (indistinguishable from `O'Brien`), nor three encoding rounds, comment-as-whitespace, numeric context without a quote, or body/header injection (all in the README's "What it can't do"); the Sigma rule matches fixed spellings only and is validated, not measured; class READMEs carry OWASP/CWE/ATT&CK ids without links (deviation 8, question for the owner); `artifacts.py` line 74 (pairing failure) is not reached by a test; `scripts/pytest_guard.py` stays at 59% (P1 reason); "only the CLI writes files" is still not enforced by the AST check; the WSL full gate has not run on P2 yet (after the commit).
Deviations from PLAN.md: ten, listed in the PLAN.md changelog entry "2026-11-28, P2 deviations" and awaiting acceptance: R3 fallback with both network validators excluded; O'Brien gives a 500 on VULNERABLE (owner decision in chat); numbered records in the detector signature; optional clock and sink in `make_app` plus `close()`; extra modules and files (artifacts, runner, catalog, scenarios, template, `sigma-validation.yml`); `--root` on the CLI writers, `gen-logs` also writes the alert example; 405 logs `input.rejected`; no links in labs/ READMEs and no Sigma `references:`; seed users without passwords until P4; repo_check's repository-only checks. Also recorded there: the owner's acceptance of the D33 refinement and the P2 sqlite item.
Graphify: used, `graphify update .` at the start (exit 0, no topology changes); no query was needed because every file P2 touched was named in PLAN.md or already known from P1

Committed after the owner's OK: `8d09e4d` (through the gate, fast gate passed, 934 passed and 10
deselected, 95.82%). WSL full gate on `8d09e4d` (2026-11-28): PASSED, all 11 steps. Linux, Python
3.14.4; 944 passed; coverage 96.02%; file-set check 79 walked, 79 listed, 0 differences; `sigma
check` with the validation config left no `~/.cache/pysigma` in WSL either.

### P2 follow-up (2026-11-28, after the owner's review)

Protocol check: the commit `8d09e4d` followed the owner's chat message "OK, commit P2" (the text of
a reply button offered in the wrap-up); no protocol deviation. The P2 entry above says "ten"
deviations: the O'Brien item is now an owner clarification, so nine stay awaiting acceptance (PLAN.md
changelog).

Built: SQLi README (g) bullet: `O'Brien` and a lone-quote probe (`q=test'`) look alike at the `db.error` level, the detector flags neither (it ignores the app log and needs SQL structure after a quote), which fails both ways (missed probe; `the 'best' #1 lamp` is a false positive); the class README links to OWASP, CWE and ATT&CK again; `repo_check` allows the D21 documentation hosts in `labs/<class>/README.md` links only (owner decision); `.claude/settings.json` gets `"permissions": {"ask": ["Bash(git commit:*)"]}` with the hook registration unchanged; PLAN.md: D21 text, the O'Brien owner clarification, the owner decisions, the deviation list renumbered to nine.
Tests added: 9 (953 total: 943 fast + 10 slow): the settings rule; the lone-quote probe and O'Brien both unflagged (the probe is a 500 and a `db.error` on VULNERABLE); the quoted-word false positive; D21 class-README links allowed, and refused for a non-D21 host in a class README, for `www.owasp.org`, and for D21 links in `labs/` notes, Sigma YAML, `labs/README.md` and `logs/README.md` (one P1 negative fixture replaced by these, per the owner decision).
Real coverage: 96.02% branch (Windows full gate, all 11 steps passed, 953 passed).
Known gaps: the ask rule takes effect only after the session reloads, and it is not live-tested yet; `Bash(git commit:*)` is a Bash rule (commits go through the Bash tool per CLAUDE.md; the hook already refuses a PowerShell commit, which cannot start with the gate there); the ATT&CK tag check has no dedicated negative case for a malformed technique id such as `attack.t119` (it is refused by the same "neither a technique id nor a tactic name" branch that `attack.initial_access` tests).
Deviations from PLAN.md: none new.
Graphify: not used, the follow-up touched known files only (repo_check.py, the SQLi README and tests, settings.json, test_guard.py, PLAN.md)

Owner decisions on the nine P2 deviations recorded in the PLAN.md changelog (five accepted, two
accepted on condition and verified at the start of P3, the 405 event rejected and the Sigma
`references:` rule changed, both fixed in P3). Committed after the owner's OK: `671e3ae` (through
the gate, fast gate passed, 943 passed and 10 deselected, 95.82%). Permission prompt: not
observable from the session (the commit call returned normally; the owner confirms whether the
`ask` rule prompted). WSL full gate on `671e3ae` (2026-11-28): PASSED, all 11 steps. Linux, Python
3.14.4; 953 passed; coverage 96.02%; file-set check 79 walked, 79 listed, 0 differences.

## P3. XSS (reflected and stored) and path traversal (2026-11-28)

Evidence for the two conditional P2 deviations, both met without a code change. Deviation 3: the
default clock is `SteppingClock()` starting at the constant `DEFAULT_START` (`wsgi/app.py`); no
wall-clock call exists in `src/`; `test_stepping_clock` and
`test_access_line_records_headers_and_clock` pin it. Deviation 9: negatives exist for the catalog
(`test_every_catalog_class_needs_a_folder`), the registry (`test_registry_cross_check`) and drift
(`test_drift_findings_name_the_command`).

Built: P2 follow-ups (`http.method_not_allowed`; D21 hosts only inside a Sigma rule's `references:` list; pytest guard at 100% through `rehearse()`; `attack.t119` negative; "only the CLI writes" in the AST check); XSS, reflected and stored (detectors WEBLAB-XSS-001 from the access log and -002 from the app log only, one Sigma rule, `html.escape` plus CSP fix, writeup); path traversal (virtual filesystem, detector, Sigma rule, fix, writeup); dataset minimums for all three classes (sqli 12 attack / 30 benign / 6 hard negatives, xss 14 / 30 / 10, path traversal 14 / 28 / 7); README table regenerated and the app-log-only note on stored XSS.
Tests added: 440 (1393 total, all in the full gate): XSS 142, path traversal 154, dataset minimums, cross-class quietness and README log excerpts 9, SQLi growth and the follow-ups 135.
Real coverage: 97.51% branch (Windows full gate, all 11 steps passed, 1393 passed).
Known gaps: every class detects 14/14 or 12/12 on datasets written alongside its detector, so the table shows consistency, not a real-world rate (each README lists the misses); Sigma rules are validated, not measured (conversion test is P5); the AST check does not ban `runpy`, which can load a module by name much like the banned `importlib` (not changed: owner's call); `Path.replace` is not covered by the write rule; the CSP header is tested for presence, not browser enforcement; the WSL full gate has not run on P3 yet (after the commit).
Deviations from PLAN.md: six, listed in the PLAN.md changelog entry "2026-11-28, P3 deviations" and awaiting acceptance: a wider write rule; guard coverage through `rehearse()`/`runpy`; SQLi detector, seed and hard-negative additions; path traversal details; XSS endpoint details; `references:` in all Sigma rules.
Graphify: used, `graphify update .` at the start; no query was needed because the plan sections and the file list named every file P3 touched

Committed after the owner's OK: `61c4f62` (through the gate, fast gate passed, 1383 passed and 10
deselected, 97.33%). Permission prompt: not observable from the session. WSL full gate on `61c4f62`
(2026-11-28): PASSED, all 11 steps. Linux, Python 3.14.4; 1393 passed; coverage 97.51%; file-set
check 109 walked, 109 listed, 0 differences.

Owner decision after the commit: all six P3 deviations accepted (PLAN.md changelog).

Owner decision: ban `runpy` in the AST check. Done, with three negative fixtures. The entry-point
test in `tests/test_cli.py` used `runpy`; its call moved to `scripts/entry_point.py` (one function,
no module name argument), awaiting acceptance (PLAN.md changelog). Windows full gate after the
change (not committed yet): all 11 steps passed, 1396 passed, 97.51%.

Committed at the owner's request: `6fdd667` (through the gate, fast gate passed, 1386 passed and 10
deselected, 97.33%). WSL full gate on `6fdd667` (2026-11-28): PASSED, all 11 steps. Linux, Python
3.14.4; 1396 passed; coverage 97.51%; file-set check 110 walked, 110 listed, 0 differences.

Owner decision after the commit: `scripts/entry_point.py` accepted (PLAN.md changelog). No P3
decision is open; the CI result is still to be reported by the owner.

## P4. Brute force and IDOR (2026-11-28)

D8 check: no fallback. The pinned toolchain accepts both correlation rules (`sigma check`, 0
issues), converts them to Splunk, and refuses them for Lucene as D8 expected (checked in memory by
a scratch script; the committed conversion test is P5).

Built: brute force (`POST /login`; fixed: PBKDF2, one generic answer, throttling 5 per 5 min per account and per IP on the injected clock; WEBLAB-AUTH-001; base plus `event_count` rule) and IDOR (`GET /api/invoices/<int:id>`; fixed: owner check, 404, `access.denied`; WEBLAB-IDOR-001 from the app log, -002 from the access log; base plus `value_count` rule), both with writeups and datasets (brute force 35 attack / 36 benign, IDOR 56 / 58, three campaigns each); cookie sessions, the shared sliding window, correlation checks in `repo_check`; all five classes quiet on each other's benign traffic.
Tests added: 181 (1577 total, all in the full gate): brute force 62, IDOR 60, sliding window 11, correlation metadata checks 40, dataset minimums and cross-class quietness for the two classes 6, Sigma thresholds equal to the detectors' 2.
Real coverage: 97.87% branch (Windows full gate, all 11 steps passed, 1577 passed).
Known gaps: datasets were written alongside the detectors, so the rates (brute force 33/35, IDOR 53/56) show consistency, not real-world performance; "hard negatives" of these two classes count log lines of hard-negative stories (29 and 45), not stories; Sigma rules are validated, not measured, and Splunk's fixed time buckets can split a burst; the spray campaign is ATT&CK T1110.003 but the rule carries T1110.001 only, as the plan's table says; WEBLAB-IDOR-001 raises one alert per foreign read and `detect` text output lists every line number of a burst (both noisy); WSL full gate and CI have not run on P4.
Deviations from PLAN.md: seven deviations and interpretations, listed in the PLAN.md changelog entry "2026-11-28, P4 deviations and interpretations" and awaiting acceptance: throttled logins answer 401; IDOR-002 grouping; the invoice list endpoint; `secrets` for cookie tokens and salts; the work factor and scenario fields; three new files and the user-name limit; the `repo_check` correlation rules.
Graphify: used, `graphify update .` at the start; no query was needed because the plan sections and the file list named every file P4 touched

Owner decision: all seven P4 deviations and interpretations accepted (PLAN.md changelog), and the
commit approved.

Committed after the owner's OK: `ed678d1` (through the gate, fast gate passed, 1567 passed and 10
deselected, 97.72%; 57.7 s, close to the 60 s target). WSL full gate on `ed678d1` (2026-11-28):
PASSED, all 11 steps. Linux, Python 3.14.4; 1577 passed; coverage 97.87%; file-set check 141
walked, 141 listed, 0 differences.

## P5. Command injection and the P4 follow-ups (2026-11-28)

Owner decisions recorded first (PLAN.md changelog, sections 4 and 10): P5 split from P5b, alert
grouping moved to P6, the throttled-401 rationale rewritten. Sigma check for WEBLAB-AUTH-002:
`temporal_ordered` validates, the pinned Splunk backend refuses it, so the rule is Python only.
Fast gate on the final code: 30.8 s (34.9 s in the run before; 57.7 s at the P4 commit), 1802 passed,
30 deselected, 97.50%.

Built: command injection (`GET /ping?host=`; fake shell and fake executor that execute nothing; fixed: `ipaddress` or strict host name, no shell; WEBLAB-CMDI-001, Sigma rule, writeup; 14 attack / 28 benign requests, 21 hard-negative lines); WEBLAB-AUTH-002, success after a brute-force burst (high, Python only); T1110.003 beside T1110.001 on both AUTH rules; a fourth brute-force campaign and two benign endings (46 attack / 42 benign); 20 more tests marked `slow`.
Tests added: 255 (1832 total, all in the full gate): command injection 233, brute force 18, dataset minimums and cross-class quietness for cmdi 3, `temporal_ordered` refused by `repo_check` 1.
Real coverage: 98.02% branch (Windows full gate, all 11 steps passed, 1832 passed).
Known gaps: datasets were written alongside the detectors, so 14/14 and 46/46 show consistency, not real-world performance; WEBLAB-AUTH-002 misses a success more than ten minutes after the threshold was first crossed, even in a campaign still running; WEBLAB-CMDI-001 misses commands outside its list and disguised names, and flags text such as `eat; sleep; repeat` at critical severity; the cmdi Sigma regular expression is validated but not yet converted (the conversion test is P5b); no OWASP mapping table yet (P5b); WSL full gate and CI have not run on P5.
Deviations from PLAN.md: seven deviations and interpretations, in the PLAN.md changelog entry "2026-11-28, P5 deviations and interpretations", awaiting acceptance: the fake shell splits lines itself; it models more than D12 lists; the AUTH-002 window and matching rules; the added brute-force data and one narrowed AUTH-001 assertion; where the cmdi hard negatives go and what the detector reads; the `%` and numeric-label refusals; which tests are marked `slow`.
Graphify: used, `graphify update .` at the start; no query was needed because the plan sections and the file list named every file P5 touched

Committed at the owner's request: `5a7312f` (through the gate, fast gate passed, 1802 passed and 30
deselected, 97.50%; 27.7 s). WSL full gate on `5a7312f` (2026-11-28): PASSED, all 11 steps. Linux,
Python 3.14.4; 1832 passed; coverage 98.02%; file-set check 156 walked, 156 listed, 0 differences.

Owner decision after the commit: all seven P5 deviations and interpretations accepted (PLAN.md
changelog). No P5 decision is open; the CI result is still to be reported by the owner.

## P5b. Evasion sets, Sigma conversion, final tables (2026-11-28)

Owner change recorded first (PLAN.md changelog, sections 2.5 and 2.7): the WEBLAB-AUTH-002 window is
anchored on the last failure of the burst. Fast gate on the final code: 40.4 s, 1849 passed, 51
deselected, 97.56%. Not committed.

Built: WEBLAB-AUTH-002 re-anchored on the last failure, with a long campaign that succeeds late and is flagged (brute force 111 attack / 42 benign); 25 known-evasion samples over the six classes (`labs/*/logs/evasion.*`, 2 flagged, both IDOR by WEBLAB-IDOR-001) and their metrics column; Splunk and Lucene conversion of all eight rule documents (only the two correlation rules refused, by Lucene); metrics and OWASP tables in README.md and `docs/owasp-mapping.md`, drift-checked; the IPv6 zone-id finding in the cmdi writeup.
Tests added: 68 (1900 total, all in the full gate): evasion sets 34, Sigma conversion 17, table layout and drift (manual edits included) 8, brute force 7, evasion files required by `repo_check` 2.
Real coverage: 98.07% branch (Windows full gate, all 11 steps passed, 1900 passed).
Known gaps: evasion samples were written from the writeups' own lists, so they show that those statements hold, not how robust the detectors are; many "What it can't do" items have no sample (listed per writeup); several samples get nowhere on the toy app; converted Sigma queries are never run against a SIEM; with the new window a client that keeps failing at least every two minutes after a burst keeps it active, so its later successes stay high alerts; WSL full gate and CI have not run on P5b.
Deviations from PLAN.md: eight deviations and interpretations, in the PLAN.md changelog entry "2026-11-28, P5b deviations and interpretations", awaiting acceptance: the gap-rule reading of "stays active"; the changed brute-force limitation list; the added campaign; what a sample is and when it counts as flagged; which items have no sample; samples that fail or that the fixed app allows; the IDOR 2/3; the new required files and generated document.
Graphify: used, `graphify update .` at the start; no query was needed because the plan sections and the file list named every file P5b touched

Owner decision after the report: all eight P5b deviations and interpretations accepted (PLAN.md
changelog). No P5b decision is open.

Committed at the owner's request: `bf968d8` (through the gate, fast gate passed, 1849 passed and 51
deselected, 97.56%; 41.0 s). WSL full gate on `bf968d8` (2026-11-28): PASSED, all 11 steps. Linux,
Python 3.14.4; 1900 passed; coverage 98.07%; file-set check 170 walked, 170 listed, 0 differences.
The CI result is still to be reported by the owner.

## P6. Documentation, demo, alert grouping, release check, 1.0.0 (2026-11-28)

The owner recorded `examples/demo/demo.gif` at the GIF checkpoint (187 KB, under the 5 MB limit),
then accepted the eight P6 deviations with one addition (the fixed-app marker) and asked for the
control-character finding and the new package classifiers. All of that is in this report. Not
committed.

Built: every evasion sample says whether it works on the toy app, and five that also get through on the fixed app are marked in their writeups; the metrics separate working from non-working samples; `detect` groups alerts in text output and adds a group id to JSON; `demo CLASS`; a mixed demo log with expected output and the owner's GIF; the final README (warning, badge, tables, limits, three notable findings, claim-to-test table); THREAT_MODEL.md, CHANGELOG.md, SECURITY.md; version 1.0.0 with the new classifiers. Release check (PLAN.md 6.3) passed: the venv holds only pip and the package, `--version` prints 1.0.0, `detect` equals the expected file once CR is removed.
Tests added: 87 (1987 total, all in the full gate): alert grouping and its escaping, the `demo` command and demo log, which evasion samples work on each variant and what the writeups say about them, claim rows and links of the documents, the new CLI output and demo artifacts.
Real coverage: 98.10% branch (Windows full gate, all 11 steps passed, 1987 passed).
Known gaps: WSL full gate and CI have not run on P6; the datasets were written alongside the detectors; some README statements have no test (the validator download, textbook payloads, placeholder passwords); `detect` reads the whole log into memory; group lines are long and wrap; the GIF is outside the content and drift checks (five of its 52 frames were looked at by eye, and it goes stale if the output changes); the ATT&CK ids await the owner's check; the CI badge and private vulnerability reporting work only once pushed and public.
Deviations from PLAN.md: the eight in the changelog entry "P6 deviations and interpretations" are accepted by the owner. Two later ones await acceptance (entry "after that decision"): the release check compares after removing CR; the fixed-app marker is judged on the requests a sample is about, so for the late sign-in and the untried account only the sign-in gets through.
Graphify: used, `graphify update .` at the start; no query was needed because the plan sections named the files

ATT&CK ids for the owner's check: T1190 Exploit Public-Facing Application; T1189 Drive-by
Compromise; T1059.007 Command and Scripting Interpreter: JavaScript; T1110.001 Brute Force:
Password Guessing; T1110.003 Brute Force: Password Spraying; T1083 File and Directory Discovery;
T1059.004 Command and Scripting Interpreter: Unix Shell. Sigma tactic tags: initial-access,
execution, credential-access, discovery.

Committed at the owner's request: `e63e579` (through the gate, fast gate passed, 1932 passed and 55
deselected, 97.62%; 34.2 s). WSL full gate on `e63e579` (2026-11-28): PASSED, all 11 steps. Linux,
Python 3.14.4; 1987 passed; coverage 98.10%; file-set check 184 walked, 184 listed, 0 differences.
The CI result is still to be reported by the owner.

Owner decision after the commit: both later P6 deviations accepted (CR removed in the release check
comparison; the fixed-app marker judged on the requests a sample is about). No P6 decision is open.

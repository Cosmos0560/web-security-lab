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

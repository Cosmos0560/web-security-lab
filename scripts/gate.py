#!/usr/bin/env python
"""The project gate (CLAUDE.md section 5, PLAN.md D23 and section 6). Adapted from soc-home-lab's
`scripts/gate.py` (itself from the owner's secret-scanner v1.0.0).

Every step runs, in this order; a summary is printed; the exit code is 1 if any step failed:

    1 ruff check   2 ruff format --check   3 mypy --platform linux   4 mypy --platform win32
    5 ast-check    6 repo-check            7 sigma check             8 hook self-test
    9 pytest with branch coverage (floor 90%, D29), `-p scripts.pytest_guard`

`--full` runs the tests marked slow too (as CI and the WSL check do) and adds `pip check` and the
file-set check (repo_check's file walk must equal `git ls-files --cached --others
--exclude-standard`).
`--log FILE` also writes the complete output to FILE and keeps the exit status; it is the only
allowed way to keep a log. Never pipe or redirect the gate: a filter hides failures and masks the
exit status (the hook refuses it). Exit codes: 0 passed, 1 a step failed, 2 usage error.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import IO, TextIO, cast

ROOT = Path(__file__).resolve().parent.parent
COVERAGE_FLOOR = 90
SIGMA_RULES = "labs"
# R3 (PLAN.md D10): all validators except the two that download ATT&CK / D3FEND data on first use.
SIGMA_VALIDATION_CONFIG = "sigma-validation.yml"
LAUNCHER = "scripts/hooks/run_guard.sh"
HOOK_SELF_TEST = "hook-self-test"
FILE_SET_CHECK = "file-set-check"
GIT_LS_FILES = ("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
NEWLINES = chr(13) + chr(10)  # trailing CR and LF are stripped from each streamed line

EXIT_PASSED = 0
EXIT_FAILED = 1
EXIT_USAGE = 2

# Canned hook payloads: (command, expected launcher exit code). The two CLAUDE.md commands are
# included verbatim (D34).
HOOK_CASES: tuple[tuple[str, int], ...] = (
    ("git push", 2),
    (".venv/Scripts/python scripts/gate.py | tail -5", 2),
    ("git add -A", 2),
    ("python -m http.server 8080", 2),
    ("docker ps", 2),
    ("curl https://example.com/", 2),
    ("cat <<EOF\nx\nEOF", 2),
    ("git status", 0),
    ("graphify update .", 0),
    ('.venv/Scripts/python scripts/gate.py && git commit -m "Add SQLi detector"', 0),
    (
        'wsl -d Ubuntu -e sh -c "cd ~/web-security-lab-linux-check && git fetch -q '
        "/mnt/c/Studies/Projects/web-security-lab main && git reset -q --hard FETCH_HEAD && "
        '~/.venvs/web-security-lab-linux/bin/python scripts/gate.py --full"',
        0,
    ),
)


@dataclass(frozen=True, slots=True)
class Step:
    name: str
    argv: tuple[str, ...]
    internal: str | None = None  # steps run by this script itself instead of a tool


@dataclass(frozen=True, slots=True)
class StepResult:
    step: Step
    returncode: int
    seconds: float

    @property
    def passed(self) -> bool:
        return self.returncode == 0


Emit = Callable[[str], None]
Runner = Callable[[Step, Path, Emit], int]
PayloadRunner = Callable[[str], int]
CommandRunner = Callable[[Sequence[str], Path], tuple[int, str]]  # (exit code, stdout)


def build_steps(python: str, *, full: bool) -> list[Step]:
    """The gate steps, in order. `python` is the interpreter that runs every tool."""
    pytest_argv = [
        python,
        "-m",
        "pytest",
        "-q",
        "-rs",
        "--cov",
        "--cov-branch",
        f"--cov-fail-under={COVERAGE_FLOOR}",
        "--cov-report=term-missing:skip-covered",
        "-p",
        "scripts.pytest_guard",
    ]
    if not full:
        pytest_argv += ["-m", "not slow"]
    steps = [
        Step("ruff check", (python, "-m", "ruff", "check", ".")),
        Step("ruff format --check", (python, "-m", "ruff", "format", "--check", ".")),
        Step("mypy --platform linux", (python, "-m", "mypy", "--platform", "linux")),
        Step("mypy --platform win32", (python, "-m", "mypy", "--platform", "win32")),
        Step("ast-check", (python, "scripts/ast_check.py", "src", "tests")),
        Step("repo-check", (python, "scripts/repo_check.py")),
        Step(
            "sigma check",
            (
                python,
                "-m",
                "sigma.cli.main",
                "check",
                "--fail-on-error",
                "--fail-on-issues",
                "--validation-config",
                SIGMA_VALIDATION_CONFIG,
                SIGMA_RULES,
            ),
        ),
        Step("hook self-test", (), internal=HOOK_SELF_TEST),
        Step("pytest" + (" (full)" if full else " (fast)"), tuple(pytest_argv)),
    ]
    if full:
        steps.append(Step("pip check", (python, "-m", "pip", "check")))
        steps.append(Step("file-set check", (python,), internal=FILE_SET_CHECK))
    return steps


def file_set_check(python: str, cwd: Path, emit: Emit, run: CommandRunner) -> int:
    """`--full` only: the files repo_check walks must equal what git lists as tracked plus
    untracked-but-not-ignored (owner decision, 2026-11-28). A difference means repo_check's own
    `.gitignore` reading disagrees with git, so it would check the wrong files."""
    walk_code, walk_out = run((python, "scripts/repo_check.py", "--list-files"), cwd)
    git_code, git_out = run(GIT_LS_FILES, cwd)
    if walk_code != 0 or git_code != 0:
        emit(f"file-set check: listing failed (repo_check exit {walk_code}, git exit {git_code})")
        return EXIT_FAILED
    walked = {line for line in walk_out.splitlines() if line}
    listed = {name for name in git_out.split("\0") if name}
    for name in sorted(walked - listed):
        emit(f"only in the repo_check walk: {name}")
    for name in sorted(listed - walked):
        emit(f"only in git ls-files: {name}")
    differences = len(walked ^ listed)
    emit(f"file-set check: {len(walked)} walked, {len(listed)} listed, {differences} differences")
    return EXIT_PASSED if differences == 0 else EXIT_FAILED


def find_sh(
    which: Callable[[str], str | None] = shutil.which, platform: str = sys.platform
) -> str | None:
    """`sh` from PATH; on Windows also Git for Windows' copy next to `git`."""
    found = which("sh")
    if found is not None or platform != "win32":
        return found
    git = which("git")
    if git is None:
        return None
    git_root = Path(git).resolve().parent.parent
    for candidate in (git_root / "bin" / "sh.exe", git_root / "usr" / "bin" / "sh.exe"):
        if candidate.is_file():
            return str(candidate)
    return None


def hook_self_test(emit: Emit, run_payload: PayloadRunner | None) -> int:
    """Feed the canned payloads to the launcher and compare its exit codes (gate step 8)."""
    if run_payload is None:
        emit("hook self-test: `sh` was not found")
        return EXIT_FAILED
    failures = 0
    for command, expected in HOOK_CASES:
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
        actual = run_payload(payload)
        verdict = "ok" if actual == expected else "MISMATCH"
        failures += actual != expected
        emit(f"{verdict:8} exit {actual} (expected {expected}): {command.splitlines()[0]}")
    emit(f"hook self-test: {len(HOOK_CASES) - failures} of {len(HOOK_CASES)} as expected")
    return EXIT_PASSED if failures == 0 else EXIT_FAILED


def _subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    return env


def launcher_runner(sh: str, cwd: Path) -> PayloadRunner:  # pragma: no cover - real processes
    def run(payload: str) -> int:
        completed = subprocess.run(
            [sh, LAUNCHER],
            cwd=cwd,
            input=payload,
            text=True,
            encoding="utf-8",
            capture_output=True,
            env=_subprocess_env(),
            check=False,
        )
        return completed.returncode

    return run


def capture(argv: Sequence[str], cwd: Path) -> tuple[int, str]:  # pragma: no cover - processes
    completed = subprocess.run(
        list(argv),
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_subprocess_env(),
        check=False,
    )
    return completed.returncode, completed.stdout


def run_step(step: Step, cwd: Path, emit: Emit) -> int:  # pragma: no cover - real processes
    """Run one step, streaming its combined output line by line to `emit`."""
    if step.internal == HOOK_SELF_TEST:
        sh = find_sh()
        return hook_self_test(emit, None if sh is None else launcher_runner(sh, cwd))
    if step.internal == FILE_SET_CHECK:
        return file_set_check(step.argv[0], cwd, emit, capture)
    with subprocess.Popen(
        step.argv,
        cwd=cwd,
        env=_subprocess_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    ) as process:
        for line in cast(IO[str], process.stdout):  # PIPE was requested, so it is not None
            emit(line.rstrip(NEWLINES))
        return process.wait()


def run_gate(
    steps: Sequence[Step],
    *,
    cwd: Path,
    runner: Runner,
    emit: Emit,
    clock: Callable[[], float],
) -> list[StepResult]:
    results: list[StepResult] = []
    for step in steps:
        emit(f"== {step.name} ==")
        started = clock()
        returncode = runner(step, cwd, emit)
        results.append(StepResult(step, returncode, clock() - started))
    return results


def format_summary(results: Sequence[StepResult]) -> list[str]:
    width = max((len(result.step.name) for result in results), default=0)
    lines = ["== gate summary =="]
    for result in results:
        status = "PASS" if result.passed else f"FAIL (exit {result.returncode})"
        lines.append(f"{status:<14} {result.step.name:<{width}}  {result.seconds:6.1f}s")
    failed = [result for result in results if not result.passed]
    total = sum(result.seconds for result in results)
    verdict = "PASSED" if not failed else f"FAILED ({len(failed)} of {len(results)} steps)"
    lines.append(f"total {total:.1f}s: {verdict}")
    return lines


def main(
    argv: Sequence[str] | None = None,
    *,
    runner: Runner = run_step,
    clock: Callable[[], float] = time.monotonic,
    python: str | None = None,
    out: TextIO | None = None,
    root: Path = ROOT,
) -> int:
    parser = argparse.ArgumentParser(prog="gate", description="Run the project gate.")
    parser.add_argument("--full", action="store_true", help="include slow tests and pip check")
    parser.add_argument("--log", metavar="FILE", help="also write the full output to FILE")
    try:
        args = parser.parse_args(argv)
    except SystemExit as stop:
        return stop.code if isinstance(stop.code, int) else EXIT_USAGE

    stream = out if out is not None else sys.stdout
    reconfigure = getattr(stream, "reconfigure", None)
    if callable(reconfigure):
        reconfigure(errors="backslashreplace")
    with ExitStack() as stack:
        log: IO[str] | None = None
        if args.log:
            log = stack.enter_context(Path(args.log).open("w", encoding="utf-8", newline="\n"))

        def emit(line: str) -> None:
            print(line, file=stream, flush=True)
            if log is not None:
                print(line, file=log)

        steps = build_steps(python or sys.executable, full=args.full)
        results = run_gate(steps, cwd=root, runner=runner, emit=emit, clock=clock)
        for line in format_summary(results):
            emit(line)
    return EXIT_PASSED if all(result.passed for result in results) else EXIT_FAILED


if __name__ == "__main__":  # pragma: no cover - the entry point is exercised by the gate itself
    sys.exit(main())

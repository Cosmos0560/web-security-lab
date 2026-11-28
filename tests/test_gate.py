"""The gate (PLAN.md section 6), with an injected runner and clock: no process is started."""

from __future__ import annotations

import io
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from scripts import gate, repo_check
from scripts.gate import Step, StepResult, build_steps, format_summary
from scripts.hooks import guard

EXPECTED_ORDER = [
    "ruff check",
    "ruff format --check",
    "mypy --platform linux",
    "mypy --platform win32",
    "ast-check",
    "repo-check",
    "sigma check",
    "hook self-test",
]


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        self.now += 0.5
        return self.now


def test_fast_steps_in_order() -> None:
    steps = build_steps("py", full=False)
    assert [step.name for step in steps] == [*EXPECTED_ORDER, "pytest (fast)"]
    pytest_argv = steps[-1].argv
    assert pytest_argv[-2:] == ("-m", "not slow")
    for flag in ("-q", "-rs", "--cov", "--cov-branch", "--cov-fail-under=90"):
        assert flag in pytest_argv
    assert pytest_argv[pytest_argv.index("-p") + 1] == "scripts.pytest_guard"


def test_full_steps_run_slow_tests_pip_check_and_file_set_check() -> None:
    steps = build_steps("py", full=True)
    assert [step.name for step in steps] == [
        *EXPECTED_ORDER,
        "pytest (full)",
        "pip check",
        "file-set check",
    ]
    assert "not slow" not in steps[-3].argv
    assert steps[-2].argv == ("py", "-m", "pip", "check")
    assert (steps[-1].argv, steps[-1].internal) == (("py",), gate.FILE_SET_CHECK)


def test_tool_commands() -> None:
    by_name = {step.name: step for step in build_steps("py", full=False)}
    assert by_name["ast-check"].argv == ("py", "scripts/ast_check.py", "src", "tests")
    assert by_name["repo-check"].argv == ("py", "scripts/repo_check.py")
    assert by_name["sigma check"].argv[-5:] == (
        "--fail-on-error",
        "--fail-on-issues",
        "--validation-config",
        "sigma-validation.yml",
        "labs",
    )
    assert by_name["mypy --platform win32"].argv[-2:] == ("--platform", "win32")
    assert by_name["hook self-test"].internal == gate.HOOK_SELF_TEST


def run_main(args: list[str], codes: dict[str, int], tmp_path: Path) -> tuple[int, str, list[str]]:
    ran: list[str] = []

    def runner(step: Step, cwd: Path, emit: gate.Emit) -> int:
        assert cwd == tmp_path
        ran.append(step.name)
        emit(f"output of {step.name}")
        return codes.get(step.name, 0)

    out = io.StringIO()
    code = gate.main(args, runner=runner, clock=FakeClock(), python="py", out=out, root=tmp_path)
    return code, out.getvalue(), ran


def test_all_steps_pass(tmp_path: Path) -> None:
    code, text, ran = run_main([], {}, tmp_path)
    assert code == 0
    assert ran == [*EXPECTED_ORDER, "pytest (fast)"]
    assert text.rstrip().endswith("total 4.5s: PASSED")
    assert "== ruff check ==\noutput of ruff check\n" in text


def test_every_step_runs_even_after_a_failure(tmp_path: Path) -> None:
    code, text, ran = run_main(["--full"], {"ruff check": 1, "sigma check": 3}, tmp_path)
    assert code == 1
    assert len(ran) == 11
    assert "FAIL (exit 1)  ruff check" in text
    assert "FAIL (exit 3)  sigma check" in text
    assert text.rstrip().endswith("FAILED (2 of 11 steps)")


def test_log_file_gets_the_complete_output(tmp_path: Path) -> None:
    log = tmp_path / "gate.log"
    code, text, _ = run_main(["--log", str(log)], {"pytest (fast)": 1}, tmp_path)
    assert code == 1
    assert log.read_text(encoding="utf-8") == text


def test_usage_error_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, ran = run_main(["--bogus"], {}, tmp_path)
    assert (code, ran) == (2, [])
    assert "unrecognized arguments" in capsys.readouterr().err


def test_summary_format() -> None:
    step = Step("x", ("py",))
    lines = format_summary([StepResult(step, 0, 1.25), StepResult(Step("long name", ()), 2, 0.0)])
    assert lines == [
        "== gate summary ==",
        "PASS           x" + " " * 13 + "1.2s",
        "FAIL (exit 2)  long name     0.0s",
        "total 1.2s: FAILED (1 of 2 steps)",
    ]
    assert format_summary([]) == ["== gate summary ==", "total 0.0s: PASSED"]


# -- hook self-test -----------------------------------------------------------------------------


def in_process_launcher(payload: str) -> int:
    """Stands in for `sh scripts/hooks/run_guard.sh`: the same guard, without a process."""
    return guard.main(io.StringIO(payload), io.StringIO())


def test_hook_self_test_passes_with_the_real_guard() -> None:
    lines: list[str] = []
    assert gate.hook_self_test(lines.append, in_process_launcher) == 0
    assert (
        lines[-1] == f"hook self-test: {len(gate.HOOK_CASES)} of {len(gate.HOOK_CASES)} as expected"
    )
    assert all(line.startswith("ok") for line in lines[:-1])


def test_hook_self_test_cases_include_the_claude_md_commands() -> None:
    commands = [command for command, _ in gate.HOOK_CASES]
    assert '.venv/Scripts/python scripts/gate.py && git commit -m "Add SQLi detector"' in commands
    assert any(command.startswith("wsl -d Ubuntu -e sh -c") for command in commands)
    assert {expected for _, expected in gate.HOOK_CASES} == {0, 2}


def test_hook_self_test_reports_a_mismatch() -> None:
    lines: list[str] = []
    payloads: list[str] = []

    def allow_everything(payload: str) -> int:
        payloads.append(payload)
        return 0

    assert gate.hook_self_test(lines.append, allow_everything) == 1
    assert lines[0].startswith("MISMATCH exit 0 (expected 2): git push")
    assert json.loads(payloads[0]) == {"tool_name": "Bash", "tool_input": {"command": "git push"}}


def test_hook_self_test_fails_without_sh() -> None:
    lines: list[str] = []
    assert gate.hook_self_test(lines.append, None) == 1
    assert lines == ["hook self-test: `sh` was not found"]


# -- finding sh ---------------------------------------------------------------------------------


def test_find_sh_on_path() -> None:
    assert gate.find_sh(lambda name: f"/usr/bin/{name}", "linux") == "/usr/bin/sh"


def test_find_sh_missing_on_linux() -> None:
    assert gate.find_sh(lambda name: None, "linux") is None


def test_find_sh_next_to_git_on_windows(tmp_path: Path) -> None:
    git = tmp_path / "Git" / "cmd" / "git.exe"
    sh = tmp_path / "Git" / "bin" / "sh.exe"
    for path in (git, sh):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"")

    def which(name: str) -> str | None:
        return str(git) if name == "git" else None

    assert gate.find_sh(which, "win32") == str(sh.resolve())


def test_find_sh_on_windows_without_git(tmp_path: Path) -> None:
    assert gate.find_sh(lambda name: None, "win32") is None
    git = tmp_path / "cmd" / "git.exe"

    def which(name: str) -> str | None:
        return str(git) if name == "git" else None

    assert gate.find_sh(which, "win32") is None


# -- file-set check (--full) --------------------------------------------------------------------


def make_tree(root: Path) -> None:
    for relative, text in {
        ".gitignore": ".venv/\n*.pyc\n",
        "README.md": "x\n",
        "src/m.py": "x = 1\n",
        "src/m.pyc": "",
        ".venv/lib/x.py": "",
    }.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def injected_runner(
    git_files: list[str], git_code: int = 0
) -> tuple[gate.CommandRunner, list[tuple[str, ...]]]:
    """repo_check runs in-process for real; git answers with the canned list (no process)."""
    calls: list[tuple[str, ...]] = []

    def run(argv: Sequence[str], cwd: Path) -> tuple[int, str]:
        command = tuple(argv)
        calls.append(command)
        if command[1:] == ("scripts/repo_check.py", "--list-files"):
            out = io.StringIO()
            code = repo_check.main(["--list-files", "--root", str(cwd)], out=out)
            return code, out.getvalue()
        assert command == gate.GIT_LS_FILES
        return git_code, "".join(name + "\0" for name in git_files)

    return run, calls


def test_file_set_check_passes_when_the_sets_agree(tmp_path: Path) -> None:
    make_tree(tmp_path)
    run, calls = injected_runner([".gitignore", "README.md", "src/m.py"])
    lines: list[str] = []
    assert gate.file_set_check("py", tmp_path, lines.append, run) == 0
    assert lines == ["file-set check: 3 walked, 3 listed, 0 differences"]
    assert calls == [("py", "scripts/repo_check.py", "--list-files"), gate.GIT_LS_FILES]


def test_file_set_check_fails_on_any_difference(tmp_path: Path) -> None:
    make_tree(tmp_path)
    run, _ = injected_runner([".gitignore", "README.md", "src/m.pyc", "docs/deleted.md"])
    lines: list[str] = []
    assert gate.file_set_check("py", tmp_path, lines.append, run) == 1
    assert lines == [
        "only in the repo_check walk: src/m.py",
        "only in git ls-files: docs/deleted.md",
        "only in git ls-files: src/m.pyc",
        "file-set check: 3 walked, 4 listed, 3 differences",
    ]


def test_file_set_check_fails_when_a_listing_fails(tmp_path: Path) -> None:
    make_tree(tmp_path)
    run, _ = injected_runner([], git_code=128)
    lines: list[str] = []
    assert gate.file_set_check("py", tmp_path, lines.append, run) == 1
    assert lines == ["file-set check: listing failed (repo_check exit 0, git exit 128)"]


def test_repo_check_list_files_option(tmp_path: Path) -> None:
    make_tree(tmp_path)
    out = io.StringIO()
    assert repo_check.main(["--list-files", "--root", str(tmp_path)], out=out) == 0
    assert out.getvalue() == ".gitignore\nREADME.md\nsrc/m.py\n"

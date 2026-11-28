"""CLI (PLAN.md section 2.9), in-process through `main(argv)`: `--version` (D31), `detect`, the
generators with `--check`, and the exit codes (0 ok, 1 alerts or drift, 2 usage or input error).
Files are written only below `tmp_path`."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

import webseclab
from scripts.entry_point import run_webseclab_main
from webseclab import artifacts
from webseclab.artifacts import Kind
from webseclab.classes.catalog import entry
from webseclab.cli import main
from webseclab.metrics.tables import BEGIN, END, OWASP_BEGIN, OWASP_END


def test_version_prints_dunder_version() -> None:
    out = io.StringIO()
    assert main(["--version"], stdout=out) == 0
    assert out.getvalue() == webseclab.__version__ + "\n"


def test_no_arguments_prints_usage_and_exits_2() -> None:
    out = io.StringIO()
    assert main([], stdout=out) == 2
    assert out.getvalue().startswith("usage: webseclab")


def test_unknown_option_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--no-such-option"]) == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_help_exits_0(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == 0
    assert "--version" in capsys.readouterr().out


def test_default_stdout_is_sys_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == webseclab.__version__


def test_module_entry_point(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["webseclab", "--version"])
    with pytest.raises(SystemExit) as stop:
        run_webseclab_main()
    assert stop.value.code == 0
    assert capsys.readouterr().out.strip() == webseclab.__version__


def test_version_is_a_plain_release_string() -> None:
    parts = webseclab.__version__.split(".")
    assert len(parts) == 3
    assert all(part.isdigit() for part in parts)


# -- detect -------------------------------------------------------------------------------------


@pytest.fixture
def attack_logs(tmp_path: Path) -> tuple[Path, Path]:
    data = artifacts.dataset(entry("sqli"), Kind.ATTACK)
    access, app = tmp_path / "attack.access.log", tmp_path / "attack.app.jsonl"
    access.write_text(data.access_text, encoding="utf-8", newline="\n")
    app.write_text(data.app_text, encoding="utf-8", newline="\n")
    return access, app


def run_cli(argv: list[str]) -> tuple[int, str]:
    out = io.StringIO()
    return main(argv, stdout=out), out.getvalue()


def test_detect_text(attack_logs: tuple[Path, Path]) -> None:
    access, app = attack_logs
    code, text = run_cli(["detect", str(access), "--app-log", str(app)])
    assert code == 0
    lines = text.splitlines()
    assert lines[0].startswith(
        "g001 WEBLAB-SQLI-001 high 203.0.113.7 2026-11-01T09:30:00+00:00 to "
        "2026-11-01T09:30:55+00:00: 12 alerts, lines 1-12; first: "
    )
    assert lines[1:] == [
        "12 alert(s) in 1 group(s) (sqli: 12); access log: 12 line(s), 0 skipped; "
        "app log: 12 line(s), 0 skipped"
    ]


def test_detect_json_and_fail_on_alert(attack_logs: tuple[Path, Path]) -> None:
    access, _ = attack_logs
    code, text = run_cli(["detect", str(access), "--format", "json", "--fail-on-alert"])
    assert code == 1
    alerts = json.loads(text)
    assert [a["access_lines"] for a in alerts] == [[line] for line in range(1, 13)]
    assert {a["group_id"] for a in alerts} == {"g001"}
    assert alerts[0]["source_file"] == access.as_posix()


def test_detect_class_filter_and_clean_log(tmp_path: Path) -> None:
    log = tmp_path / "benign.log"
    log.write_text(
        artifacts.dataset(entry("sqli"), Kind.BENIGN).access_text, encoding="utf-8", newline="\n"
    )
    code, text = run_cli(["detect", str(log), "--class", "sqli", "--fail-on-alert"])
    assert code == 0
    assert text == "0 alert(s); access log: 30 line(s), 0 skipped\n"


def test_detect_escapes_control_characters(tmp_path: Path) -> None:
    log = tmp_path / "evil.log"
    log.write_text(
        '203.0.113.7 - - [01/Nov/2026:09:30:00 +0000] "GET /s?q=%27--\\x1b[31m HTTP/1.1" '
        '200 1 "-" "-" "-"\n',
        encoding="utf-8",
        newline="\n",
    )
    code, text = run_cli(["detect", str(log)])
    assert code == 0
    assert "\x1b" not in text
    assert "\\x1b[31m" in text


def test_detect_input_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, text = run_cli(["detect", str(tmp_path / "missing.log")])
    assert code == 2
    assert text.startswith("webseclab: cannot read")
    assert main(["detect", "x.log", "--class", "nope"]) == 2
    assert "invalid choice" in capsys.readouterr().err


# -- generators ---------------------------------------------------------------------------------


def seed_root(root: Path) -> None:
    text = f"# x\n{BEGIN}\n{END}\n{OWASP_BEGIN}\n{OWASP_END}\n"
    (root / "README.md").write_text(text, encoding="utf-8", newline="\n")


@pytest.mark.parametrize(
    ("command", "files"),
    [
        pytest.param(["gen-logs"], 45, marks=pytest.mark.slow),
        (["diff"], 6),
        (["eval", "--write-readme"], 2),
    ],
)
def test_generators_write_then_check_clean(tmp_path: Path, command: list[str], files: int) -> None:
    seed_root(tmp_path)
    check = [command[0], "--check", "--root", str(tmp_path)]
    if command[0] != "eval":
        assert run_cli(check)[0] == 1  # nothing generated yet: drift
    code, text = run_cli([*command, "--root", str(tmp_path)])
    assert (code, text) == (0, f"{command[0]}: wrote {files} file(s)\n")
    assert run_cli(check) == (0, f"{command[0]} --check: 0 file(s) differ\n")


def test_generated_files_use_lf(tmp_path: Path) -> None:
    run_cli(["gen-logs", "--root", str(tmp_path)])
    data = (tmp_path / "labs/sqli/logs/attack.access.log").read_bytes()
    assert b"\r" not in data
    assert data.endswith(b"\n")


def test_check_reports_each_drifted_file(tmp_path: Path) -> None:
    run_cli(["gen-logs", "--root", str(tmp_path)])
    (tmp_path / "labs/sqli/logs/benign.access.log").write_text(
        "edited\n", encoding="utf-8", newline="\n"
    )
    code, text = run_cli(["gen-logs", "--check", "--root", str(tmp_path)])
    assert code == 1
    assert text == ("drift: labs/sqli/logs/benign.access.log\ngen-logs --check: 1 file(s) differ\n")


def test_eval_prints_the_table() -> None:
    code, text = run_cli(["eval"])
    assert code == 0
    assert text.splitlines()[2:] == [
        "| sqli | 12 | 12 | 100.0% | 30 | 0 | 0.0% | 0 / 6 | 0 / 2 | 0 / 2 |",
        "| xss | 14 | 14 | 100.0% | 30 | 0 | 0.0% | 0 / 10 | 0 / 2 | 0 / 1 |",
        "| brute_force | 111 | 111 | 100.0% | 42 | 0 | 0.0% | 0 / 35 | 0 / 7 | 0 / 0 |",
        "| idor | 56 | 53 | 94.6% | 58 | 0 | 0.0% | 0 / 45 | 2 / 3 | 0 / 0 |",
        "| path_traversal | 14 | 14 | 100.0% | 28 | 0 | 0.0% | 0 / 7 | 0 / 0 | 0 / 3 |",
        "| cmdi | 14 | 14 | 100.0% | 28 | 0 | 0.0% | 0 / 21 | 0 / 4 | 0 / 1 |",
    ]


def test_detect_stored_xss_needs_the_app_log(tmp_path: Path) -> None:
    data = artifacts.dataset(entry("xss"), Kind.ATTACK)
    access, app = tmp_path / "attack.access.log", tmp_path / "attack.app.jsonl"
    access.write_text(data.access_text, encoding="utf-8", newline="\n")
    app.write_text(data.app_text, encoding="utf-8", newline="\n")
    _, alone = run_cli(["detect", str(access), "--class", "xss"])
    _, paired = run_cli(["detect", str(access), "--app-log", str(app), "--class", "xss"])
    assert "WEBLAB-XSS-002" not in alone
    assert alone.splitlines()[-1].startswith("10 alert(s) in 1 group(s) (xss: 10)")
    assert paired.count("WEBLAB-XSS-002") == 1
    assert "4 alerts, lines 11-14;" in paired
    assert paired.splitlines()[-1].startswith("14 alert(s) in 2 group(s) (xss: 14)")


def test_eval_without_markers_and_bad_root(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# no markers\n", encoding="utf-8")
    code, text = run_cli(["eval", "--check", "--root", str(tmp_path)])
    assert code == 2
    assert "webseclab: README.md needs exactly one" in text
    code, text = run_cli(["diff", "--root", str(tmp_path / "missing")])
    assert code == 2
    assert "not a directory" in text


def test_eval_modes_are_exclusive(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["eval", "--check", "--write-readme"]) == 2
    assert "not allowed with" in capsys.readouterr().err

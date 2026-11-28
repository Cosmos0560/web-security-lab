"""CLI skeleton: `--version` prints the single version source (D31); usage errors exit 2."""

from __future__ import annotations

import io
import runpy
import sys

import pytest

import webseclab
from webseclab.cli import main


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
        runpy.run_module("webseclab", run_name="__main__", alter_sys=False)
    assert stop.value.code == 0
    assert capsys.readouterr().out.strip() == webseclab.__version__


def test_version_is_a_plain_release_string() -> None:
    parts = webseclab.__version__.split(".")
    assert len(parts) == 3
    assert all(part.isdigit() for part in parts)

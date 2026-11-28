"""CI policy (PLAN.md section 8, D24): permissions, SHA pins with version comments, the exact
matrix, no secrets, no URLs or VCS requirements in run steps."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
WORKFLOW = REPO / ".github" / "workflows" / "ci.yml"

# Supplied by the owner in P1 (Q2); pinned exactly, each with its version comment.
PINS = {
    "actions/checkout": ("3d3c42e5aac5ba805825da76410c181273ba90b1", "v7.0.1"),
    "actions/setup-python": ("6d4fd22b20465ccc0f7354476588e8df7c9ca0e0", "v7.1.0"),
}
USES_LINE = re.compile(r"^\s*-?\s*uses:\s*(\S+)@(\S+?)(?:\s+#\s*(\S+))?\s*$")

pytestmark = pytest.mark.reads_repository


@pytest.fixture(scope="module")
def text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def workflow(text: str) -> dict[Any, Any]:
    data = yaml.safe_load(text)
    assert isinstance(data, dict)
    return data


def job(workflow: dict[Any, Any]) -> dict[str, Any]:
    jobs = workflow["jobs"]
    assert list(jobs) == ["gate"]
    gate_job: dict[str, Any] = jobs["gate"]
    return gate_job


def test_triggers(workflow: dict[Any, Any]) -> None:
    triggers = workflow.get("on", workflow.get(True))  # YAML 1.1 reads a bare `on` as True
    assert triggers == {"push": {"branches": ["main"]}, "pull_request": None}


def test_permissions_are_read_only(workflow: dict[Any, Any]) -> None:
    assert workflow["permissions"] == {"contents": "read"}
    assert "permissions" not in job(workflow)


def test_concurrency(workflow: dict[Any, Any]) -> None:
    assert workflow["concurrency"] == {
        "group": "ci-${{ github.ref }}",
        "cancel-in-progress": True,
    }


def test_exact_matrix_and_limits(workflow: dict[Any, Any]) -> None:
    gate_job = job(workflow)
    assert gate_job["strategy"] == {
        "fail-fast": False,
        "matrix": {
            "os": ["ubuntu-24.04", "windows-2025"],
            "python-version": ["3.11", "3.12", "3.13"],
        },
    }
    assert gate_job["timeout-minutes"] == 20
    assert gate_job["runs-on"] == "${{ matrix.os }}"


def test_actions_are_pinned_by_sha_with_version_comments(text: str) -> None:
    uses = [USES_LINE.match(line) for line in text.splitlines() if "uses:" in line]
    assert all(match is not None for match in uses)
    found = {m.group(1): (m.group(2), m.group(3)) for m in uses if m is not None}
    assert found == PINS
    for sha, comment in found.values():
        assert re.fullmatch(r"[0-9a-f]{40}", sha)
        assert comment is not None
        assert re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", comment)


def test_steps(workflow: dict[Any, Any]) -> None:
    steps = job(workflow)["steps"]
    checkout, setup, install, gate_step = steps
    assert checkout["with"] == {"persist-credentials": False}
    assert setup["with"] == {"python-version": "${{ matrix.python-version }}"}
    assert "cache" not in setup.get("with", {})
    assert install["run"] == 'python -m pip install -e ".[dev]"'
    assert gate_step["run"] == "python scripts/gate.py --full"


def test_no_secrets_urls_or_vcs_requirements(text: str, workflow: dict[Any, Any]) -> None:
    assert "secrets." not in text
    runs = [step["run"] for step in job(workflow)["steps"] if "run" in step]
    assert runs
    for run in runs:
        assert "://" not in run
        assert "git+" not in run

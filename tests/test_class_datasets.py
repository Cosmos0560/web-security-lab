"""Rules every class's dataset and writeup follow (owner decision, P3): at least 10 attack
requests, 25 benign requests and 5 named hard negatives; and the log lines a class README quotes
are real lines of its generated logs."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from webseclab import artifacts
from webseclab.classes.catalog import CLASSES, ClassEntry
from webseclab.detect.registry import detectors_for
from webseclab.detect.runner import run_detectors

REPO = Path(__file__).resolve().parent.parent
MIN_ATTACKS = 10
MIN_BENIGN = 25
MIN_HARD_NEGATIVES = 5
LOG_LINE = re.compile(r"^(?:[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ - - \[|\{\"ts\":)")


def _ids(entry: ClassEntry) -> str:
    return entry.info.class_id


@pytest.mark.parametrize("entry", CLASSES, ids=_ids)
def test_dataset_minimums(entry: ClassEntry) -> None:
    hard = [s.name for s in entry.benign if s.hard_negative]
    # Distinct requests, not one request repeated.
    assert len({(s.method, s.target, s.body) for s in entry.attacks}) >= MIN_ATTACKS
    assert len(entry.benign) >= MIN_BENIGN
    assert len(set(hard)) >= MIN_HARD_NEGATIVES
    assert len({s.name for s in entry.attacks}) == len(entry.attacks)
    assert not any(s.hard_negative for s in entry.attacks)


@pytest.mark.parametrize("entry", CLASSES, ids=_ids)
def test_no_detector_fires_on_any_benign_traffic(entry: ClassEntry) -> None:
    """`webseclab detect` runs every detector by default, so each must stay quiet on the other
    classes' benign requests too."""
    data = artifacts.dataset(entry, artifacts.Kind.BENIGN)
    result = run_detectors(
        detectors_for(None), data.access_text, data.app_text, source_file=data.access_path
    )
    assert [(a.rule_id, a.target, a.evidence) for a in result.alerts] == []


@pytest.mark.reads_repository
@pytest.mark.parametrize("entry", CLASSES, ids=_ids)
def test_readme_log_samples_are_generated_lines(entry: ClassEntry) -> None:
    generated: set[str] = set()
    for kind in artifacts.Kind:
        data = artifacts.dataset(entry, kind)
        generated.update(data.access_text.split("\n"), data.app_text.split("\n"))
    readme = REPO / "labs" / entry.info.class_id / "README.md"
    quoted = [
        line for line in readme.read_text(encoding="utf-8").split("\n") if LOG_LINE.match(line)
    ]
    assert quoted, "the README quotes no log line"
    assert [line for line in quoted if line not in generated] == []

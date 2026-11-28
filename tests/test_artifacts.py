"""Generated files and metrics (PLAN.md D18, D19, D28, section 2.7): deterministic regeneration,
the D17 pairing, the metrics table, and drift detection on a temporary copy."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from tests.test_detect import make_alert
from webseclab import artifacts
from webseclab.artifacts import Group, Kind
from webseclab.classes.catalog import CLASSES, entry
from webseclab.detect.registry import detectors_for
from webseclab.metrics.rates import ClassMetrics, EvasionSample, flagged_lines, measure, rate
from webseclab.metrics.tables import (
    BEGIN,
    CAPTION,
    END,
    HEADERS,
    OWASP_BEGIN,
    OWASP_END,
    MarkerError,
    metrics_block,
    metrics_table,
    owasp_block,
    owasp_document,
    owasp_table,
    replace_block,
)

SQLI = entry("sqli")
README_STUB = f"# x\n\n{BEGIN}\nold\n{END}\n\n{OWASP_BEGIN}\nold\n{OWASP_END}\n"


def test_catalog_lookup() -> None:
    assert SQLI.info.class_id == "sqli"
    with pytest.raises(KeyError):
        entry("nope")


@pytest.mark.parametrize("kind", list(Kind))
def test_datasets_are_deterministic_and_paired(kind: Kind) -> None:
    first, second = artifacts.dataset(SQLI, kind), artifacts.dataset(SQLI, kind)
    assert (first.access_text, first.app_text) == (second.access_text, second.app_text)
    assert first.access_text.isascii()
    assert first.app_text.isascii()
    lines = first.access_text.count("\n")
    assert lines == first.app_text.count("\n") == len(first.scenarios)
    assert first.access_path == f"labs/sqli/logs/{kind.value}.access.log"
    assert first.app_path == f"labs/sqli/logs/{kind.value}.app.jsonl"


def test_attack_log_starts_at_its_own_time() -> None:
    attack = artifacts.dataset(SQLI, Kind.ATTACK)
    benign = artifacts.dataset(SQLI, Kind.BENIGN)
    assert "[01/Nov/2026:09:30:00 +0000]" in attack.access_text.split("\n")[0]
    assert "[01/Nov/2026:09:00:00 +0000]" in benign.access_text.split("\n")[0]


def test_alert_example_is_the_first_attack_alert() -> None:
    files = artifacts.class_files(SQLI)
    example = json.loads(files["labs/sqli/alert.example.json"])
    assert example["access_lines"] == [1]
    assert example["source_file"] == "labs/sqli/logs/attack.access.log"


def test_fix_diff_is_the_real_unified_diff() -> None:
    diff = artifacts.fix_diff(SQLI)
    assert diff.startswith(
        "--- a/src/webseclab/classes/sqli/vulnerable.py\n"
        "+++ b/src/webseclab/classes/sqli/fixed.py\n"
    )
    assert "-            f\" WHERE hidden = 0 AND name LIKE '%{query}%'\"\n" in diff
    assert "+            rows = state.db.execute(sql, (like_pattern(query),)).fetchall()\n" in diff
    assert artifacts.source_path(SQLI.fixed) == "src/webseclab/classes/sqli/fixed.py"


def test_hard_negative_lines() -> None:
    lines = artifacts.hard_negative_lines(SQLI.benign)
    assert len(lines) == 6
    assert all(SQLI.benign[n - 1].hard_negative for n in lines)


def test_class_metrics_for_sqli() -> None:
    metrics = artifacts.class_metrics(SQLI)
    assert metrics.attack_flagged == metrics.attack_lines == len(SQLI.attacks)
    assert (metrics.benign_flagged, metrics.hard_negatives_flagged) == (0, 0)
    assert metrics.hard_negatives == 6


# -- metrics ------------------------------------------------------------------------------------


def test_flagged_lines_and_measure() -> None:
    alerts = [make_alert(access_lines=(1,), app_lines=(2,)), make_alert(access_lines=(9,))]
    assert flagged_lines(alerts) == {1, 2, 9}
    result = measure(
        "x",
        attack_lines=3,
        attack_alerts=alerts,
        benign_lines=4,
        benign_alerts=[make_alert(access_lines=(2,))],
        hard_negative_lines=[2, 3],
        # Four samples. Working: flagged by its second line, and missed. Not working: flagged
        # by an app-log line, and missed.
        evasion_alerts=[make_alert(access_lines=(2,), app_lines=(5,))],
        evasion_samples=[
            EvasionSample((1, 2), True),
            EvasionSample((3, 4), True),
            EvasionSample((5,), False),
            EvasionSample((6,), False),
        ],
    )
    # Line 9 is out of range and ignored.
    assert result == ClassMetrics("x", 3, 2, 4, 1, 2, 1, 2, 1, 2, 1)


def test_rate() -> None:
    assert rate(1, 3) == "33.3%"
    assert rate(0, 0) == "n/a"
    assert rate(4, 4) == "100.0%"


def test_metrics_table_layout() -> None:
    table = metrics_table([ClassMetrics("sqli", 4, 4, 11, 0, 4, 0, 5, 1, 2, 0)])
    lines = table.splitlines()
    assert lines[0] == "| " + " | ".join(HEADERS) + " |"
    assert HEADERS[-2:] == (
        "Working evasion samples flagged / working evasion samples (the rest are blind spots)",
        "Non-working evasion samples flagged / non-working evasion samples",
    )
    assert lines[1] == "|---|---|---|---|---|---|---|---|---|---|"
    assert lines[2] == "| sqli | 4 | 4 | 100.0% | 11 | 0 | 0.0% | 0 / 4 | 1 / 5 | 0 / 2 |"
    assert "each one not flagged is a real blind spot" in CAPTION
    block = metrics_block([])
    assert block.startswith(BEGIN + "\n" + CAPTION + "\n\n")
    assert block.endswith(END)
    assert "a low number is expected" in CAPTION
    assert "hard negatives are counted in lines too, in every class" in CAPTION


def test_owasp_table_layout() -> None:
    table = owasp_table([SQLI.info, entry("xss").info])
    xss = ("xss", "A03:2021 Injection", "CWE-79", "T1189, T1059.007")
    assert table.splitlines() == [
        "| Class | OWASP Top 10 2021 | CWE | ATT&CK | Rules |",
        "|---|---|---|---|---|",
        "| sqli | A03:2021 Injection | CWE-89 | T1190 | WEBLAB-SQLI-001 |",
        "| " + " | ".join(xss) + " | WEBLAB-XSS-001, WEBLAB-XSS-002 |",
    ]
    block = owasp_block([SQLI.info])
    assert block.startswith(OWASP_BEGIN + "\n| Class |")
    assert block.endswith("|\n" + OWASP_END)
    assert owasp_document([SQLI.info]).startswith("# OWASP mapping\n\nGenerated by ")
    assert owasp_document([SQLI.info]).endswith(owasp_table([SQLI.info]))


def test_the_owasp_mapping_matches_the_detectors() -> None:
    """The table is built from the class definitions, so those must say what the rules are."""
    for item in CLASSES:
        detectors = [d.info for d in detectors_for([item.info.class_id])]
        assert tuple(info.rule_id for info in detectors) == item.info.rule_ids
        assert {info.attack_ids for info in detectors} == {item.info.attack_ids}


@pytest.mark.parametrize(
    "text",
    ["no markers", f"{BEGIN}\n{BEGIN}\n{END}", f"{END}\n{BEGIN}", f"{BEGIN} only"],
)
def test_replace_block_needs_the_markers_in_order(text: str) -> None:
    with pytest.raises(MarkerError):
        replace_block(text, "x")


def test_replace_block() -> None:
    tail = f"\n\n{OWASP_BEGIN}\nold\n{OWASP_END}\n"
    assert replace_block(README_STUB, "NEW") == "# x\n\nNEW" + tail
    changed = replace_block(README_STUB, "NEW", begin=OWASP_BEGIN, end=OWASP_END)
    assert changed == f"# x\n\n{BEGIN}\nold\n{END}\n\nNEW\n"


# -- drift --------------------------------------------------------------------------------------


def write_all(root: Path) -> None:
    (root / "README.md").write_text(README_STUB, encoding="utf-8", newline="\n")
    for relative, text in artifacts.generated_files(root).items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


@pytest.mark.slow  # regenerates every dataset more than once
def test_no_drift_after_generation(tmp_path: Path) -> None:
    write_all(tmp_path)
    assert artifacts.drift(tmp_path) == []


@pytest.mark.parametrize(
    "relative",
    [
        "labs/sqli/logs/attack.access.log",
        "labs/sqli/logs/benign.app.jsonl",
        "labs/sqli/fix.diff",
        "labs/sqli/alert.example.json",
        "labs/sqli/logs/evasion.access.log",
        "labs/idor/logs/evasion.app.jsonl",
        "examples/demo/access.log",
        "examples/demo/app.jsonl",
        "examples/demo/expected-detect.txt",
        "README.md",
        "docs/owasp-mapping.md",
    ],
)
@pytest.mark.slow  # regenerates every dataset more than once
def test_a_manual_edit_is_drift(tmp_path: Path, relative: str) -> None:
    write_all(tmp_path)
    path = tmp_path / relative
    # Appended, so that README.md changes outside its generated blocks too: that must not count.
    edited = path.read_text(encoding="utf-8")
    if relative == "README.md":
        edited = edited.replace("| sqli |", "| sqlj |", 1)
    else:
        edited = edited.replace("1", "2", 1) + "x"
    path.write_text(edited, encoding="utf-8", newline="\n")
    assert artifacts.drift(tmp_path) == [relative]


# One hand-edited cell per generated table: a better-looking number, a different category.
TABLE_EDITS = (
    ("README.md", "| 56 | 53 | 94.6% |", "| 56 | 56 | 100.0% |"),
    ("README.md", "| 2 / 3 |", "| 3 / 3 |"),
    ("README.md", "| cmdi | A03:2021 Injection |", "| cmdi | A01:2021 Broken Access Control |"),
    ("docs/owasp-mapping.md", "T1189, T1059.007", "T1189"),
)


@pytest.mark.slow  # regenerates every dataset more than once
def test_a_hand_edited_table_cell_is_drift(tmp_path: Path) -> None:
    write_all(tmp_path)
    for relative, generated, edited in TABLE_EDITS:
        path = tmp_path / relative
        original = path.read_text(encoding="utf-8")
        assert original.count(generated) == 1, generated
        path.write_text(original.replace(generated, edited), encoding="utf-8", newline="\n")
        assert artifacts.drift(tmp_path, [Group.README]) == [relative], edited
        path.write_text(original, encoding="utf-8", newline="\n")
    assert artifacts.drift(tmp_path, [Group.README]) == []


@pytest.mark.slow  # regenerates every dataset more than once
def test_text_outside_the_generated_blocks_is_not_drift(tmp_path: Path) -> None:
    write_all(tmp_path)
    path = tmp_path / "README.md"
    path.write_text(
        path.read_text(encoding="utf-8") + "More prose.\n", encoding="utf-8", newline="\n"
    )
    assert artifacts.drift(tmp_path, [Group.README]) == []


@pytest.mark.slow  # regenerates every dataset more than once
def test_missing_and_undecodable_files_are_drift(tmp_path: Path) -> None:
    write_all(tmp_path)
    (tmp_path / "labs/sqli/fix.diff").unlink()
    (tmp_path / "labs/sqli/alert.example.json").write_bytes(b"\xff")
    assert artifacts.drift(tmp_path, [Group.LOGS, Group.DIFF]) == [
        "labs/sqli/alert.example.json",
        "labs/sqli/fix.diff",
    ]


def test_readme_without_markers_raises(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# no markers\n", encoding="utf-8")
    with pytest.raises(MarkerError):
        artifacts.drift(tmp_path, [Group.README])


def test_every_class_generates_files() -> None:
    files = artifacts.generated_files(Path("."), [Group.LOGS, Group.DIFF])
    for class_entry in CLASSES:
        class_id = class_entry.info.class_id
        assert {
            f"labs/{class_id}/logs/attack.access.log",
            f"labs/{class_id}/logs/attack.app.jsonl",
            f"labs/{class_id}/logs/benign.access.log",
            f"labs/{class_id}/logs/benign.app.jsonl",
            f"labs/{class_id}/logs/evasion.access.log",
            f"labs/{class_id}/logs/evasion.app.jsonl",
            f"labs/{class_id}/alert.example.json",
            f"labs/{class_id}/fix.diff",
        } <= set(files)


def test_an_attack_log_without_alerts_is_a_generation_error() -> None:
    quiet = replace(SQLI, attacks=SQLI.benign)
    with pytest.raises(artifacts.GenerationError, match="no alert"):
        artifacts.class_files(quiet)

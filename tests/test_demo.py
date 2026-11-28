"""`webseclab demo CLASS` and the mixed log of `examples/demo/` (PLAN.md section 2.9)."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from webseclab import artifacts
from webseclab.classes.catalog import CLASSES, ClassEntry, entry
from webseclab.classes.scenarios import run
from webseclab.cli import main
from webseclab.demo import demo_report, stories
from webseclab.demo_log import DEMO_START, demo_attacks, demo_scenarios, pick
from webseclab.detect.registry import DETECTORS, detectors_for
from webseclab.detect.runner import DetectionResult, run_detectors
from webseclab.logs.formats import pairing_mismatches
from webseclab.wsgi.app import Variant

REPO = Path(__file__).resolve().parent.parent


def _ids(item: ClassEntry) -> str:
    return item.info.class_id


def run_cli(argv: list[str]) -> tuple[int, str]:
    out = io.StringIO()
    return main(argv, stdout=out), out.getvalue()


# -- demo CLASS ----------------------------------------------------------------------------------


@pytest.mark.parametrize("item", CLASSES, ids=_ids)
def test_the_stories_are_the_attack_scenarios(item: ClassEntry) -> None:
    assert tuple(s for story in stories(item) for s in story.requests) == item.attacks


@pytest.mark.parametrize("item", CLASSES, ids=_ids)
def test_every_story_shows_payload_both_outcomes_and_the_verdict(item: ClassEntry) -> None:
    code, text = run_cli(["demo", item.info.class_id])
    assert code == 0
    blocks = text.split("\n\n")
    assert "never use against real systems" in blocks[0]
    assert len(blocks) == len(stories(item)) + 2
    for story, block in zip(stories(item), blocks[1:-1], strict=True):
        lines = block.splitlines()
        assert story.name in lines[0]
        for label in ("payload:", "vulnerable:", "fixed:", "detector:"):
            assert sum(line.startswith(f"   {label}") for line in lines) == 1, (story.name, label)
    # The last line agrees with the metrics table: the same lines flagged out of the same total.
    metrics = artifacts.class_metrics(item)
    assert blocks[-1] == (
        f"{metrics.attack_flagged} of {metrics.attack_lines} attack log line(s) flagged, "
        "on the logs of the vulnerable app.\n"
    )


@pytest.mark.parametrize(
    ("class_id", "vulnerable", "fixed", "verdict"),
    [
        (
            "sqli",
            "vulnerable: 200, 12 result(s)",
            "fixed:      200, 0 result(s)",
            "detector:   WEBLAB-SQLI-001 (high) on 1 of 1 line(s)",
        ),
        (
            "xss",
            "vulnerable: 200, the payload is in the page as markup (it would run)",
            "fixed:      200, the payload is in the page as text (escaped)",
            "detector:   WEBLAB-XSS-002 (high) on 1 of 1 line(s)",
        ),
        (
            "brute_force",
            "vulnerable: 11 refused, 1 signed in",
            "fixed:      12 refused, 0 signed in",
            "WEBLAB-AUTH-002 (high) on 1 of 12 line(s)",
        ),
        (
            "idor",
            "vulnerable: served 15 of other users' invoices and 15 own; 0 answered 404",
            "fixed:      served 0 of other users' invoices and 15 own; 15 answered 404",
            "WEBLAB-IDOR-001 (high) on 15 of 31 line(s)",
        ),
        (
            "path_traversal",
            "vulnerable: 200, a file outside the download folder was served",
            "fixed:      400, nothing outside the download folder",
            "detector:   WEBLAB-PATH-001 (high) on 1 of 1 line(s)",
        ),
        (
            "cmdi",
            "vulnerable: 200, 2 command(s) would run (simulated)",
            "fixed:      400, refused: no command",
            "detector:   WEBLAB-CMDI-001 (critical) on 1 of 1 line(s)",
        ),
    ],
)
def test_the_outcomes_of_each_class(
    class_id: str, vulnerable: str, fixed: str, verdict: str
) -> None:
    text = demo_report(class_id)
    for expected in (vulnerable, fixed, verdict):
        assert expected in text


def test_a_post_body_and_a_story_without_alerts_are_shown() -> None:
    assert 'POST "/comments" body "body=' in demo_report("xss")
    # IDOR's "chosen foreign ids" stays below the enumeration threshold: only one rule.
    chosen = demo_report("idor").split("\n\n")[2]
    assert "WEBLAB-IDOR-002" not in chosen


def test_demo_needs_a_known_class(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["demo", "nope"]) == 2
    assert "invalid choice" in capsys.readouterr().err
    assert main(["demo"]) == 2
    with pytest.raises(KeyError):
        demo_report("nope")


# -- the mixed demo log --------------------------------------------------------------------------


def _demo_result() -> DetectionResult:
    files = artifacts.demo_files()
    return run_detectors(
        detectors_for(None),
        files[artifacts.DEMO_ACCESS],
        files[artifacts.DEMO_APP],
        source_file=artifacts.DEMO_ACCESS,
    )


def test_every_demo_request_is_answered_as_its_scenario_expects() -> None:
    scenarios = demo_scenarios()
    results, sink = run(scenarios, Variant.VULNERABLE, start=DEMO_START)
    for result in results:
        check = result.scenario.vulnerable_check
        assert check is not None
        assert check(result.response), (result.scenario.name, result.response.text)
    assert pairing_mismatches(sink.access, sink.app) == []


def test_the_demo_log_alerts_on_attacks_only_and_on_every_rule() -> None:
    scenarios = demo_scenarios()
    attacks = demo_attacks()
    benign = {n for n, s in enumerate(scenarios, start=1) if s not in attacks}
    assert len(benign) == len(scenarios) - len(attacks)
    result = _demo_result()
    flagged = {n for a in result.alerts for n in (*a.access_lines, *a.app_lines)}
    assert flagged.isdisjoint(benign)
    assert len(benign) > 20
    assert any(s.hard_negative for s in scenarios)
    assert {a.rule_id for a in result.alerts} == {d.info.rule_id for d in DETECTORS}
    assert {a.class_id for a in result.alerts} == {c.info.class_id for c in CLASSES}


def test_the_demo_log_adds_no_request_of_its_own() -> None:
    known = {(s.method, s.target, s.body) for c in CLASSES for s in (*c.attacks, *c.benign)}
    assert {(s.method, s.target, s.body) for s in demo_scenarios()} <= known


def test_pick_needs_exactly_one_scenario_per_name() -> None:
    attacks = entry("sqli").attacks
    assert [s.name for s in pick(attacks, "union", "tautology")] == ["union", "tautology"]
    with pytest.raises(LookupError, match="0 scenarios"):
        pick(attacks, "nope")
    with pytest.raises(LookupError, match="2 scenarios"):
        pick((*attacks, attacks[0]), "tautology")


@pytest.mark.slow  # reads and checks the committed demo end to end
@pytest.mark.reads_repository
def test_detect_on_the_committed_demo_log_prints_the_expected_file() -> None:
    code, text = run_cli(
        [
            "detect",
            str(REPO / artifacts.DEMO_ACCESS),
            "--app-log",
            str(REPO / artifacts.DEMO_APP),
        ]
    )
    assert code == 0
    assert text == (REPO / artifacts.DEMO_EXPECTED).read_text(encoding="utf-8")

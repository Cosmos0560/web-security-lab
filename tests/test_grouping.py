"""Alert grouping in `detect` output (PLAN.md section 2.10): the key per rule, the gap boundary,
the text line, and the group id in JSON, where every alert stays."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from tests.test_detect import TS, make_alert
from webseclab.detect.grouping import (
    GROUP_GAP,
    GROUPED_BY,
    Actor,
    actor_of,
    group_alerts,
    group_ids,
)
from webseclab.detect.model import Alert
from webseclab.detect.registry import DETECTORS
from webseclab.detect.report import group_line, json_report, text_report
from webseclab.detect.runner import DetectionResult

SESSION_RULES = {"WEBLAB-IDOR-001", "WEBLAB-IDOR-002"}


def at(seconds: float, line: int, **changes: object) -> Alert:
    return make_alert(timestamp=TS + timedelta(seconds=seconds), access_lines=(line,), **changes)


def result_of(*alerts: Alert) -> DetectionResult:
    return DetectionResult(
        alerts=alerts, access_lines=9, access_skipped=(), app_lines=0, app_skipped=()
    )


def test_every_rule_says_what_it_is_grouped_by() -> None:
    assert set(GROUPED_BY) == {d.info.rule_id for d in DETECTORS}
    assert {rule for rule, actor in GROUPED_BY.items() if actor is Actor.SESSION} == SESSION_RULES


@pytest.mark.parametrize("rule_id", sorted(GROUPED_BY))
def test_the_grouping_key_of_each_rule(rule_id: str) -> None:
    """Two alerts share a group when the rule's actor is the same, whatever else differs."""
    base = {"rule_id": rule_id}
    same_session = [
        at(0, 1, session_id="sess-0001", src_ip="203.0.113.1", **base),
        at(1, 2, session_id="sess-0001", src_ip="203.0.113.2", **base),
    ]
    same_address = [
        at(0, 1, session_id="sess-0001", **base),
        at(1, 2, session_id="sess-0002", **base),
    ]
    by_session = rule_id in SESSION_RULES
    assert len(group_alerts(same_session)) == (1 if by_session else 2)
    assert len(group_alerts(same_address)) == (2 if by_session else 1)


def test_a_session_rule_without_a_session_groups_by_address() -> None:
    alert = at(0, 1, rule_id="WEBLAB-IDOR-002")
    assert actor_of(alert) == (Actor.CLIENT, "203.0.113.7")
    assert actor_of(at(0, 1, rule_id="WEBLAB-IDOR-002", session_id="sess-0009")) == (
        Actor.SESSION,
        "sess-0009",
    )


def test_different_rules_never_share_a_group() -> None:
    alerts = [at(0, 1), at(0, 1, rule_id="WEBLAB-CMDI-001")]
    assert [g.alerts[0].rule_id for g in group_alerts(alerts)] == [
        "WEBLAB-CMDI-001",
        "WEBLAB-SQLI-001",
    ]


def test_the_gap_boundary_counts_and_is_measured_from_the_previous_alert() -> None:
    gap = GROUP_GAP.total_seconds()
    assert gap == 300
    # Each exactly one gap after the one before: one group, however long the chain.
    chain = [at(0, 1), at(gap, 2), at(2 * gap, 3)]
    assert [len(g.alerts) for g in group_alerts(chain)] == [3]
    apart = [at(0, 1), at(gap + 1, 2)]
    assert [len(g.alerts) for g in group_alerts(apart)] == [1, 1]


def test_ids_follow_the_output_order_and_cover_every_alert() -> None:
    # Given out of time order; the second address starts on an earlier line.
    alerts = [
        at(10, 3),
        at(5, 2, src_ip="203.0.113.8"),
        at(0, 4),
        at(1000, 9),
    ]
    groups = group_alerts(alerts)
    assert [(g.group_id, g.members) for g in groups] == [
        ("g001", (1,)),
        ("g002", (2, 0)),
        ("g003", (3,)),
    ]
    assert group_ids(alerts) == ["g002", "g001", "g002", "g003"]
    assert group_alerts([]) == []


def test_a_group_line_has_the_count_and_the_first_and_last_line() -> None:
    (group,) = group_alerts(
        [at(0, 4, evidence="first one"), at(5, 7, evidence="second one", user="bob")]
    )
    line = group_line(group)
    assert line.startswith(
        "g001 WEBLAB-SQLI-001 high 203.0.113.7 user bob "
        f"{TS.isoformat()} to {(TS + timedelta(seconds=5)).isoformat()}: "
        "2 alerts, lines 4-7; first: m; "
    )
    assert line.endswith('GET "/search?q=%27"; evidence "first one"')
    assert "\n" not in line


def test_a_single_alert_and_its_session() -> None:
    (group,) = group_alerts([at(0, 3, rule_id="WEBLAB-IDOR-002", session_id="sess-0002")])
    line = group_line(group)
    assert f"203.0.113.7 session sess-0002 {TS.isoformat()}: 1 alert, line 3; m; " in line
    assert "first:" not in line


def test_a_group_without_access_lines_names_app_lines() -> None:
    alert = make_alert(rule_id="WEBLAB-XSS-002", access_lines=(), app_lines=(2, 6))
    (group,) = group_alerts([alert])
    assert "1 alert, app lines 2-6; " in group_line(group)


def test_nothing_from_a_log_reaches_the_terminal_unescaped() -> None:
    hostile = "a\x1b[31m\nb"
    alert = at(
        0,
        1,
        rule_id="WEBLAB-IDOR-001",
        src_ip=hostile,
        session_id=hostile,
        user=hostile,
        method=hostile,
        target=hostile,
        evidence=hostile,
        message=hostile,
    )
    (group,) = group_alerts([alert])
    line = group_line(group)
    assert "\x1b" not in line
    assert "\n" not in line
    # Address, session, user, message, method, target and evidence.
    assert line.count("\\x1b[31m") == 7


def test_text_report_summarizes_alerts_and_groups() -> None:
    text = text_report(result_of(at(0, 1), at(1, 2)))
    assert text.splitlines()[-1] == (
        "2 alert(s) in 1 group(s) (sqli: 2); access log: 9 line(s), 0 skipped"
    )
    assert len(text.splitlines()) == 2
    assert text_report(result_of()) == "0 alert(s); access log: 9 line(s), 0 skipped\n"


def test_json_keeps_every_alert_and_adds_the_group_id() -> None:
    alerts = (at(0, 1), at(1, 2), at(0, 3, src_ip="203.0.113.9"))
    data = json.loads(json_report(result_of(*alerts)))
    assert [item["group_id"] for item in data] == ["g001", "g001", "g002"]
    for item, alert in zip(data, alerts, strict=True):
        assert list(item) == ["group_id", *alert.to_dict()]
        assert {key: item[key] for key in alert.to_dict()} == alert.to_dict()

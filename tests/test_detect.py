"""Detector plumbing (PLAN.md sections 2.5 and 2.6): decode helpers, the Alert model, the app-log
join, the registry and the runner."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from webseclab.detect.base import AppIndex, truncate_evidence
from webseclab.detect.decode import (
    MAX_DECODED,
    cap,
    decode_html,
    decode_query,
    percent_decode,
    split_target,
)
from webseclab.detect.model import Alert, Severity, alert_json, alerts_json
from webseclab.detect.registry import DETECTORS, class_ids, detectors_for
from webseclab.detect.runner import run_detectors
from webseclab.logs.formats import AccessRecord, AppRecord, Event, Level

TS = datetime(2026, 11, 1, 9, 0, 0, tzinfo=UTC)


# -- decode -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("%27", "'"),
        ("%2527", "'"),  # two rounds
        ("%252527", "%27"),  # a third layer stays
        ("a+b", "a+b"),
        ("%zz", "%zz"),
        ("plain", "plain"),
        ("%C3%A9", "é"),
        ("%FF", "�"),
    ],
)
def test_percent_decode(text: str, expected: str) -> None:
    assert percent_decode(text) == expected


def test_plus_is_space_only_in_the_first_round() -> None:
    assert percent_decode("a+b", plus_is_space=True) == "a b"
    assert percent_decode("a%2Bb", plus_is_space=True) == "a+b"  # an encoded plus stays a plus


def test_decode_query_and_split_target() -> None:
    assert split_target("/a?b=c?d") == ("/a", "b=c?d")
    assert split_target("/a") == ("/a", "")
    assert decode_query("/search?q=%27+OR+1%3D1") == "q=' OR 1=1"
    assert decode_query("/search") == ""


def test_decode_html() -> None:
    assert decode_html("&lt;script&gt;") == "<script>"
    assert decode_html("&amp;lt;b&amp;gt;") == "<b>"
    assert decode_html("&amp;amp;lt;") == "&lt;"
    assert decode_html("Tom & Jerry") == "Tom & Jerry"


def test_length_cap() -> None:
    long = "%27" * (MAX_DECODED + 10)
    assert len(percent_decode(long)) <= MAX_DECODED
    assert len(decode_html("&lt;" * (MAX_DECODED + 1))) <= MAX_DECODED
    assert cap("abc", 2) == "ab"


def test_truncate_evidence() -> None:
    assert truncate_evidence("abc", 5) == "abc"
    assert truncate_evidence("abcdefgh", 5) == "ab..."


# -- model --------------------------------------------------------------------------------------


def make_alert(**changes: object) -> Alert:
    alert = Alert(
        rule_id="WEBLAB-SQLI-001",
        rule_name="name",
        class_id="sqli",
        severity=Severity.HIGH,
        timestamp=TS,
        src_ip="203.0.113.7",
        user=None,
        session_id=None,
        method="GET",
        target="/search?q=%27",
        user_agent=None,
        http_status=200,
        source_file="a.log",
        access_lines=(1,),
        app_lines=(),
        evidence="'",
        message="m",
    )
    return replace(alert, **changes)  # type: ignore[arg-type]  # test helper with loose kwargs


def test_alert_to_dict_keeps_model_order() -> None:
    data = make_alert().to_dict()
    assert list(data) == [
        "rule_id",
        "rule_name",
        "class_id",
        "severity",
        "timestamp",
        "src_ip",
        "user",
        "session_id",
        "method",
        "target",
        "user_agent",
        "http_status",
        "source_file",
        "access_lines",
        "app_lines",
        "evidence",
        "message",
    ]
    assert data["timestamp"] == "2026-11-01T09:00:00+00:00"
    assert data["severity"] == "high"


def test_alert_json_helpers() -> None:
    one = alert_json(make_alert(evidence="é"))
    assert one.endswith("}\n")
    assert "\\u00e9" in one
    many = json.loads(alerts_json([make_alert(), make_alert()]))
    assert len(many) == 2


def test_alert_validation() -> None:
    with pytest.raises(ValueError, match="timezone"):
        make_alert(timestamp=datetime(2026, 11, 1))
    with pytest.raises(ValueError, match="at most"):
        make_alert(evidence="x" * 201)


def test_severity_values() -> None:
    assert [s.value for s in Severity] == ["low", "medium", "high", "critical"]


# -- app-log join -------------------------------------------------------------------------------


def access(target: str, ts: datetime = TS) -> AccessRecord:
    return AccessRecord("192.0.2.1", ts, "GET", target, 200, 1, None, None, None)


def app(target: str, request_id: str, ts: datetime = TS) -> AppRecord:
    return AppRecord(
        ts, Level.INFO, Event.HTTP_NOT_FOUND, request_id, "192.0.2.1", "GET", target, 200,
        None, None, {},
    )  # fmt: skip


def test_app_index_pairs_identical_requests_in_order() -> None:
    index = AppIndex([(3, app("/a", "req-000001")), (7, app("/a", "req-000002"))])
    first, second, third = (index.pair(access("/a")) for _ in range(3))
    assert first is not None
    assert first[0] == 3
    assert second is not None
    assert second[0] == 7
    assert third is None
    assert index.pair(access("/b")) is None


# -- registry and runner ------------------------------------------------------------------------


def test_registry() -> None:
    assert class_ids() == ("sqli", "xss", "brute_force", "idor", "path_traversal", "cmdi")
    assert [d.info.rule_id for d in detectors_for(["xss"])] == [
        "WEBLAB-XSS-001",
        "WEBLAB-XSS-002",
    ]
    assert detectors_for(None) == list(DETECTORS)
    assert [d.info.class_id for d in detectors_for(["sqli", "sqli"])] == ["sqli"]
    with pytest.raises(KeyError):
        detectors_for(["nope"])


def test_rule_ids_are_unique_and_well_formed() -> None:
    ids = [d.info.rule_id for d in DETECTORS]
    assert len(ids) == len(set(ids))
    assert all(rule_id.startswith("WEBLAB-") for rule_id in ids)


def test_runner_counts_skipped_lines() -> None:
    line = (
        '203.0.113.7 - - [01/Nov/2026:09:30:00 +0000] "GET /search?q=%27--+ HTTP/1.1" '
        '200 1 "-" "-" "-"'
    )
    result = run_detectors(
        detectors_for(None), f"{line}\nnot a log line\n", "{}\n", source_file="x"
    )
    assert (result.access_lines, result.access_skipped) == (2, (2,))
    assert (result.app_lines, result.app_skipped) == (1, (1,))
    assert len(result.alerts) == 1
    no_app = run_detectors(detectors_for(None), "", None, source_file="x")
    assert (no_app.alerts, no_app.access_lines, no_app.app_lines) == ((), 0, 0)

"""XSS (PLAN.md section 4 P3): every payload arrives unescaped on VULNERABLE and escaped on FIXED;
benign traffic, the named hard negatives included, works on both; reflected XSS is detected from
the access log and stored XSS from the app log only."""

from __future__ import annotations

from datetime import datetime

import pytest

from webseclab.classes.scenarios import Scenario, run
from webseclab.classes.xss import scenarios as xss
from webseclab.classes.xss.detector import (
    SIGMA_RULE_ID,
    XssReflectedDetector,
    XssStoredDetector,
    find_indicator,
)
from webseclab.classes.xss.fixed import CSP
from webseclab.detect.base import Detector
from webseclab.detect.model import Alert, Severity
from webseclab.detect.runner import run_detectors
from webseclab.logs.formats import Event, Level, pairing_mismatches
from webseclab.wsgi.app import LogSink, Variant, make_app
from webseclab.wsgi.testclient import TestClient

DETECTORS: list[Detector] = [XssReflectedDetector(), XssStoredDetector()]
GREET_HARD_NEGATIVES = {"<3", "x < y > z", "Tom & Jerry", "javascript tutorial", "online=yes"}
COMMENT_HARD_NEGATIVES = {"heart", "comparison", "ampersand", "tutorial", "setting"}


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize("scenario", xss.ATTACKS, ids=lambda s: s.name)
def test_payload_works_only_on_vulnerable(variant: Variant, scenario: Scenario) -> None:
    results, _ = run([scenario], variant, start=xss.ATTACK_START)
    response = results[0].response
    assert scenario.vulnerable_check is not None
    assert scenario.fixed_check is not None
    assert scenario.vulnerable_check(response) is (variant is Variant.VULNERABLE), response.text
    assert scenario.fixed_check(response) is (variant is Variant.FIXED), response.text


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize("scenario", xss.STORED_ATTACKS, ids=lambda s: s.name)
def test_a_stored_comment_reaches_the_next_reader(variant: Variant, scenario: Scenario) -> None:
    app = make_app(variant)
    author = TestClient(app, client_ip=xss.ATTACKER_IP)
    posted = author.post(scenario.target, body=scenario.body, content_type=scenario.content_type)
    assert posted.status == 201
    page = TestClient(app, client_ip=xss.VISITOR_IPS[0]).get("/comments")
    assert scenario.vulnerable_check is not None
    raw = scenario.vulnerable_check
    # The POST answered 201 and the GET answers 200; the oracle looks at the body only.
    assert raw(page) is (variant is Variant.VULNERABLE)
    assert [r.event for r in app.sink.app] == [Event.COMMENT_CREATED, Event.PAGE_RENDERED]
    app.close()


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize("target", ["/greet?name=a", "/comments"])
def test_only_the_fixed_pages_send_a_content_security_policy(variant: Variant, target: str) -> None:
    app = make_app(variant)
    header = TestClient(app).get(target).header("Content-Security-Policy")
    assert header == (CSP if variant is Variant.FIXED else None)
    app.close()


@pytest.mark.parametrize("variant", list(Variant))
def test_comment_event_keeps_the_first_200_characters(variant: Variant) -> None:
    app = make_app(variant)
    text = "a" * 250
    TestClient(app).post("/comments", body=xss.comment_body(text), content_type=xss.FORM_TYPE)
    record = app.sink.app[0]
    assert dict(record.detail) == {"comment_id": 1, "length": 250, "body_prefix": "a" * 200}
    app.close()


@pytest.mark.parametrize("variant", list(Variant))
def test_an_empty_comment_is_rejected_and_not_stored(variant: Variant) -> None:
    app = make_app(variant)
    response = TestClient(app).post("/comments", body=b"body=", content_type=xss.FORM_TYPE)
    assert response.status == 400
    assert app.state.comments == []
    assert (app.sink.app[0].event, app.sink.app[0].level) == (Event.INPUT_REJECTED, Level.WARNING)
    app.close()


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize("scenario", xss.BENIGN, ids=lambda s: s.name)
def test_benign_traffic_works_on_both_variants(variant: Variant, scenario: Scenario) -> None:
    results, _ = run([scenario], variant, start=xss.BENIGN_START)
    check = scenario.check(variant)
    assert check is not None
    assert check(results[0].response), (scenario.name, results[0].response.status)


def test_hard_negatives_are_the_named_ones() -> None:
    names = {s.name for s in xss.BENIGN if s.hard_negative}
    assert names == GREET_HARD_NEGATIVES | COMMENT_HARD_NEGATIVES


# -- detectors ----------------------------------------------------------------------------------


def _detect(
    variant: Variant, scenarios: tuple[Scenario, ...], start: datetime
) -> tuple[list[Alert], LogSink]:
    _, sink = run(scenarios, variant, start=start)
    assert pairing_mismatches(sink.access, sink.app) == []
    result = run_detectors(DETECTORS, sink.access_text(), sink.app_text(), source_file="x")
    assert (result.access_skipped, result.app_skipped) == ((), ())
    return list(result.alerts), sink


@pytest.mark.parametrize("variant", list(Variant))
def test_detectors_flag_every_attack_line_once(variant: Variant) -> None:
    alerts, _ = _detect(variant, xss.ATTACKS, xss.ATTACK_START)
    reflected = len(xss.REFLECTED_ATTACKS)
    assert [(a.rule_id, a.access_lines) for a in alerts] == [
        ("WEBLAB-XSS-001" if line <= reflected else "WEBLAB-XSS-002", (line,))
        for line in range(1, len(xss.ATTACKS) + 1)
    ]


@pytest.mark.parametrize("variant", list(Variant))
def test_detectors_flag_no_benign_line(variant: Variant) -> None:
    assert _detect(variant, xss.BENIGN, xss.BENIGN_START)[0] == []


def test_stored_xss_is_seen_in_the_app_log_only() -> None:
    _, sink = run(xss.STORED_ATTACKS, Variant.VULNERABLE, start=xss.ATTACK_START)
    access_only = run_detectors(DETECTORS, sink.access_text(), None, source_file="x")
    assert access_only.alerts == ()
    assert "script" not in sink.access_text().replace(xss.ATTACKER_AGENT, "")
    app_only = run_detectors(DETECTORS, "", sink.app_text(), source_file="x")
    assert [a.app_lines for a in app_only.alerts] == [(1,), (2,), (3,), (4,)]
    assert all(a.access_lines == () and a.user_agent is None for a in app_only.alerts)


def test_alert_fields() -> None:
    alerts, _ = _detect(Variant.VULNERABLE, xss.ATTACKS, xss.ATTACK_START)
    first, stored = alerts[0], alerts[len(xss.REFLECTED_ATTACKS)]
    assert (first.severity, first.evidence) == (Severity.MEDIUM, "<script")
    assert "dangerous element" in first.message
    assert (stored.severity, stored.method, stored.http_status) == (Severity.HIGH, "POST", 201)
    assert stored.app_lines == stored.access_lines
    assert stored.user_agent == xss.ATTACKER_AGENT
    assert "in comment 1" in stored.message


def test_a_payload_past_the_logged_prefix_is_a_documented_miss() -> None:
    late = xss.stored("late", "a" * 200 + "<script>alert(1)</script>", "")
    _, sink = run([late], Variant.VULNERABLE, start=xss.ATTACK_START)
    result = run_detectors(DETECTORS, sink.access_text(), sink.app_text(), source_file="x")
    assert result.alerts == ()


@pytest.mark.parametrize(
    ("decoded", "indicator"),
    [
        ("<script>alert(1)</script>", "dangerous element"),
        ("<SCRIPT\nsrc=x>", "dangerous element"),
        ("<iframe", "dangerous element"),
        ("<img src=x onerror=alert(1)>", "event handler in a tag"),
        ("<a href=x onclick = go()>", "event handler in a tag"),
        ("<video/onloadstart=1 onerror=2>", "event handler in a tag"),
        ('" autofocus onfocus="alert(1)', "attribute breakout"),
        ("' onmouseover='alert(1)", "attribute breakout"),
        ('<a href="javascript:alert(1)">', "script URL"),
        ("name=javascript:alert(1)", "script URL"),
        ("url=java\tscript:alert(1)", "script URL"),
        ("next=data:text/html,x", "script URL"),
    ],
)
def test_indicators(decoded: str, indicator: str) -> None:
    found = find_indicator(decoded)
    assert found is not None, decoded
    assert found[0] == indicator


@pytest.mark.parametrize(
    "decoded",
    [
        "<3",
        "x < y > z",
        "Tom & Jerry",
        "javascript tutorial",
        "online=yes",
        "JavaScript: the good parts",
        "I like javascript:the language",
        "<b>bold</b>",
        "< script >",
        "onerror=1",
        'she said "online=yes"',
        "onboarding=true",
        "",
    ],
)
def test_hard_negative_text_has_no_indicator(decoded: str) -> None:
    assert find_indicator(decoded) is None


@pytest.mark.parametrize(
    "target",
    [
        "/greet?name=%253Cscript%253Ealert(1)",  # double-encoded
        "/greet?name=%26lt%3Bscript%26gt%3B",  # HTML entities
        "/search?q=%3Csvg%2Fonload%3Dalert(1)%3E",  # any endpoint's query string
    ],
)
def test_encoded_variants_are_flagged(target: str) -> None:
    line = (
        f'203.0.113.23 - - [01/Nov/2026:10:30:00 +0000] "GET {target} HTTP/1.1" 200 1 "-" "-" "-"\n'
    )
    result = run_detectors(DETECTORS, line, None, source_file="x")
    assert [a.rule_id for a in result.alerts] == ["WEBLAB-XSS-001"]


def test_markup_quoted_as_text_is_a_documented_false_positive() -> None:
    assert find_indicator("how do I use <script> tags?") is not None


def test_detector_metadata() -> None:
    reflected, stored = XssReflectedDetector.info, XssStoredDetector.info
    assert reflected.sigma_rule_ids == (SIGMA_RULE_ID,)
    assert stored.sigma_rule_ids == ()
    assert reflected.attack_ids == stored.attack_ids == ("T1189", "T1059.007")
    assert reflected.class_id == stored.class_id == "xss"

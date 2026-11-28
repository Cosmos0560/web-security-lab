"""IDOR (PLAN.md section 4 P4): a foreign invoice is served on VULNERABLE and is a 404 with
`access.denied` on FIXED; benign traffic works on both; IDOR-001 reads owner mismatches from the
app log; IDOR-002 counts distinct ids from the access log, from the threshold up."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import pytest

from webseclab.classes.brute_force.scenarios import FORM_TYPE, login_body
from webseclab.classes.idor import PAGE_SIZE
from webseclab.classes.idor import scenarios as idor
from webseclab.classes.idor.detector import (
    SIGMA_BASE_ID,
    SIGMA_RULE_ID,
    SPAN,
    THRESHOLD,
    IdorEnumerationDetector,
    IdorOwnerDetector,
    requested_invoice,
)
from webseclab.classes.scenarios import run
from webseclab.detect.base import Detector
from webseclab.detect.model import Alert, Severity
from webseclab.detect.runner import run_detectors
from webseclab.lab.seed import ADMIN_USERNAMES, INVOICES, USERS
from webseclab.logs.formats import (
    AccessRecord,
    AppRecord,
    Event,
    Level,
    pairing_mismatches,
)
from webseclab.wsgi.app import LogSink, ToyApp, Variant, make_app
from webseclab.wsgi.testclient import TestClient

START = datetime(2026, 11, 1, 13, 0, 0, tzinfo=UTC)
PASSWORDS = {user.username: user.password for user in USERS}
DETECTORS: list[Detector] = [IdorOwnerDetector(), IdorEnumerationDetector()]


# Tests that sign in to an app with the default settings: on FIXED that is the real PBKDF2 work
# factor, about a second a test, so the fast gate runs only the vulnerable half.
SLOW_WHEN_FIXED = [Variant.VULNERABLE, pytest.param(Variant.FIXED, marks=pytest.mark.slow)]


def signed_in(app: ToyApp, username: str) -> TestClient:
    client = TestClient(app)
    response = client.post(
        "/login", body=login_body(username, PASSWORDS[username]), content_type=FORM_TYPE
    )
    assert response.status == 200
    return client


# -- the two variants ---------------------------------------------------------------------------


def test_seed_invoices_have_two_owners_and_no_admin() -> None:
    assert sorted(INVOICES) == list(range(1001, 1061))
    assert {invoice.owner for invoice in INVOICES.values()} == {"alice", "bob"}
    assert {"admin"} == ADMIN_USERNAMES


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize("campaign", idor.CAMPAIGNS, ids=lambda c: c.name)
def test_foreign_invoices_are_served_only_on_vulnerable(
    variant: Variant, campaign: idor.Campaign
) -> None:
    results, sink = run(campaign.requests, variant, start=idor.ATTACK_START)
    for result in results:
        check = result.scenario.check(variant)
        assert check is not None
        assert check(result.response), (result.scenario.name, result.response.text)
    foreign = [
        r.response
        for r in results[1:]
        if r.response.status == 200 and json.loads(r.response.text)["owner"] != campaign.username
    ]
    assert bool(foreign) is (variant is Variant.VULNERABLE)
    assert pairing_mismatches(sink.access, sink.app) == []


@pytest.mark.parametrize("variant", list(Variant))
def test_benign_traffic_works_on_both_variants(variant: Variant) -> None:
    results, _ = run(idor.BENIGN, variant, start=idor.BENIGN_START)
    for result in results:
        check = result.scenario.check(variant)
        assert check is not None
        assert check(result.response), (result.scenario.name, result.response.text)


@pytest.mark.slow  # the fixed login runs the real password work factor
def test_fixed_answers_a_foreign_id_like_a_missing_one_and_logs_it() -> None:
    app = make_app(Variant.FIXED)
    client = signed_in(app, "bob")
    foreign, missing = client.get("/api/invoices/1001"), client.get("/api/invoices/4000")
    assert (foreign.status, foreign.headers, foreign.body) == (
        404,
        missing.headers,
        missing.body,
    )
    denied, absent = app.sink.app[1], app.sink.app[2]
    assert (denied.event, denied.level) == (Event.ACCESS_DENIED, Level.WARNING)
    assert dict(denied.detail) == {"resource": "invoice", "resource_id": 1001}
    assert (denied.user, denied.session_id, denied.status) == ("bob", "sess-0001", 404)
    assert absent.event is Event.HTTP_NOT_FOUND
    app.close()


def test_vulnerable_serves_a_foreign_invoice_and_logs_its_owner() -> None:
    app = make_app(Variant.VULNERABLE)
    response = signed_in(app, "bob").get("/api/invoices/1001")
    assert response.header("Content-Type") == "application/json"
    assert json.loads(response.text) == {"id": 1001, "owner": "alice", "amount_cents": 1037}
    record = app.sink.app[1]
    assert (record.event, record.user) == (Event.INVOICE_READ, "bob")
    assert dict(record.detail) == {"invoice_id": 1001, "owner": "alice"}
    app.close()


@pytest.mark.parametrize("variant", SLOW_WHEN_FIXED)
def test_the_administrator_reads_any_invoice(variant: Variant) -> None:
    app = make_app(variant)
    client = signed_in(app, "admin")
    assert [client.get(f"/api/invoices/{i}").status for i in (1001, 1002)] == [200, 200]
    app.close()


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize(
    ("target", "resource", "resource_id"),
    [("/api/invoices/1001", "invoice", 1001), ("/api/invoices", "invoices", None)],
)
def test_signed_out_requests_are_refused(
    variant: Variant, target: str, resource: str, resource_id: int | None
) -> None:
    app = make_app(variant)
    assert TestClient(app).get(target).status == 401
    record = app.sink.app[0]
    assert (record.event, dict(record.detail)) == (
        Event.ACCESS_DENIED,
        {"resource": resource, "resource_id": resource_id},
    )
    app.close()


@pytest.mark.parametrize("variant", SLOW_WHEN_FIXED)
@pytest.mark.parametrize(
    ("query", "page", "first", "count"),
    [
        ("", 1, 1001, PAGE_SIZE),
        ("?page=2", 2, 1021, PAGE_SIZE),
        ("?page=3", 3, 1041, PAGE_SIZE),
        ("?page=4", 4, None, 0),
        ("?page=0", 0, None, 0),
        ("?page=x", 1, 1001, PAGE_SIZE),
        ("?page=99999", 1, 1001, PAGE_SIZE),
    ],
)
def test_the_list_pages_through_ones_own_invoices_only(
    variant: Variant, query: str, page: int, first: int | None, count: int
) -> None:
    app = make_app(variant)
    body = json.loads(signed_in(app, "alice").get(f"/api/invoices{query}").text)
    assert body["page"] == page
    assert len(body["invoices"]) == count
    assert {i["owner"] for i in body["invoices"]} <= {"alice"}
    assert (body["invoices"][0]["id"] if body["invoices"] else None) == first
    app.close()


# -- detectors on the datasets ------------------------------------------------------------------


def detect(sink: LogSink, rule_id: str, *, with_app: bool = True) -> list[Alert]:
    result = run_detectors(
        [d for d in DETECTORS if d.info.rule_id == rule_id],
        sink.access_text(),
        sink.app_text() if with_app else None,
        source_file="x",
    )
    return list(result.alerts)


def test_owner_detector_flags_exactly_the_foreign_reads() -> None:
    results, sink = run(idor.ATTACKS, Variant.VULNERABLE, start=idor.ATTACK_START)
    alerts = detect(sink, "WEBLAB-IDOR-001")
    users = {s.client_ip: c.username for c in idor.CAMPAIGNS for s in c.requests}
    foreign = [
        number
        for number, r in enumerate(results, start=1)
        if r.scenario.method == "GET"
        and r.response.status == 200
        and json.loads(r.response.text)["owner"] != users[r.scenario.client_ip]
    ]
    assert [a.access_lines for a in alerts] == [(n,) for n in foreign]
    assert len(foreign) == 15 + 3 + 3
    first = alerts[0]
    assert (first.user, first.session_id, first.severity) == ("bob", "sess-0001", Severity.HIGH)
    assert first.evidence == "invoice 1001 belongs to alice"
    assert first.message == "User bob was served invoice 1001 of alice"
    assert first.user_agent == idor.ATTACKER_AGENT


def test_owner_detector_is_quiet_on_the_fixed_app() -> None:
    _, sink = run(idor.ATTACKS, Variant.FIXED, start=idor.ATTACK_START)
    assert detect(sink, "WEBLAB-IDOR-001") == []


@pytest.mark.parametrize("variant", list(Variant))
def test_enumeration_detector_flags_the_walk_and_the_probe(variant: Variant) -> None:
    _, sink = run(idor.ATTACKS, variant, start=idor.ATTACK_START)
    walk, probe = detect(sink, "WEBLAB-IDOR-002")
    assert (len(walk.access_lines), len(probe.access_lines)) == (30, THRESHOLD)
    assert (walk.user, probe.user) == ("bob", "alice")
    assert walk.evidence == (
        "30 distinct invoice ids between 1001 and 1030 over 145 s (session sess-0001)"
    )
    assert probe.message == "20 different invoices requested over 95 s by one session sess-0003"
    # Neither the sign-ins nor the three chosen ids are part of an enumeration.
    gets = {n for n, r in enumerate(sink.access, start=1) if r.method == "GET"}
    assert len(gets - set(walk.access_lines) - set(probe.access_lines)) == 3


@pytest.mark.parametrize("variant", list(Variant))
def test_both_detectors_stay_quiet_on_benign_traffic(variant: Variant) -> None:
    _, sink = run(idor.BENIGN, variant, start=idor.BENIGN_START)
    for detector in DETECTORS:
        assert detect(sink, detector.info.rule_id) == []


def test_benign_traffic_holds_the_named_hard_negatives() -> None:
    hard = [s for s in idor.BENIGN if s.hard_negative]
    stories = {s.session for s in hard}
    assert {"own-in-sequence", "admin-reads", "pages", "reload", "shared-alice"} <= stories
    own = [s for s in hard if s.session == "own-in-sequence"]
    assert len({s.target for s in own}) == THRESHOLD - 1


# -- thresholds and grouping --------------------------------------------------------------------


def asked(
    second: int, invoice_id: int, *, ip: str = "203.0.113.60", target: str | None = None
) -> AccessRecord:
    moment = START + timedelta(seconds=second)
    path = target if target is not None else f"/api/invoices/{invoice_id}"
    return AccessRecord(ip, moment, "GET", path, 200, 1, None, None, None)


def logged(record: AccessRecord, session_id: str | None, user: str | None = "bob") -> AppRecord:
    return AppRecord(
        record.timestamp, Level.INFO, Event.PAGE_RENDERED, "req-000001", record.client_ip,
        record.method, record.target, record.status, user, session_id, {"page": "x"},
    )  # fmt: skip


def enumerate_alerts(
    records: Sequence[AccessRecord], sessions: Sequence[str | None] = ()
) -> list[Alert]:
    app = [
        (n, logged(record, session))
        for n, (record, session) in enumerate(zip(records, sessions, strict=False), start=1)
    ]
    return IdorEnumerationDetector().detect(
        list(enumerate(records, start=1)), app, source_file="synthetic"
    )


def test_threshold_minus_one_is_quiet_and_the_threshold_is_not() -> None:
    assert THRESHOLD == 20
    records = [asked(n, 1001 + n) for n in range(THRESHOLD)]
    assert enumerate_alerts(records[:-1]) == []
    (alert,) = enumerate_alerts(records)
    assert alert.access_lines == tuple(range(1, THRESHOLD + 1))
    assert (alert.user, alert.session_id, alert.app_lines) == (None, None, ())
    assert alert.evidence.endswith("(address 203.0.113.60)")


def test_the_window_boundary_is_five_minutes_inclusive() -> None:
    assert timedelta(minutes=5) == SPAN
    first = [asked(n, 1001 + n) for n in range(THRESHOLD - 1)]
    assert len(enumerate_alerts([*first, asked(300, 1020)])) == 1
    assert enumerate_alerts([*first, asked(301, 1020)]) == []


def test_a_slower_walk_stays_below_the_window() -> None:
    # One new id every 16 seconds puts at most nineteen inside any five minutes.
    assert enumerate_alerts([asked(16 * n, 1001 + n) for n in range(60)]) == []
    assert enumerate_alerts([asked(15 * n, 1001 + n) for n in range(THRESHOLD)]) != []


def test_repeated_ids_count_once() -> None:
    assert enumerate_alerts([asked(n, 1001 + n % 19) for n in range(100)]) == []


def test_two_sessions_behind_one_address_are_counted_apart_with_the_app_log() -> None:
    records = [asked(n, 1001 + n) for n in range(THRESHOLD)]
    two = ["sess-0001", "sess-0002"] * (THRESHOLD // 2)
    assert enumerate_alerts(records, two) == []
    # The access log alone (and the Sigma rule) only has the address, and flags them together.
    assert len(enumerate_alerts(records)) == 1


def test_one_session_from_two_addresses_is_still_one_group() -> None:
    records = [asked(n, 1001 + n, ip=f"203.0.113.{60 + n % 2}") for n in range(THRESHOLD)]
    (alert,) = enumerate_alerts(records, ["sess-0001"] * THRESHOLD)
    assert alert.session_id == "sess-0001"
    assert alert.app_lines == alert.access_lines
    assert enumerate_alerts(records) == []


def test_anonymous_requests_are_grouped_by_address() -> None:
    records = [asked(n, 1001 + n) for n in range(THRESHOLD)]
    (alert,) = enumerate_alerts(records, [None] * THRESHOLD)
    assert alert.evidence.endswith("(address 203.0.113.60)")


@pytest.mark.parametrize(
    ("method", "target", "expected"),
    [
        ("GET", "/api/invoices/1001", 1001),
        ("GET", "/api/invoices/001001", 1001),
        ("GET", "/api/%69nvoices/%31001?x=1", 1001),
        ("GET", "/api/invoices", None),
        ("GET", "/api/invoices?page=2", None),
        ("GET", "/api/invoices/1001/edit", None),
        ("GET", "/api/invoices/abc", None),
        ("POST", "/api/invoices/1001", None),
        ("GET", "/search?q=/api/invoices/1", None),
    ],
)
def test_requested_invoice(method: str, target: str, expected: int | None) -> None:
    record = AccessRecord("192.0.2.1", START, method, target, 200, 1, None, None, None)
    assert requested_invoice(record) == expected


def read_event(user: str | None, owner: str) -> list[Alert]:
    record = AppRecord(
        START, Level.INFO, Event.INVOICE_READ, "req-000001", "192.0.2.1", "GET",
        "/api/invoices/1001", 200, user, "sess-0001" if user else None,
        {"invoice_id": 1001, "owner": owner},
    )  # fmt: skip
    return IdorOwnerDetector().detect([], [(1, record)], source_file="synthetic")


@pytest.mark.parametrize(
    ("user", "owner", "count"),
    [("bob", "alice", 1), ("alice", "alice", 0), ("admin", "alice", 0), (None, "alice", 0)],
)
def test_owner_rule(user: str | None, owner: str, count: int) -> None:
    alerts = read_event(user, owner)
    assert len(alerts) == count
    for alert in alerts:
        assert (alert.access_lines, alert.app_lines, alert.user_agent) == ((), (1,), None)


def test_without_the_app_log_there_is_no_owner_rule() -> None:
    _, sink = run(idor.ATTACKS, Variant.VULNERABLE, start=idor.ATTACK_START)
    assert detect(sink, "WEBLAB-IDOR-001", with_app=False) == []
    assert len(detect(sink, "WEBLAB-IDOR-002", with_app=False)) == 2


def test_detector_metadata() -> None:
    assert IdorOwnerDetector.info.sigma_rule_ids == ()
    assert IdorEnumerationDetector.info.sigma_rule_ids == (SIGMA_RULE_ID, SIGMA_BASE_ID)
    for detector in DETECTORS:
        assert detector.info.attack_ids == ("T1190",)

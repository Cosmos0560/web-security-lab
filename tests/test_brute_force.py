"""Brute force (PLAN.md section 4 P4): a campaign reaches the right password on VULNERABLE and
never on FIXED; throttling is proven by moving the injected clock; benign traffic works on both
variants; the detector flags failed logins from the threshold up and nothing below it."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import pytest

from webseclab.classes.brute_force import MAX_USERNAME
from webseclab.classes.brute_force import scenarios as brute
from webseclab.classes.brute_force.detector import (
    SIGMA_BASE_ID,
    SIGMA_RULE_ID,
    SPAN,
    SUCCESS_WINDOW,
    THRESHOLD,
    BruteForceDetector,
    LoginAfterBurstDetector,
)
from webseclab.classes.brute_force.fixed import GENERIC_MESSAGE, MAX_FAILURES, WINDOW
from webseclab.classes.scenarios import LAB_PBKDF2_ITERATIONS, Scenario, run
from webseclab.detect.model import Alert, Severity
from webseclab.detect.runner import DetectionResult, run_detectors
from webseclab.lab.seed import USERS
from webseclab.lab.state import PBKDF2_ITERATIONS, EventProtocolError
from webseclab.logs.formats import AccessRecord, AppRecord, Event, Level, pairing_mismatches
from webseclab.wsgi.app import LogSink, SteppingClock, ToyApp, Variant, make_app
from webseclab.wsgi.testclient import TestClient, TestResponse

START = datetime(2026, 11, 1, 12, 0, 0, tzinfo=UTC)
WINDOW_SECONDS = int(WINDOW.total_seconds())
PASSWORDS = {user.username: user.password for user in USERS}


class ManualClock:
    """A clock the test sets, in seconds after START."""

    def __init__(self) -> None:
        self.seconds = 0

    def now(self) -> datetime:
        return START + timedelta(seconds=self.seconds)


def new_app(variant: Variant, clock: ManualClock) -> ToyApp:
    return make_app(variant, clock=clock, password_iterations=LAB_PBKDF2_ITERATIONS)


def post(app: ToyApp, username: str, password: str, ip: str = "203.0.113.50") -> TestResponse:
    return TestClient(app, client_ip=ip).post(
        "/login", body=brute.login_body(username, password), content_type=brute.FORM_TYPE
    )


def wrong(app: ToyApp, username: str, ip: str = "203.0.113.50") -> TestResponse:
    return post(app, username, "wrong-guess", ip)


def right(app: ToyApp, username: str, ip: str = "203.0.113.50") -> TestResponse:
    return post(app, username, PASSWORDS[username], ip)


# -- campaigns and benign traffic on both variants ----------------------------------------------


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize("campaign", brute.CAMPAIGNS, ids=lambda c: c.name)
def test_a_campaign_succeeds_only_on_vulnerable(variant: Variant, campaign: brute.Campaign) -> None:
    results, _ = run(campaign.requests, variant, start=brute.ATTACK_START)
    for result in results:
        check = result.scenario.check(variant)
        assert check is not None
        assert check(result.response), (result.scenario.name, result.response.text)
    got_in = [r.scenario.name for r in results if brute.accepted(r.response)]
    expected = campaign.ends_in_success and variant is Variant.VULNERABLE
    assert got_in == ([campaign.requests[-1].name] if expected else [])


def test_there_are_five_distinct_campaigns() -> None:
    assert [c.name for c in brute.CAMPAIGNS] == [
        "single-account guessing",
        "password spraying from one address",
        "default credentials",
        "sign-in from a second address",
        "long campaign with a late success",
    ]
    single, spray, defaults, handover, long = brute.CAMPAIGNS
    assert len({s.client_ip for s in brute.ATTACKS}) == 6
    assert len(defaults.requests) == THRESHOLD
    assert len(single.requests) > THRESHOLD
    assert len(spray.requests) > THRESHOLD
    assert handover.requests[-1].client_ip != handover.requests[0].client_ip
    assert len(long.requests) == brute.LONG_GUESSES + 1
    assert [c.ends_in_success for c in brute.CAMPAIGNS] == [True, True, False, True, True]


@pytest.mark.parametrize("variant", list(Variant))
def test_benign_traffic_works_on_both_variants(variant: Variant) -> None:
    results, sink = run(brute.BENIGN, variant, start=brute.BENIGN_START)
    for result in results:
        check = result.scenario.check(variant)
        assert check is not None
        assert check(result.response), (result.scenario.name, result.response.text)
    assert pairing_mismatches(sink.access, sink.app) == []


@pytest.mark.parametrize("variant", list(Variant))
def test_the_log_never_holds_a_password(variant: Variant) -> None:
    for scenarios in (brute.ATTACKS, brute.BENIGN):
        _, sink = run(scenarios, variant, start=START)
        text = sink.access_text() + sink.app_text()
        assert [p for p in PASSWORDS.values() if p in text] == []


# -- the fixed login ----------------------------------------------------------------------------


def test_only_the_vulnerable_login_says_whether_a_name_exists() -> None:
    answers = {}
    for variant in Variant:
        app = new_app(variant, ManualClock())
        known, unknown = wrong(app, "alice"), wrong(app, "nobody", "203.0.113.51")
        assert (known.status, unknown.status) == (401, 401)
        answers[variant] = known.body == unknown.body
        reasons = [record.detail["reason"] for record in app.sink.app]
        assert reasons == ["bad_password", "unknown_user"]  # the server side still knows
    assert answers == {Variant.VULNERABLE: False, Variant.FIXED: True}


def test_vulnerable_never_stops_answering() -> None:
    app = new_app(Variant.VULNERABLE, ManualClock())
    for _ in range(MAX_FAILURES * 4):
        assert wrong(app, "alice").status == 401
    assert brute.accepted(right(app, "alice"))


@pytest.mark.parametrize("same", ["account", "address"])
def test_throttling_counts_per_account_and_per_address(same: str) -> None:
    app = new_app(Variant.FIXED, ManualClock())
    for number in range(MAX_FAILURES):
        if same == "account":
            wrong(app, "alice", f"203.0.113.{60 + number}")
        else:
            wrong(app, f"name-{number}", "203.0.113.50")
    if same == "account":
        assert not brute.accepted(right(app, "alice", "203.0.113.99"))
        assert brute.accepted(right(app, "bob", "203.0.113.99"))
    else:
        assert not brute.accepted(right(app, "bob", "203.0.113.50"))
        assert brute.accepted(right(app, "bob", "203.0.113.99"))


def test_one_failure_below_the_limit_is_not_throttled() -> None:
    app = new_app(Variant.FIXED, ManualClock())
    for _ in range(MAX_FAILURES - 1):
        wrong(app, "alice")
    assert brute.accepted(right(app, "alice"))


def test_throttling_ends_when_the_clock_leaves_the_window() -> None:
    clock = ManualClock()
    app = new_app(Variant.FIXED, clock)
    for number in range(MAX_FAILURES):
        clock.seconds = number
        wrong(app, "alice")
    clock.seconds = 10
    assert not brute.accepted(right(app, "alice"))
    clock.seconds = WINDOW_SECONDS - 1
    assert not brute.accepted(right(app, "alice"))
    clock.seconds = WINDOW_SECONDS  # the first failure is now a full window old
    assert brute.accepted(right(app, "alice"))
    events = [(r.event, r.detail.get("retry_after_s")) for r in app.sink.app[MAX_FAILURES:]]
    assert events == [
        (Event.AUTH_THROTTLED, WINDOW_SECONDS - 10),
        (Event.AUTH_THROTTLED, 1),
        (Event.AUTH_LOGIN_SUCCEEDED, None),
    ]


def test_throttled_attempts_do_not_extend_the_block() -> None:
    clock = ManualClock()
    app = new_app(Variant.FIXED, clock)
    for _ in range(MAX_FAILURES):
        wrong(app, "alice")
    for second in range(1, WINDOW_SECONDS, 20):
        clock.seconds = second
        wrong(app, "alice")
    clock.seconds = WINDOW_SECONDS
    assert brute.accepted(right(app, "alice"))


def test_retry_after_is_the_longer_of_the_two_waits() -> None:
    clock = ManualClock()
    app = new_app(Variant.FIXED, clock)
    for _ in range(MAX_FAILURES):
        wrong(app, "alice", "203.0.113.60")  # the account is full at second 0
    clock.seconds = 100
    for number in range(MAX_FAILURES):
        wrong(app, f"name-{number}", "203.0.113.61")  # the address is full at second 100
    clock.seconds = 200
    wrong(app, "alice", "203.0.113.61")
    assert app.sink.app[-1].detail["retry_after_s"] == WINDOW_SECONDS - 100


def test_a_throttled_answer_looks_like_a_wrong_password() -> None:
    app = new_app(Variant.FIXED, ManualClock())
    first = wrong(app, "alice")
    for _ in range(MAX_FAILURES - 1):
        wrong(app, "alice")
    last = right(app, "alice")  # throttled, so even the correct password is not looked at
    assert app.sink.app[-1].event is Event.AUTH_THROTTLED
    assert (first.status, first.headers, first.body) == (last.status, last.headers, last.body)
    assert GENERIC_MESSAGE in first.text
    assert app.sink.app[-1].level is Level.WARNING


def test_unknown_names_are_throttled_like_real_ones() -> None:
    app = new_app(Variant.FIXED, ManualClock())
    for number in range(MAX_FAILURES + 1):
        wrong(app, "nobody", f"203.0.113.{60 + number}")
    assert app.sink.app[-1].event is Event.AUTH_THROTTLED


def test_fixed_keeps_salted_hashes_only_for_real_users() -> None:
    app = new_app(Variant.FIXED, ManualClock())
    wrong(app, "nobody")
    assert app.state.password_hashes == {}
    right(app, "alice")
    right(app, "bob")
    (alice_salt, alice_digest), (bob_salt, bob_digest) = (
        app.state.password_hashes[name] for name in ("alice", "bob")
    )
    assert len(alice_salt) == 16
    assert alice_salt != bob_salt
    assert len(alice_digest) == len(bob_digest) == 32
    assert PASSWORDS["alice"].encode() not in alice_digest


def test_the_default_work_factor_is_the_real_one() -> None:
    assert PBKDF2_ITERATIONS == 600_000
    app = make_app(Variant.FIXED)
    assert app.state.password_iterations == PBKDF2_ITERATIONS
    app.close()


# -- sessions and input -------------------------------------------------------------------------


@pytest.mark.parametrize("variant", list(Variant))
def test_a_login_starts_a_session_the_log_can_follow(variant: Variant) -> None:
    app = new_app(variant, ManualClock())
    client = TestClient(app)
    response = client.post(
        "/login", body=brute.login_body("alice", PASSWORDS["alice"]), content_type=brute.FORM_TYPE
    )
    cookie = response.header("Set-Cookie")
    assert cookie is not None
    assert cookie.endswith("; HttpOnly; Secure; SameSite=Strict; Path=/")
    client.get("/")
    assert [(r.user, r.session_id) for r in app.sink.app] == [("alice", "sess-0001")] * 2
    token = client.cookies["session"]
    assert len(token) >= 32
    assert token not in app.sink.access_text() + app.sink.app_text()


@pytest.mark.parametrize(
    "cookie", ["session=sess-0001", "session=guess", "junk;;=", "bad(key)=1; session=x", ""]
)
def test_the_log_label_is_not_a_session_cookie(cookie: str) -> None:
    app = new_app(Variant.VULNERABLE, ManualClock())
    right(app, "alice")
    TestClient(app).get("/", headers={"Cookie": cookie})
    assert (app.sink.app[-1].user, app.sink.app[-1].session_id) == (None, None)


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize(
    ("username", "password", "param", "reason"),
    [
        ("", "x", "username", "missing"),
        ("alice", "", "password", "missing"),
        ("a" * (MAX_USERNAME + 1), "x", "username", "too_long"),
    ],
)
def test_unusable_credentials_are_rejected(
    variant: Variant, username: str, password: str, param: str, reason: str
) -> None:
    app = new_app(variant, ManualClock())
    assert post(app, username, password).status == 400
    record = app.sink.app[0]
    assert (record.event, dict(record.detail)) == (
        Event.INPUT_REJECTED,
        {"param": param, "reason": reason},
    )


# -- detector -----------------------------------------------------------------------------------


def detect(sink: LogSink, *, with_app: bool = True) -> DetectionResult:
    return run_detectors(
        [BruteForceDetector()],
        sink.access_text(),
        sink.app_text() if with_app else None,
        source_file="x",
    )


def flagged(alerts: Sequence[Alert]) -> list[int]:
    return sorted(line for alert in alerts for line in alert.access_lines)


@pytest.mark.parametrize("variant", list(Variant))
def test_detector_flags_every_failed_attempt_of_every_campaign(variant: Variant) -> None:
    _, sink = run(brute.ATTACKS, variant, start=brute.ATTACK_START)
    failed = [n for n, record in enumerate(sink.access, start=1) if record.status == 401]
    alerts = detect(sink).alerts
    # On FIXED the sign-in from the second address is refused too: one 401 from an address that
    # did no guessing, which a per-address count cannot flag. (AUTH-002 has nothing there either:
    # it did not succeed.)
    lone = [
        n
        for n, scenario in enumerate(brute.ATTACKS, start=1)
        if scenario.name == "handover-found" and variant is Variant.FIXED
    ]
    assert flagged(alerts) == [n for n in failed if n not in lone]
    assert len(alerts) == len(brute.CAMPAIGNS)
    # On FIXED even the correct password is refused once throttled, and still counted.
    successes = sum(campaign.ends_in_success for campaign in brute.CAMPAIGNS)
    got_in = successes if variant is Variant.VULNERABLE else 0
    assert len(failed) == len(brute.ATTACKS) - got_in


@pytest.mark.parametrize("variant", list(Variant))
def test_detector_stays_quiet_on_benign_traffic(variant: Variant) -> None:
    _, sink = run(brute.BENIGN, variant, start=brute.BENIGN_START)
    assert detect(sink).alerts == ()


def test_benign_traffic_holds_the_named_hard_negatives() -> None:
    names = {s.name for s in brute.BENIGN if s.hard_negative}
    assert {"after-two-typos", "forgot-9", "shared-alice", "shared-bob", "monitor-12"} <= names
    assert {"after-four-typos", "remembered"} <= names


def guesses(count: int, variant: Variant = Variant.VULNERABLE) -> LogSink:
    scenarios = [
        brute.login(f"g-{n}", "alice", f"guess-{n}", "203.0.113.50", brute.WRONG_PASSWORD)
        for n in range(count)
    ]
    _, sink = run(scenarios, variant, start=START)
    return sink


@pytest.mark.parametrize("variant", list(Variant))
def test_threshold_minus_one_is_quiet_and_the_threshold_is_not(variant: Variant) -> None:
    assert THRESHOLD == 10
    assert detect(guesses(THRESHOLD - 1, variant)).alerts == ()
    (alert,) = detect(guesses(THRESHOLD, variant)).alerts
    assert alert.access_lines == tuple(range(1, THRESHOLD + 1))
    assert alert.app_lines == alert.access_lines


def failed_login(
    second: int, *, ip: str = "203.0.113.50", target: str = "/login", method: str = "POST",
    status: int = 401,
) -> AccessRecord:  # fmt: skip
    moment = START + timedelta(seconds=second)
    return AccessRecord(ip, moment, method, target, status, 1, None, None, None)


def on_records(records: Sequence[AccessRecord]) -> list[Alert]:
    return BruteForceDetector().detect(
        list(enumerate(records, start=1)), [], source_file="synthetic"
    )


def test_the_window_boundary_is_two_minutes_inclusive() -> None:
    assert timedelta(minutes=2) == SPAN
    first_nine = [failed_login(second) for second in range(9)]
    assert len(on_records([*first_nine, failed_login(120)])) == 1
    assert on_records([*first_nine, failed_login(121)]) == []


def test_a_slower_guesser_stays_below_the_window() -> None:
    # One guess every 14 seconds puts at most nine inside any two minutes.
    assert on_records([failed_login(14 * n) for n in range(40)]) == []
    assert on_records([failed_login(13 * n) for n in range(10)]) != []


def test_a_burst_across_a_clock_minute_boundary_is_still_one_burst() -> None:
    # A SIEM with fixed 2-minute buckets would see 5 and 5 here; the sliding window sees 10.
    (alert,) = on_records([failed_login(second) for second in range(115, 125)])
    assert len(alert.access_lines) == 10


def test_addresses_are_counted_apart() -> None:
    records = [failed_login(n, ip=f"203.0.113.{50 + n % 2}") for n in range(18)]
    assert on_records(records) == []


@pytest.mark.parametrize(
    "other",
    [
        {"target": "/search"},
        {"target": "/login/"},
        {"method": "GET"},
        {"status": 200},
        {"status": 400},
    ],
)
def test_only_failed_post_logins_count(other: dict[str, object]) -> None:
    records = [failed_login(n) for n in range(9)]
    assert on_records([*records, failed_login(9, **other)]) == []  # type: ignore[arg-type]  # keyword table


@pytest.mark.parametrize("target", ["/login?next=%2F", "/%6cogin"])
def test_other_spellings_of_the_login_path_count(target: str) -> None:
    records = [failed_login(n, target=target) for n in range(10)]
    assert len(on_records(records)) == 1


def test_lines_out_of_time_order_are_sorted() -> None:
    records = [failed_login(second) for second in (9, 3, 0, 7, 1, 8, 2, 6, 4, 5)]
    (alert,) = on_records(records)
    assert alert.timestamp == START
    assert sorted(alert.access_lines) == list(range(1, 11))


def test_two_separate_bursts_are_two_alerts() -> None:
    records = [failed_login(n) for n in range(10)]
    records += [failed_login(1000 + n) for n in range(10)]
    assert [len(a.access_lines) for a in on_records(records)] == [10, 10]


def test_without_the_app_log_there_are_no_user_names() -> None:
    (alert,) = detect(guesses(10), with_app=False).alerts
    assert alert.user is None
    assert alert.app_lines == ()
    assert alert.evidence.endswith("user names: unknown without the app log")


def test_alert_names_one_targeted_account_but_not_a_sprayed_list() -> None:
    _, sink = run(brute.ATTACKS, Variant.VULNERABLE, start=brute.ATTACK_START)
    single, spray, defaults, handover, long = detect(sink).alerts
    users = (single.user, spray.user, defaults.user, handover.user, long.user)
    assert users == ("alice", None, None, "bob", "alice")
    assert long.evidence == "64 failed logins over 756 s; user names: alice"
    assert spray.evidence.startswith("12 failed logins over 55 s; user names: alice, bob, admin")
    assert single.message == "11 failed logins from 203.0.113.50 over 50 s"
    assert (single.rule_id, single.severity) == ("WEBLAB-AUTH-001", Severity.MEDIUM)
    assert (single.method, single.target, single.http_status) == ("POST", "/login", 401)


def test_detector_metadata() -> None:
    info = BruteForceDetector.info
    assert info.sigma_rule_ids == (SIGMA_RULE_ID, SIGMA_BASE_ID)
    assert info.attack_ids == ("T1110.001", "T1110.003")
    after = LoginAfterBurstDetector.info
    assert (after.rule_id, after.severity) == ("WEBLAB-AUTH-002", Severity.HIGH)
    assert (after.class_id, after.attack_ids) == ("brute_force", info.attack_ids)
    assert after.sigma_rule_ids == ()  # Python only (PLAN.md changelog)


# -- WEBLAB-AUTH-002: a success after a burst ---------------------------------------------------

GUESSER = "203.0.113.50"
OTHER = "203.0.113.60"
# Ten failures at seconds 0..9, so the threshold is crossed at second 9.
CROSSED = THRESHOLD - 1
SUCCESS_SECONDS = int(SUCCESS_WINDOW.total_seconds())


def attempt(
    line: int,
    second: int,
    event: Event,
    *,
    user: str = "alice",
    ip: str = GUESSER,
) -> tuple[tuple[int, AccessRecord], tuple[int, AppRecord]]:
    """One login as both logs record it."""
    moment = START + timedelta(seconds=second)
    ok = event is Event.AUTH_LOGIN_SUCCEEDED
    status = 200 if ok else 401
    detail: dict[str, str | int] = {"username": user}
    if event is Event.AUTH_LOGIN_FAILED:
        detail["reason"] = "bad_password"
    if event is Event.AUTH_THROTTLED:
        detail["retry_after_s"] = 60
    access = AccessRecord(ip, moment, "POST", "/login", status, 1, None, None, None)
    app = AppRecord(
        ts=moment,
        level=Level.INFO if ok else Level.WARNING,
        event=event,
        request_id=f"req-{line:06d}",
        client_ip=ip,
        method="POST",
        target="/login",
        status=status,
        user=user if ok else None,
        session_id="sess-0001" if ok else None,
        detail=detail,
    )
    return (line, access), (line, app)


def after_burst(
    second: int,
    *,
    user: str = "alice",
    ip: str = GUESSER,
    failures: int = THRESHOLD,
) -> list[Alert]:
    """`failures` failed logins for alice from the guesser, then one success."""
    pairs = [attempt(n + 1, n, Event.AUTH_LOGIN_FAILED) for n in range(failures)]
    pairs.append(attempt(failures + 1, second, Event.AUTH_LOGIN_SUCCEEDED, user=user, ip=ip))
    return LoginAfterBurstDetector().detect(
        [access for access, _ in pairs], [app for _, app in pairs], source_file="synthetic"
    )


def test_a_success_from_the_bursting_address_is_flagged() -> None:
    (alert,) = after_burst(30, user="bob")
    assert (alert.rule_id, alert.severity) == ("WEBLAB-AUTH-002", Severity.HIGH)
    assert (alert.access_lines, alert.app_lines) == ((11,), (11,))
    assert (alert.user, alert.session_id, alert.src_ip) == ("bob", "sess-0001", GUESSER)
    assert alert.timestamp == START + timedelta(seconds=30)
    assert alert.evidence == (
        f"login of bob succeeded 21 s after the last of 10 failed logins from {GUESSER}; "
        "matched by address"
    )
    assert alert.message == (
        f"Successful login from {GUESSER} after a brute-force burst from {GUESSER}"
    )


def test_a_success_for_a_targeted_account_from_another_address_is_flagged() -> None:
    (alert,) = after_burst(30, user="alice", ip=OTHER)
    assert alert.src_ip == OTHER
    assert alert.evidence.endswith(f"from {GUESSER}; matched by account")
    (both,) = after_burst(30, user="alice")
    assert both.evidence.endswith("matched by address and account")


def test_another_account_from_another_address_is_not_flagged() -> None:
    assert after_burst(30, user="bob", ip=OTHER) == []


@pytest.mark.parametrize("failures", [0, 2, THRESHOLD - 1])
def test_a_success_below_the_threshold_is_not_flagged(failures: int) -> None:
    assert after_burst(30, failures=failures) == []


def test_the_success_window_is_ten_minutes_from_the_last_failure() -> None:
    assert timedelta(minutes=10) == SUCCESS_WINDOW
    # Ten failures at seconds 0..9: the threshold and the last failure are the same second.
    assert len(after_burst(CROSSED)) == 1
    assert len(after_burst(CROSSED + SUCCESS_SECONDS)) == 1
    assert after_burst(CROSSED + SUCCESS_SECONDS + 1) == []
    assert after_burst(CROSSED - 1) == []  # before the threshold was reached
    # Fifteen failures: the window starts at the fifteenth, not at the tenth.
    assert len(after_burst(14 + SUCCESS_SECONDS, failures=15)) == 1
    assert after_burst(14 + SUCCESS_SECONDS + 1, failures=15) == []


def failures_then_success(seconds: Sequence[int], success: int) -> list[Alert]:
    """Failed logins for alice at the given seconds, then her successful one."""
    pairs = [attempt(n + 1, second, Event.AUTH_LOGIN_FAILED) for n, second in enumerate(seconds)]
    pairs.append(attempt(len(seconds) + 1, success, Event.AUTH_LOGIN_SUCCEEDED))
    return LoginAfterBurstDetector().detect(
        [one for one, _ in pairs], [two for _, two in pairs], source_file="x"
    )


def test_a_long_campaign_that_gets_in_late_is_flagged() -> None:
    steady = [12 * n for n in range(64)]
    late = 12 * CROSSED + SUCCESS_SECONDS + 60
    assert late - steady[-1] < 60
    (alert,) = failures_then_success(steady, late)
    assert alert.evidence == (
        f"login of alice succeeded {late - steady[-1]} s after the last of 64 failed logins "
        f"from {GUESSER}; matched by address and account"
    )


# Ten quick failures, then one every `SPAN`: far below the threshold, but never a longer pause.
SPAN_SECONDS = int(SPAN.total_seconds())
SLOWED = [*range(THRESHOLD), *(CROSSED + SPAN_SECONDS * n for n in range(1, 9))]


def test_a_burst_stays_active_while_failures_keep_arriving_within_the_window() -> None:
    last = SLOWED[-1]
    assert last > CROSSED + SUCCESS_SECONDS
    assert len(failures_then_success(SLOWED, last + SUCCESS_SECONDS)) == 1
    assert failures_then_success(SLOWED, last + SUCCESS_SECONDS + 1) == []
    # AUTH-001 itself is unchanged: its alert holds only the lines of the full window.
    (burst,) = on_records([failed_login(second) for second in SLOWED])
    assert burst.access_lines == tuple(range(1, THRESHOLD + 1))


def test_a_pause_longer_than_the_window_ends_the_burst() -> None:
    after_pause = CROSSED + SPAN_SECONDS + 1
    seconds = [*range(THRESHOLD), after_pause]
    # The window still counts from the tenth failure: the one after the pause does not move it.
    assert failures_then_success(seconds, CROSSED + SUCCESS_SECONDS + 1) == []
    assert len(failures_then_success(seconds, CROSSED + SUCCESS_SECONDS)) == 1


def test_slow_failures_alone_never_start_a_burst() -> None:
    seconds = [100 * n for n in range(30)]
    assert failures_then_success(seconds, seconds[-1] + 1) == []


def test_a_failure_after_the_success_does_not_move_the_window() -> None:
    pairs = [attempt(n + 1, n, Event.AUTH_LOGIN_FAILED) for n in range(THRESHOLD)]
    success = CROSSED + SUCCESS_SECONDS + 1
    pairs.append(attempt(11, success, Event.AUTH_LOGIN_SUCCEEDED))
    pairs.append(attempt(12, success + 1, Event.AUTH_LOGIN_FAILED))
    alerts = LoginAfterBurstDetector().detect(
        [one for one, _ in pairs], [two for _, two in pairs], source_file="x"
    )
    assert alerts == []


def test_the_long_scenario_gets_in_late_and_is_flagged() -> None:
    _, sink = run(brute.ATTACKS, Variant.VULNERABLE, start=brute.ATTACK_START)
    names = [s.name for s in brute.ATTACKS]
    tenth = sink.access[names.index("long-10")].timestamp
    last = sink.access[names.index(f"long-{brute.LONG_GUESSES}")].timestamp
    success = sink.access[names.index("long-found")].timestamp
    # Beyond ten minutes from the crossing, which is where the rule used to count from.
    assert success - tenth > SUCCESS_WINDOW
    assert success - last < SPAN
    result = run_detectors(
        [LoginAfterBurstDetector()], sink.access_text(), sink.app_text(), source_file="x"
    )
    assert names.index("long-found") + 1 in [a.access_lines[0] for a in result.alerts]


def test_throttled_attempts_count_toward_the_burst() -> None:
    pairs = [attempt(n + 1, n, Event.AUTH_THROTTLED) for n in range(THRESHOLD)]
    pairs.append(attempt(11, 30, Event.AUTH_LOGIN_SUCCEEDED, ip=OTHER))
    alerts = LoginAfterBurstDetector().detect(
        [one for one, _ in pairs], [two for _, two in pairs], source_file="x"
    )
    assert len(alerts) == 1


def test_an_account_first_tried_after_the_success_does_not_tie_it_to_the_burst() -> None:
    pairs = [attempt(n + 1, n, Event.AUTH_LOGIN_FAILED) for n in range(THRESHOLD)]
    pairs.append(attempt(11, 10, Event.AUTH_LOGIN_SUCCEEDED, user="bob", ip=OTHER))
    pairs.append(attempt(12, 11, Event.AUTH_LOGIN_FAILED, user="bob"))
    alerts = LoginAfterBurstDetector().detect(
        [one for one, _ in pairs], [two for _, two in pairs], source_file="x"
    )
    assert alerts == []


def test_one_alert_per_success_and_the_same_address_wins() -> None:
    # Two bursts tried alice; the success comes from the first one's address.
    pairs = [attempt(n + 1, n, Event.AUTH_LOGIN_FAILED) for n in range(THRESHOLD)]
    pairs += [attempt(n + 11, 20 + n, Event.AUTH_LOGIN_FAILED, ip=OTHER) for n in range(THRESHOLD)]
    pairs.append(attempt(21, 60, Event.AUTH_LOGIN_SUCCEEDED))
    (alert,) = LoginAfterBurstDetector().detect(
        [one for one, _ in pairs], [two for _, two in pairs], source_file="x"
    )
    assert alert.evidence.endswith(f"from {GUESSER}; matched by address and account")


def test_without_the_app_log_there_is_no_success_alert() -> None:
    pairs = [attempt(n + 1, n, Event.AUTH_LOGIN_FAILED) for n in range(THRESHOLD)]
    pairs.append(attempt(11, 30, Event.AUTH_LOGIN_SUCCEEDED))
    access = [one for one, _ in pairs]
    assert LoginAfterBurstDetector().detect(access, [], source_file="x") == []


def test_every_successful_campaign_is_flagged_on_its_last_request() -> None:
    _, sink = run(brute.ATTACKS, Variant.VULNERABLE, start=brute.ATTACK_START)
    result = run_detectors(
        [LoginAfterBurstDetector()], sink.access_text(), sink.app_text(), source_file="x"
    )
    names = [brute.ATTACKS[a.access_lines[0] - 1].name for a in result.alerts]
    assert names == ["guess-found", "spray-found", "handover-found", "long-found"]
    assert [a.evidence.split("; matched by ")[1] for a in result.alerts] == [
        "address and account",
        "address and account",
        "account",
        "address and account",
    ]


@pytest.mark.parametrize("variant", list(Variant))
def test_no_success_alert_on_benign_traffic(variant: Variant) -> None:
    _, sink = run(brute.BENIGN, variant, start=brute.BENIGN_START)
    result = run_detectors(
        [LoginAfterBurstDetector()], sink.access_text(), sink.app_text(), source_file="x"
    )
    assert result.alerts == ()


def test_the_fixed_app_gives_the_guesser_no_success_to_flag() -> None:
    _, sink = run(brute.ATTACKS, Variant.FIXED, start=brute.ATTACK_START)
    result = run_detectors(
        [LoginAfterBurstDetector()], sink.access_text(), sink.app_text(), source_file="x"
    )
    assert result.alerts == ()


def test_the_scenario_clock_only_moves_forward() -> None:
    clock = SteppingClock()
    first = clock.now()
    clock.advance(600)
    assert clock.now() - first == timedelta(seconds=605)
    with pytest.raises(ValueError, match="does not go back"):
        clock.advance(-1)


def test_there_is_no_request_context_outside_a_request() -> None:
    app = new_app(Variant.FIXED, ManualClock())
    with pytest.raises(EventProtocolError, match="no request in progress"):
        _ = app.state.request


def test_scenario_names_are_unique() -> None:
    every: tuple[Scenario, ...] = (*brute.ATTACKS, *brute.BENIGN)
    assert len({s.name for s in every}) == len(every)

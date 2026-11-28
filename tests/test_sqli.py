"""SQLi, the reference class (PLAN.md section 4 P2, section 5): every payload works on VULNERABLE
and fails on FIXED; benign traffic, the four hard negatives included, works on both; the detector
flags every attack line and no benign line, on the logs of both variants."""

from __future__ import annotations

import pytest

from webseclab.classes.scenarios import Scenario, run
from webseclab.classes.sqli import format_price
from webseclab.classes.sqli import scenarios as sqli
from webseclab.classes.sqli.detector import SIGMA_RULE_ID, SqliDetector, find_indicator
from webseclab.classes.sqli.fixed import like_pattern
from webseclab.detect.runner import run_detectors
from webseclab.lab.seed import ADMIN_ROLE, HIDDEN_MARKER
from webseclab.logs.formats import Event, Level, pairing_mismatches
from webseclab.wsgi.app import Variant, make_app
from webseclab.wsgi.testclient import TestClient

HARD_NEGATIVES = {
    "O'Brien",
    "select a plan",
    "drop shipping",
    "union station",
    "rock 'n' roll",
    "order by mail",
}
# These break the vulnerable SQL: a 500 there, their rows on FIXED.
BREAKS_VULNERABLE_SQL = {"O'Brien", "rock 'n' roll"}


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize("scenario", sqli.ATTACKS, ids=lambda s: s.name)
def test_payload_works_only_on_vulnerable(variant: Variant, scenario: Scenario) -> None:
    results, _ = run([scenario], variant, start=sqli.ATTACK_START)
    response = results[0].response
    assert scenario.vulnerable_check is not None
    worked = scenario.vulnerable_check(response)
    assert worked is (variant is Variant.VULNERABLE), (scenario.name, response.status)
    fixed_check = scenario.check(Variant.FIXED)
    assert fixed_check is not None
    assert fixed_check(response) is (variant is Variant.FIXED)


@pytest.mark.parametrize("variant", list(Variant))
def test_attack_oracles_in_detail(variant: Variant) -> None:
    results, sink = run(sqli.ATTACKS, variant, start=sqli.ATTACK_START)
    by_name = {r.scenario.name: r.response for r in results}
    vulnerable = variant is Variant.VULNERABLE
    assert (HIDDEN_MARKER in by_name["tautology"].text) is vulnerable
    assert (ADMIN_ROLE in by_name["union"].text) is vulnerable
    assert by_name["stacked"].status == (500 if vulnerable else 200)
    events = [record.event for record in sink.app]
    if vulnerable:
        errors = {
            scenario.name: record.detail["error_class"]
            for scenario, record in zip(sqli.ATTACKS, sink.app, strict=True)
            if record.event is Event.DB_ERROR
        }
        assert errors == {"stacked": "ProgrammingError", "order-by-probe": "OperationalError"}
        assert all(r.level is Level.ERROR for r in sink.app if r.event is Event.DB_ERROR)
    else:
        assert events == [Event.SEARCH_EXECUTED] * len(sqli.ATTACKS)
        assert all(record.detail["results"] == 0 for record in sink.app)


@pytest.mark.parametrize("variant", list(Variant))
def test_stacked_statement_leaves_the_table(variant: Variant) -> None:
    app = make_app(variant)
    client = TestClient(app, client_ip=sqli.ATTACKER_IP)
    client.get("/search?q=%27%3B+DROP+TABLE+items--")
    assert app.state.db.execute("SELECT count(*) FROM items").fetchone()[0] > 0
    assert client.get("/search?q=lamp").status == 200
    app.close()


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize("scenario", sqli.BENIGN, ids=lambda s: s.name)
def test_benign_traffic_works_on_both_variants(variant: Variant, scenario: Scenario) -> None:
    results, _ = run([scenario], variant, start=sqli.BENIGN_START)
    check = scenario.check(variant)
    assert check is not None
    assert check(results[0].response), (scenario.name, results[0].response.status)


def test_hard_negatives_are_the_named_ones() -> None:
    assert {s.name for s in sqli.BENIGN if s.hard_negative} == HARD_NEGATIVES


@pytest.mark.parametrize("name", sorted(HARD_NEGATIVES - BREAKS_VULNERABLE_SQL))
@pytest.mark.parametrize("variant", list(Variant))
def test_hard_negatives_return_their_row_on_both_variants(name: str, variant: Variant) -> None:
    scenario = next(s for s in sqli.BENIGN if s.name == name)
    results, _ = run([scenario], variant, start=sqli.BENIGN_START)
    response = results[0].response
    assert response.status == 200
    assert "1 result(s)" in response.text


def test_obrien_breaks_only_the_vulnerable_sql() -> None:
    """Owner decision (P2): the realistic outcome. VULNERABLE answers 500 with a db.error; FIXED
    returns the row."""
    scenario = next(s for s in sqli.BENIGN if s.name == "O'Brien")
    vulnerable, vulnerable_sink = run([scenario], Variant.VULNERABLE, start=sqli.BENIGN_START)
    fixed, _ = run([scenario], Variant.FIXED, start=sqli.BENIGN_START)
    assert vulnerable[0].response.status == 500
    assert vulnerable_sink.app[0].event is Event.DB_ERROR
    assert vulnerable_sink.app[0].detail["error_class"] == "OperationalError"
    assert fixed[0].response.status == 200
    assert "O&#x27;Brien" in fixed[0].response.text


def test_fixed_like_escaping_is_literal() -> None:
    assert like_pattern("100%_x\\") == "%100\\%\\_x\\\\%"
    results, _ = run(
        [
            Scenario("pct", "/search?q=%25", "198.51.100.20"),
            Scenario("underscore", "/search?q=_", "198.51.100.20"),
        ],
        Variant.FIXED,
        start=sqli.BENIGN_START,
    )
    assert "1 result(s)" in results[0].response.text  # only the item with a literal "%"
    assert "0 result(s)" in results[1].response.text


def test_format_price() -> None:
    assert format_price(2450) == "24.50"
    assert format_price(5) == "0.05"
    assert format_price("administrator") == "administrator"
    assert format_price(True) == "True"


# -- detector -----------------------------------------------------------------------------------


def _flagged(variant: Variant, scenarios: tuple[Scenario, ...], start: object) -> set[int]:
    _, sink = run(scenarios, variant, start=start)  # type: ignore[arg-type]  # datetime
    assert pairing_mismatches(sink.access, sink.app) == []
    result = run_detectors([SqliDetector()], sink.access_text(), sink.app_text(), source_file="x")
    assert result.access_skipped == ()
    assert result.app_skipped == ()
    return {line for alert in result.alerts for line in alert.access_lines}


@pytest.mark.parametrize("variant", list(Variant))
def test_detector_flags_every_attack_line(variant: Variant) -> None:
    assert _flagged(variant, sqli.ATTACKS, sqli.ATTACK_START) == set(
        range(1, len(sqli.ATTACKS) + 1)
    )


@pytest.mark.parametrize("variant", list(Variant))
def test_detector_flags_no_benign_line(variant: Variant) -> None:
    assert _flagged(variant, sqli.BENIGN, sqli.BENIGN_START) == set()


def test_alert_fields() -> None:
    _, sink = run(sqli.ATTACKS[:1], Variant.VULNERABLE, start=sqli.ATTACK_START)
    result = run_detectors(
        [SqliDetector()], sink.access_text(), sink.app_text(), source_file="a.log"
    )
    (alert,) = result.alerts
    assert alert.rule_id == "WEBLAB-SQLI-001"
    assert (alert.access_lines, alert.app_lines) == ((1,), (1,))
    assert alert.evidence == "' OR 1=1"
    assert alert.src_ip == sqli.ATTACKER_IP
    assert alert.http_status == 200
    assert alert.source_file == "a.log"
    assert "tautology" in alert.message


def test_detector_without_an_app_log() -> None:
    _, sink = run(sqli.ATTACKS, Variant.VULNERABLE, start=sqli.ATTACK_START)
    result = run_detectors([SqliDetector()], sink.access_text(), None, source_file="a.log")
    assert len(result.alerts) == len(sqli.ATTACKS)
    assert all(a.app_lines == () and a.user is None for a in result.alerts)


@pytest.mark.parametrize(
    ("decoded", "indicator"),
    [
        ("' OR 1=1--", "tautology"),
        ("x' or 'a'='a", "tautology"),
        ("' AND 1=1", "tautology"),
        ("'   OR\t2>1 or 'x' like 'x'", "tautology"),
        ("' or true", "tautology"),
        ("1' || 'a'='a", "tautology"),
        ("' UNION SELECT a, b FROM users", "union select"),
        ("x union all select 1", "union select"),
        ("x UNION DISTINCT SELECT 1", "union select"),
        ("' ORDER BY 5", "order by probe"),
        ("x') order by 12", "order by probe"),
        ("admin'--", "quote then comment"),
        ("admin' #", "quote then comment"),
        ("admin'/*", "quote then comment"),
        ("x'; DROP TABLE items", "stacked statement"),
        ("x'); delete from users", "stacked statement"),
    ],
)
def test_indicators(decoded: str, indicator: str) -> None:
    found = find_indicator(decoded)
    assert found is not None
    assert found[0] == indicator


@pytest.mark.parametrize(
    "decoded",
    [
        "O'Brien",
        "select a plan",
        "drop shipping",
        "union station",
        "rock 'n' roll",
        "Bob's or Alice's",
        "salt; pepper",
        "it's 1=1 simple",
        "",
        "'",
        "trade union; select committee",
        "order by mail",
        "order by 5 pm",
        "Bob's order by mail",
    ],
)
def test_hard_negative_text_has_no_indicator(decoded: str) -> None:
    assert find_indicator(decoded) is None


@pytest.mark.parametrize(
    "target",
    [
        "/search?q=%2527%2520OR%25201%253D1--",  # double-encoded
        "/search?q=%27%09or%091%3D1",  # tabs
        "/search?q=x%27+UNION%0ASELECT+1",  # newline between keywords
    ],
)
def test_encoded_and_whitespace_variants_are_flagged(target: str) -> None:
    line = (
        f'203.0.113.7 - - [01/Nov/2026:09:30:00 +0000] "GET {target} HTTP/1.1" 200 1 "-" "-" "-"\n'
    )
    result = run_detectors([SqliDetector()], line, None, source_file="x")
    assert len(result.alerts) == 1


def test_lone_quote_probe_and_obrien_are_both_unflagged() -> None:
    """README (g): at the db.error level they look alike; the detector flags neither."""
    assert find_indicator("test'") is None
    assert find_indicator("O'Brien") is None
    results, sink = run(
        [Scenario("probe", "/search?q=test%27", sqli.ATTACKER_IP)],
        Variant.VULNERABLE,
        start=sqli.ATTACK_START,
    )
    assert results[0].response.status == 500
    assert sink.app[0].event is Event.DB_ERROR
    assert (
        run_detectors([SqliDetector()], sink.access_text(), sink.app_text(), source_file="x").alerts
        == ()
    )


def test_quoted_word_before_a_comment_marker_is_a_documented_false_positive() -> None:
    found = find_indicator("the 'best' #1 lamp")
    assert found is not None
    assert found[0] == "quote then comment"


def test_triple_encoding_is_a_documented_miss() -> None:
    line = (
        "203.0.113.7 - - [01/Nov/2026:09:30:00 +0000] "
        '"GET /search?q=%252527%252520OR%2525201%25253D1 HTTP/1.1" 200 1 "-" "-" "-"\n'
    )
    assert run_detectors([SqliDetector()], line, None, source_file="x").alerts == ()


@pytest.mark.parametrize("variant", list(Variant))
def test_a_database_failure_is_a_logged_500_on_both_variants(variant: Variant) -> None:
    app = make_app(variant)
    app.state.db.close()  # any sqlite3.Error: here "cannot operate on a closed database"
    response = TestClient(app).get("/search?q=lamp")
    assert response.status == 500
    assert "Search failed." in response.text
    assert app.sink.app[0].event is Event.DB_ERROR
    assert app.sink.app[0].detail["error_class"] == "ProgrammingError"


def test_detector_metadata() -> None:
    info = SqliDetector.info
    assert info.sigma_rule_ids == (SIGMA_RULE_ID,)
    assert info.attack_ids == ("T1190",)
    assert info.class_id == "sqli"

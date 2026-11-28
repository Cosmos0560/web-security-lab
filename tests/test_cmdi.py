"""Command injection (PLAN.md section 4 P5): the fake shell records the commands a shell would run
(D12), every payload adds a command on VULNERABLE and none does on FIXED, and text that only holds
a shell character is not flagged. Nothing is executed anywhere: the assertions are on the record."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

import pytest
import yaml

from webseclab.classes.cmdi import PING
from webseclab.classes.cmdi import scenarios as cmdi
from webseclab.classes.cmdi.detector import COMMANDS, SIGMA_RULE_ID, CmdiDetector, scan
from webseclab.classes.cmdi.fixed import MAX_HOSTNAME, is_address, is_hostname
from webseclab.classes.scenarios import Scenario, run
from webseclab.detect.decode import split_target
from webseclab.detect.model import Alert, Severity
from webseclab.detect.runner import run_detectors
from webseclab.lab.fakeshell import (
    MAX_DEPTH,
    MAX_LINE,
    SUBSTITUTED,
    SYNTAX_ERROR,
    FakeExecutor,
    FakeShell,
    ShellSyntaxError,
    parse,
)
from webseclab.logs.formats import Event, Level, pairing_mismatches
from webseclab.wsgi.app import Variant, make_app
from webseclab.wsgi.testclient import TestClient

REPO = Path(__file__).resolve().parent.parent
SIGMA_PATH = REPO / "labs" / "cmdi" / "sigma" / "weblab_cmdi_001.yml"
HOST = "192.0.2.10"
PINGED = (*PING, HOST)

NAMED_HARD_NEGATIVES = {"AT&T", "Q&A", "salt; pepper", "a|b testing"}


# -- the fake shell -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "commands"),
    [
        ("ping x", [("ping", "x")]),
        ("ping x;id", [("ping", "x"), ("id",)]),
        ("ping x && id", [("ping", "x"), ("id",)]),
        ("ping x || id", [("ping", "x"), ("id",)]),
        ("ping x | wc -l", [("ping", "x"), ("wc", "-l")]),
        ("ping x & id", [("ping", "x"), ("id",)]),
        ("ping x\nid", [("ping", "x"), ("id",)]),
        ("ping $(id)", [("id",), ("ping", SUBSTITUTED)]),
        ("ping `id`", [("id",), ("ping", SUBSTITUTED)]),
        ("ping a$(id)b", [("id",), ("ping", f"a{SUBSTITUTED}b")]),
        ("ping $(echo $(id))", [("id",), ("echo", SUBSTITUTED), ("ping", SUBSTITUTED)]),
        ("ping $(a;b)", [("a",), ("b",), ("ping", SUBSTITUTED)]),
        ('ping "$(id)"', [("id",), ("ping", SUBSTITUTED)]),
        ('ping "`id`"', [("id",), ("ping", SUBSTITUTED)]),
        ("(id)", [("id",)]),
        ("echo $( (id) )", [("id",), ("echo", SUBSTITUTED)]),
        (";;ping x;;", [("ping", "x")]),
        ("", []),
        ("ping 2001:db8::1", [("ping", "2001:db8::1")]),
        ("ping a=b,c@d%e+f", [("ping", "a=b,c@d%e+f")]),
        # Quoting and escaping keep a character literal.
        ('ping ";" id', [("ping", ";", "id")]),
        ("ping 'x;id'", [("ping", "x;id")]),
        ("ping '$(id)' '`id`'", [("ping", "$(id)", "`id`")]),
        ('ping "a|b&c"', [("ping", "a|b&c")]),
        ("ping x\\;id", [("ping", "x;id")]),
        ("ping x\\\nid", [("ping", "xid")]),
        ('ping "\\$(id)"', [("ping", "\\$(id)")]),
        ("ping x # ;id", [("ping", "x")]),
        ("ping x #\nid", [("ping", "x"), ("id",)]),
        ("ping a#b;id", [("ping", "a#b"), ("id",)]),
        # Redirections are not modelled: they stay in the argv and start no command.
        ("id 2>&1", [("id", "2", ">&", "1")]),
        ("id &>x", [("id", "&>", "x")]),
        ("ping $HOME", [("ping", "$HOME")]),
    ],
)
def test_parse_gives_the_commands_a_shell_would_run(
    line: str, commands: list[tuple[str, ...]]
) -> None:
    assert parse(line) == commands


@pytest.mark.parametrize(
    "line",
    [
        "ping O'Brien",
        'ping "x',
        "ping $(id",
        "ping `id",
        "ping (id",
        "ping id)",
        'ping $(echo ")',
        'ping `echo "`',  # the closing backtick comes while a quote is open
        "ping x\\",  # a backslash with nothing to escape
        "ping $((id)",
        "x" * (MAX_LINE + 1),
        "$(" * (MAX_DEPTH + 1) + "id" + ")" * (MAX_DEPTH + 1),
    ],
)
def test_a_line_no_shell_could_read_runs_nothing(line: str) -> None:
    with pytest.raises(ShellSyntaxError):
        parse(line)
    shell = FakeShell()
    assert shell.run(f"id; {line}") == SYNTAX_ERROR
    assert shell.record == []


def test_nesting_up_to_the_limit_is_read() -> None:
    assert len(parse("$(" * MAX_DEPTH + "id" + ")" * MAX_DEPTH)) == MAX_DEPTH + 1


def test_the_shell_records_and_answers_with_canned_text() -> None:
    shell = FakeShell()
    output = shell.run("ping -c 1 192.0.2.10; cat /etc/passwd")
    assert shell.record == [PINGED, ("cat", "/etc/passwd")]
    assert output == (
        "simulated ping: one reply from 192.0.2.10 (nothing was sent)\n"
        "simulated cat: nothing was run"
    )


def test_the_executor_records_one_argv_and_parses_nothing() -> None:
    executor = FakeExecutor()
    executor.run_argv([*PING, "x;id $(id) `id`"])
    assert executor.record == [(*PING, "x;id $(id) `id`")]


# -- the record behind /ping ---------------------------------------------------------------------


def ping(variant: Variant, raw_host: str) -> tuple[int, list[tuple[str, ...]], str]:
    """(status, every recorded argv, response text) of one `/ping` request."""
    app = make_app(variant)
    response = TestClient(app).get(f"/ping?host={raw_host}")
    assert (app.state.executor if variant is Variant.VULNERABLE else app.state.shell).record == []
    record = app.state.shell.record if variant is Variant.VULNERABLE else app.state.executor.record
    app.close()
    return response.status, list(record), response.text


@pytest.mark.parametrize(
    ("raw_host", "extra"),
    [
        (f"{HOST};id", [("id",)]),
        (f"{HOST}%26%26id", [("id",)]),
        (f"{HOST}||id", [("id",)]),
        (f"{HOST}|id", [("id",)]),
        (f"{HOST}%0Aid", [("id",)]),
    ],
    ids=["semicolon", "and", "or", "pipe", "newline"],
)
def test_a_separator_adds_a_command(raw_host: str, extra: list[tuple[str, ...]]) -> None:
    status, record, _ = ping(Variant.VULNERABLE, raw_host)
    assert (status, record) == (200, [PINGED, *extra])


@pytest.mark.parametrize("raw_host", ["$(id)", "%60id%60"], ids=["dollar-parenthesis", "backticks"])
def test_a_substitution_runs_before_the_ping(raw_host: str) -> None:
    status, record, _ = ping(Variant.VULNERABLE, raw_host)
    assert (status, record) == (200, [("id",), (*PING, SUBSTITUTED)])


@pytest.mark.parametrize("scenario", cmdi.ATTACKS, ids=lambda s: s.name)
def test_every_attack_adds_a_command_only_on_vulnerable(scenario: Scenario) -> None:
    raw_host = scenario.target.removeprefix("/ping?host=")
    status, record, text = ping(Variant.VULNERABLE, raw_host)
    assert status == 200
    assert len(record) >= 2, record
    assert [argv[0] for argv in record].count("ping") == 1
    status, record, text = ping(Variant.FIXED, raw_host)
    assert (status, record) == (400, [])
    assert "simulated" not in text


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize("scenario", cmdi.ATTACKS, ids=lambda s: s.name)
def test_attack_oracles(variant: Variant, scenario: Scenario) -> None:
    results, _ = run([scenario], variant, start=cmdi.ATTACK_START)
    check = scenario.check(variant)
    assert check is not None
    assert check(results[0].response), (scenario.name, results[0].response.text)


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize("scenario", cmdi.BENIGN, ids=lambda s: s.name)
def test_benign_traffic_works_on_both_variants(variant: Variant, scenario: Scenario) -> None:
    results, _ = run([scenario], variant, start=cmdi.BENIGN_START)
    check = scenario.check(variant)
    assert check is not None
    assert check(results[0].response), (scenario.name, results[0].response.text)


@pytest.mark.parametrize(
    "host", ["webseclab.test", "192.0.2.10", "2001:db8::1", "build-01.example.com"]
)
def test_the_fixed_app_passes_a_host_as_one_argument(host: str) -> None:
    status, record, _ = ping(Variant.FIXED, quote(host))
    assert (status, record) == (200, [(*PING, host)])


@pytest.mark.parametrize(
    "value",
    [
        "-f",
        "-c9999",
        "a.-b",
        "a-.b",
        "a..b",
        "example.com.",
        ".example.com",
        "x y",
        "x\n",
        "x;id",
        "$(id)",
        "under_score.example.com",
        "bücher.example.com",
        "999.999.999.999",
        "192.0.2",
        "2001:db8::1%;id",
        "2001:db8::1%eth0",
        "a" * 64,
        ".".join(["a" * 60] * 5),
    ],
)
def test_the_fixed_app_refuses_anything_else(value: str) -> None:
    assert not is_address(value)
    assert not is_hostname(value)
    status, record, _ = ping(Variant.FIXED, quote(value, safe=""))
    assert (status, record) == (400, [])


def test_length_limits_of_a_host_name() -> None:
    longest = ".".join(["a" * 63, "a" * 63, "a" * 63, "a" * 61])
    assert len(longest) == MAX_HOSTNAME
    assert is_hostname(longest)
    assert not is_hostname("a" + longest)


def test_a_zone_id_is_why_the_percent_sign_is_refused_first() -> None:
    # `ipaddress` itself accepts shell syntax after `%`.
    import ipaddress

    assert ipaddress.ip_address("2001:db8::1%;id").version == 6


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize("target", ["/ping", "/ping?host=", "/ping?other=1"])
def test_a_missing_host_is_rejected(variant: Variant, target: str) -> None:
    app = make_app(variant)
    assert TestClient(app).get(target).status == 400
    record = app.sink.app[0]
    assert (record.event, record.level, dict(record.detail)) == (
        Event.INPUT_REJECTED,
        Level.WARNING,
        {"param": "host", "reason": "missing"},
    )
    assert app.state.shell.record == app.state.executor.record == []
    app.close()


def test_the_app_log_names_the_host_and_the_refusal() -> None:
    vulnerable, fixed = make_app(Variant.VULNERABLE), make_app(Variant.FIXED)
    for app in (vulnerable, fixed):
        TestClient(app).get(f"/ping?host={HOST};id")
    assert vulnerable.sink.app[0].event is Event.PING_REQUESTED
    assert vulnerable.sink.app[0].detail["host"] == f"{HOST};id"
    assert dict(fixed.sink.app[0].detail) == {"param": "host", "reason": "not_a_host"}
    vulnerable.close()
    fixed.close()


def test_the_output_is_escaped() -> None:
    _, _, text = ping(Variant.VULNERABLE, "x;%3Cscript%3E")
    assert "<script>" not in text
    assert "&lt;" in text


def test_an_unreadable_line_is_a_syntax_error_page() -> None:
    status, record, text = ping(Variant.VULNERABLE, "O%27Brien")
    assert (status, record) == (200, [])
    assert SYNTAX_ERROR in text


# -- detector -----------------------------------------------------------------------------------


def _detect(variant: Variant, scenarios: tuple[Scenario, ...], start: datetime) -> list[Alert]:
    _, sink = run(scenarios, variant, start=start)
    assert pairing_mismatches(sink.access, sink.app) == []
    result = run_detectors([CmdiDetector()], sink.access_text(), sink.app_text(), source_file="x")
    assert (result.access_skipped, result.app_skipped) == ((), ())
    return list(result.alerts)


@pytest.mark.parametrize("variant", list(Variant))
def test_detector_flags_every_attack_line(variant: Variant) -> None:
    alerts = _detect(variant, cmdi.ATTACKS, cmdi.ATTACK_START)
    assert [a.access_lines for a in alerts] == [(n,) for n in range(1, len(cmdi.ATTACKS) + 1)]


@pytest.mark.parametrize("variant", list(Variant))
def test_detector_flags_no_benign_line(variant: Variant) -> None:
    assert _detect(variant, cmdi.BENIGN, cmdi.BENIGN_START) == []


def test_benign_traffic_holds_the_named_hard_negatives() -> None:
    hard = {s.name for s in cmdi.BENIGN if s.hard_negative}
    assert hard >= NAMED_HARD_NEGATIVES
    assert {"app host", "test-net-1", "test-net-2", "test-net-3"} <= hard


def test_alert_fields() -> None:
    first = _detect(Variant.VULNERABLE, cmdi.ATTACKS, cmdi.ATTACK_START)[0]
    assert (first.rule_id, first.severity) == ("WEBLAB-CMDI-001", Severity.CRITICAL)
    assert first.evidence == f"{HOST};id"
    assert first.app_lines == (1,)
    assert first.message == "Command injection indicator (command separator) in the query string"


@pytest.mark.parametrize(
    ("target", "indicator"),
    [
        ("/ping?host=x;id", "command separator"),
        ("/ping?host=x%3B+id", "command separator"),
        ("/ping?host=x%253Bid", "command separator"),
        ("/ping?host=x|ls", "pipe"),
        ("/ping?host=x||whoami", "pipe"),
        ("/ping?host=x%26%26id", "ampersand"),
        ("/ping?host=x%26+uname", "ampersand"),
        ("/ping?host=x%0Aid", "newline"),
        ("/ping?host=x%0D%0Aid", "newline"),
        ("/ping?host=$(id)", "command substitution"),
        ("/ping?host=%24%28+whoami%29", "command substitution"),
        ("/ping?host=`id`", "backtick substitution"),
        ("/ping?host=;/usr/bin/id", "command separator"),
        ("/ping?host=;/sbin/ifconfig", "command separator"),
        ("/search?q=1&other=%3Bcat+x", "command separator"),
        ("/ping?%3Bid", "command separator"),
    ],
)
def test_indicators(target: str, indicator: str) -> None:
    found = scan(target)
    assert found is not None, target
    assert found[0] == indicator


@pytest.mark.parametrize(
    "target",
    [
        "/ping?host=x&id",  # a raw `&` separates query parameters: the app never sees `id`
        "/ping?host=x&&id",
        "/ping?id=5",
        "/search?q=AT%26T",
        "/search?q=Q%26A",
        "/search?q=salt%3B+pepper",
        "/search?q=a%7Cb+testing",
        "/search?q=a%3Bidentity",
        "/search?q=a%3Bid-card",
        "/search?q=a%3Bid.example.com",
        "/search?next=%2Fa%3Fq%3D1%26id%3D5",
        "/search?q=id%3B",
        "/search?q=%24%2850%29",
        "/search?q=cat",
        "/ping;id",  # the path is not a value the app hands to a shell
        "/",
    ],
)
def test_shell_characters_alone_are_no_indicator(target: str) -> None:
    assert scan(target) is None


@pytest.mark.parametrize(
    "target",
    [
        "/ping?host=x%25253Bid",  # triple encoding
        "/ping?host=x%3Bdate",  # a command outside the list
        "/ping?host=x%3Bw%27%27hoami",  # a quoted-up name
    ],
)
def test_documented_misses(target: str) -> None:
    assert scan(target) is None


def test_a_documented_false_positive() -> None:
    assert scan("/search?q=eat%3B+sleep%3B+repeat") is not None


def test_detector_metadata() -> None:
    info = CmdiDetector.info
    assert info.sigma_rule_ids == (SIGMA_RULE_ID,)
    assert info.attack_ids == ("T1190", "T1059.004")
    assert info.class_id == "cmdi"


# -- the Sigma rule's expression ----------------------------------------------------------------


def _sigma_expression() -> re.Pattern[str]:
    rule = yaml.safe_load(SIGMA_PATH.read_text(encoding="utf-8"))
    return re.compile(rule["detection"]["selection"]["cs-uri-query|re|i"], re.IGNORECASE)


@pytest.mark.reads_repository
def test_the_sigma_expression_lists_the_detectors_commands() -> None:
    assert f"({'|'.join(COMMANDS)})" in _sigma_expression().pattern


@pytest.mark.reads_repository
def test_where_the_sigma_expression_sees_less_than_the_detector() -> None:
    expression = _sigma_expression()
    for target in ("/ping?host=x;cat${IFS}/etc/passwd", "/ping?host=x%253Bid"):
        assert scan(target) is not None, target
        assert not expression.search(split_target(target)[1]), target


@pytest.mark.reads_repository
def test_the_sigma_expression_on_the_datasets() -> None:
    # A sanity check of the rule's text, not a measurement: no Sigma engine runs here.
    expression = _sigma_expression()
    assert [s.name for s in cmdi.ATTACKS if not expression.search(split_target(s.target)[1])] == []
    assert [s.name for s in cmdi.BENIGN if expression.search(split_target(s.target)[1])] == []

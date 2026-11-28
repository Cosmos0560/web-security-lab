"""Both log formats (D17, section 2.4): round trips, escaping, strictness and malformed lines."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest

from webseclab.logs import formats
from webseclab.logs.formats import (
    APP_KEYS,
    DETAIL_KEYS,
    AccessRecord,
    AppRecord,
    Event,
    Level,
    LogParseError,
    escape_field,
    format_access_line,
    format_access_time,
    format_app_line,
    format_rfc3339,
    pairing_mismatches,
    parse_access_line,
    parse_access_log,
    parse_app_line,
    parse_app_log,
    unescape_field,
    write_access_log,
    write_app_log,
)

T0 = datetime(2026, 11, 1, 9, 0, 5, tzinfo=UTC)
PLAN_EXAMPLE = (
    '203.0.113.7 - - [01/Nov/2026:09:00:05 +0000] "GET /search?q=%27+OR+%271%27%3D%271 HTTP/1.1" '
    '200 812 "https://webseclab.test/" "Mozilla/5.0 (synthetic)" "-"'
)


def access(**changes: Any) -> AccessRecord:
    values: dict[str, Any] = {
        "client_ip": "203.0.113.7",
        "timestamp": T0,
        "method": "GET",
        "target": "/search?q=%27+OR+%271%27%3D%271",
        "status": 200,
        "bytes_sent": 812,
        "referer": "https://webseclab.test/",
        "user_agent": "Mozilla/5.0 (synthetic)",
        "origin": None,
    }
    values.update(changes)
    return AccessRecord(**values)


def app(**changes: Any) -> AppRecord:
    values: dict[str, Any] = {
        "ts": T0,
        "level": Level.INFO,
        "event": Event.SEARCH_EXECUTED,
        "request_id": "req-000001",
        "client_ip": "203.0.113.7",
        "method": "GET",
        "target": "/search?q=%27+OR+%271%27%3D%271",
        "status": 200,
        "user": None,
        "session_id": None,
        "detail": {"query": "' OR '1'='1", "results": 3},
    }
    values.update(changes)
    return AppRecord(**values)


# -- access log: writer -------------------------------------------------------------------------


def test_plan_example_is_written_exactly() -> None:
    assert format_access_line(access()) == PLAN_EXAMPLE


def test_plan_example_parses_back() -> None:
    assert parse_access_line(PLAN_EXAMPLE) == access()


def test_zero_bytes_and_absent_headers_are_dashes() -> None:
    line = format_access_line(access(bytes_sent=0, referer=None, user_agent=None))
    assert line.endswith('" 200 - "-" "-" "-"')
    parsed = parse_access_line(line)
    assert parsed.bytes_sent == 0
    assert (parsed.referer, parsed.user_agent, parsed.origin) == (None, None, None)


def test_origin_is_the_last_field() -> None:
    line = format_access_line(access(origin="https://evil.example.com"))
    assert line.endswith('"https://evil.example.com"')


@pytest.mark.parametrize(
    ("value", "escaped"),
    [
        ("plain", "plain"),
        ('say "hi"', 'say \\"hi\\"'),
        ("back\\slash", "back\\\\slash"),
        ("tab\there", "tab\\x09here"),
        ("nl\nline", "nl\\x0aline"),
        ("del\x7f", "del\\x7f"),
        ("café", "caf\\xc3\\xa9"),
        ("€", "\\xe2\\x82\\xac"),
        ("literal \\x41", "literal \\\\x41"),
    ],
)
def test_escaping(value: str, escaped: str) -> None:
    assert escape_field(value) == escaped
    assert escaped.isascii()
    assert unescape_field(escaped) == value


def test_invalid_utf8_bytes_survive_a_round_trip() -> None:
    assert unescape_field("\\xff\\xfe") == "\udcff\udcfe"
    assert escape_field("\udcff\udcfe") == "\\xff\\xfe"


def test_lone_surrogate_outside_the_escape_range_is_rejected() -> None:
    with pytest.raises(UnicodeEncodeError):
        escape_field("\ud800")


def test_hostile_user_agent_round_trips() -> None:
    record = access(user_agent='x" 500 1 "-" "fake\nsecond line\\', referer="réf")
    line = format_access_line(record)
    assert "\n" not in line
    assert line.isascii()
    assert parse_access_line(line) == record


def test_time_is_utc_with_english_months() -> None:
    plus_two = timezone(timedelta(hours=2))
    moment = datetime(2026, 12, 31, 23, 59, 59, tzinfo=plus_two)
    assert format_access_time(moment) == "31/Dec/2026:21:59:59 +0000"


@pytest.mark.parametrize(
    "moment",
    [datetime(2026, 11, 1, 9, 0, 5), datetime(2026, 11, 1, 9, 0, 5, 1, tzinfo=UTC)],
)
def test_time_must_be_aware_whole_seconds(moment: datetime) -> None:
    with pytest.raises(ValueError, match="timestamps"):
        format_access_time(moment)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"client_ip": "webseclab.test"}, "not an IP address"),
        ({"method": "GE T"}, "method"),
        ({"protocol": "HTTP/2"}, "protocol"),
        ({"status": 99}, "status"),
        ({"status": 600}, "status"),
        ({"bytes_sent": -1}, "negative"),
    ],
)
def test_writer_rejects_invalid_records(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        format_access_line(access(**changes))


def test_ipv6_client_round_trips() -> None:
    record = access(client_ip="2001:db8::7")
    assert parse_access_line(format_access_line(record)) == record


def test_other_protocol_is_kept() -> None:
    record = access(protocol="HTTP/1.0")
    assert parse_access_line(format_access_line(record)).protocol == "HTTP/1.0"


def test_target_with_spaces_is_split_at_the_outer_spaces() -> None:
    record = access(target="/a b c")
    assert parse_access_line(format_access_line(record)).target == "/a b c"


# -- access log: parser strictness --------------------------------------------------------------


def replace(old: str, new: str) -> str:
    assert old in PLAN_EXAMPLE
    return PLAN_EXAMPLE.replace(old, new, 1)


@pytest.mark.parametrize(
    "line",
    [
        "",
        "garbage",
        replace("203.0.113.7", "999.0.113.7"),
        replace("203.0.113.7", "a:b:c:d:e:f:g:h:i"),
        replace(" - - ", " - alice "),
        replace("Nov", "Nox"),
        replace("Nov", "nov"),
        replace("01/Nov", "31/Nov"),
        replace("+0000", "+0100"),
        replace('"GET ', '"G\\"T '),
        replace(" HTTP/1.1", " HTTP/x"),
        replace("GET /search", "GET"),
        replace("GET /search?q=%27+OR+%271%27%3D%271 HTTP/1.1", "GET  HTTP/1.1"),
        replace(" 200 ", " 700 "),
        replace(" 812 ", " 8x2 "),
        replace("(synthetic)", "(synth\\etic)"),
        replace("(synthetic)", "(synth\\x4Gtic)"),
        replace("(synthetic)", "(synth\\XFFtic)"),
        replace("(synthetic)", "(synth\tetic)"),
        replace("(synthetic)", "(synthétic)"),
        PLAN_EXAMPLE + "\r",
        PLAN_EXAMPLE + " extra",
        PLAN_EXAMPLE.rsplit(" ", 1)[0],
    ],
)
def test_parser_rejects_malformed_lines(line: str) -> None:
    with pytest.raises(LogParseError):
        parse_access_line(line)


def test_parse_access_log_counts_skipped_lines_and_never_raises() -> None:
    text = PLAN_EXAMPLE + "\nnot a log line\n\n" + PLAN_EXAMPLE + "\r\n" + PLAN_EXAMPLE + "\n"
    parsed = parse_access_log(text)
    assert [number for number, _ in parsed.records] == [1, 5]
    assert parsed.skipped == (2, 3, 4)


def test_parse_empty_access_log() -> None:
    parsed = parse_access_log("")
    assert parsed.records == ()
    assert parsed.skipped == ()


def test_write_and_parse_access_log_round_trip() -> None:
    records = [access(), access(status=404, bytes_sent=0, target="/missing", origin="-x")]
    text = write_access_log(records)
    assert text.endswith("\n")
    assert text.count("\n") == 2
    assert [record for _, record in parse_access_log(text).records] == records


# -- app log ------------------------------------------------------------------------------------


def test_app_line_is_compact_ascii_json_with_ordered_keys() -> None:
    line = format_app_line(app(detail={"query": "café", "results": 0}))
    assert line.isascii()
    assert ", " not in line
    assert ": " not in line
    assert list(json.loads(line)) == list(APP_KEYS)
    assert line.startswith('{"ts":"2026-11-01T09:00:05Z","level":"INFO","event":"search.executed"')


def test_app_line_round_trip() -> None:
    record = app(user="alice", session_id="sess-0001")
    assert parse_app_line(format_app_line(record)) == record


def test_every_event_round_trips_with_its_detail_keys() -> None:
    for event, keys in DETAIL_KEYS.items():
        detail = {key: f"v-{key}" for key in keys}
        record = app(event=event, detail=detail, level=Level.WARNING)
        assert parse_app_line(format_app_line(record)) == record


def test_event_vocabulary_is_closed_and_complete() -> None:
    assert set(DETAIL_KEYS) == set(Event)
    assert len(Event) == 17
    assert DETAIL_KEYS[Event.HTTP_METHOD_NOT_ALLOWED] == ()


def test_detail_is_read_only_and_records_are_hashable() -> None:
    record = app()
    with pytest.raises(TypeError):
        record.detail["query"] = "changed"  # type: ignore[index]  # proving it is read-only
    assert hash(record) == hash(app())


def test_rfc3339_converts_to_utc() -> None:
    moment = datetime(2026, 11, 1, 10, 0, 5, tzinfo=timezone(timedelta(hours=1)))
    assert format_rfc3339(moment) == "2026-11-01T09:00:05Z"


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"ts": datetime(2026, 11, 1, 9, 0, 5)}, "ts must be"),
        ({"ts": T0.replace(microsecond=5)}, "ts must be"),
        ({"level": "INFO"}, "level"),
        ({"event": "search.executed"}, "event"),
        ({"request_id": "req-1"}, "request_id"),
        ({"client_ip": "not-an-ip"}, "client_ip"),
        ({"method": ""}, "method"),
        ({"target": ""}, "target"),
        ({"status": 42}, "status"),
        ({"status": True}, "status"),
        ({"user": 7}, "user"),
        ({"session_id": "s1"}, "session_id"),
        ({"session_id": 1}, "session_id"),
        ({"detail": {"query": "x"}}, "detail keys"),
        ({"detail": {"results": 1, "query": "x"}}, "detail keys"),
        ({"detail": {"query": "x", "results": 1, "extra": 1}}, "detail keys"),
        ({"detail": {"query": "x", "results": 1.5}}, "detail value"),
        ({"detail": {"query": ["x"], "results": 1}}, "detail value"),
        ({"detail": {"query": "x", "results": False}}, "detail value"),
    ],
)
def test_app_record_rejects_invalid_values(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        app(**changes)


def good_obj() -> dict[str, Any]:
    obj: dict[str, Any] = json.loads(format_app_line(app()))
    return obj


def dumps(obj: object) -> str:
    return json.dumps(obj, separators=(",", ":"))


@pytest.mark.parametrize(
    "line",
    [
        "",
        "not json",
        "[]",
        '"text"',
        dumps({key: value for key, value in good_obj().items() if key != "user"}),
        dumps(dict(reversed(list(good_obj().items())))),
        dumps({**good_obj(), "ts": "2026-11-01 09:00:05"}),
        dumps({**good_obj(), "ts": "2026-11-01T09:00:05+00:00"}),
        dumps({**good_obj(), "ts": "2026-13-01T09:00:05Z"}),
        dumps({**good_obj(), "ts": 5}),
        dumps({**good_obj(), "level": "DEBUG"}),
        dumps({**good_obj(), "level": []}),
        dumps({**good_obj(), "event": "made.up"}),
        dumps({**good_obj(), "event": None}),
        dumps({**good_obj(), "detail": []}),
        dumps({**good_obj(), "request_id": 1}),
        dumps({**good_obj(), "status": "200"}),
        dumps({**good_obj(), "session_id": 3}),
        dumps({**good_obj(), "detail": {"query": "x", "results": 1.0}}),
        format_app_line(app()).replace('"results":3', '"results":NaN'),
        format_app_line(app()).replace('"user":null', '"user":null,"user":null'),
        format_app_line(app()).replace("search.executed", "search.executedé"),
    ],
)
def test_app_parser_rejects_malformed_lines(line: str) -> None:
    with pytest.raises(LogParseError):
        parse_app_line(line)


def test_parse_app_log_skips_bad_lines() -> None:
    good = format_app_line(app())
    parsed = parse_app_log(good + "\n{}\n" + good + "\n")
    assert [number for number, _ in parsed.records] == [1, 3]
    assert parsed.skipped == (2,)


def test_write_and_parse_app_log_round_trip() -> None:
    records = [app(), app(request_id="req-000002", event=Event.HTTP_NOT_FOUND, detail={})]
    text = write_app_log(records)
    assert text.count("\n") == 2
    assert [record for _, record in parse_app_log(text).records] == records


# -- pairing ------------------------------------------------------------------------------------


def test_pairing_matches_line_by_line() -> None:
    assert pairing_mismatches([access()], [app()]) == []


def test_pairing_reports_differences_and_length_mismatch() -> None:
    access_lines = [access(), access(status=404), access()]
    app_lines = [app(), app()]
    assert pairing_mismatches(access_lines, app_lines) == [2, 3]
    assert pairing_mismatches(access_lines[:1], [app(), app()]) == [2]


def test_module_constants() -> None:
    assert formats.MONTHS[10] == "Nov"
    assert {"bad_password", "unknown_user"} == formats.LOGIN_FAILURE_REASONS
    assert formats.BODY_PREFIX_LIMIT == 200

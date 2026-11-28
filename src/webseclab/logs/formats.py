"""Writer and parser for both log formats: the single definition of PLAN.md D17 / section 2.4.

Access log: combined log format plus Origin,
`%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" "%{Origin}i"`.
App log: JSONL, one compact JSON object per line, keys in a fixed order.

Both writers are canonical: parsing a written line and writing the record again gives the same line.
Both parsers are strict: a line that the writer could not have produced is unparseable. Bulk parsing
counts unparseable lines as skipped and never raises, so the CLI never crashes on bad input.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Generic, TypeVar

MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
DEFAULT_PROTOCOL = "HTTP/1.1"
MISSING = "-"

DetailValue = str | int | None
T = TypeVar("T")


class LogParseError(ValueError):
    """A line does not match its log format."""


# -- access log ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AccessRecord:
    """One access-log line. `bytes_sent` 0 is written as `-`; None header values as `-`."""

    client_ip: str
    timestamp: datetime
    method: str
    target: str
    status: int
    bytes_sent: int
    referer: str | None
    user_agent: str | None
    origin: str | None
    protocol: str = DEFAULT_PROTOCOL


_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_METHOD = re.compile(_TOKEN)
_PROTOCOL = re.compile(r"HTTP/[0-9]\.[0-9]")
# Inside quotes: printable ASCII except `"` and `\`, or one of the three escapes the writer emits.
_QUOTED = r'"((?:[\x20\x21\x23-\x5b\x5d-\x7e]|\\\\|\\"|\\x[0-9a-f]{2})*)"'
_ACCESS_LINE = re.compile(
    r"(?P<ip>[0-9A-Fa-f.:]+) - - "
    r"\[(?P<day>[0-9]{2})/(?P<mon>[A-Z][a-z]{2})/(?P<year>[0-9]{4})"
    r":(?P<hms>[0-9]{2}:[0-9]{2}:[0-9]{2}) \+0000\] "
    + _QUOTED.replace("(", "(?P<request>", 1)
    + r" (?P<status>[1-5][0-9]{2}) (?P<bytes>-|[0-9]+) "
    + _QUOTED.replace("(", "(?P<referer>", 1)
    + " "
    + _QUOTED.replace("(", "(?P<agent>", 1)
    + " "
    + _QUOTED.replace("(", "(?P<origin>", 1)
)
_UNESCAPE = re.compile(r"\\(\\|\"|x([0-9a-f]{2}))")


def escape_field(value: str) -> str:
    """Escape a quoted access-log field the Apache way: `\\` and `"` get a backslash; bytes below
    0x20, 0x7f and every byte of a non-ASCII UTF-8 sequence become `\\xhh`. The result is ASCII.

    Bytes that are not valid UTF-8 survive a round trip as surrogate escapes (`surrogateescape`)."""
    out: list[str] = []
    for char in value:
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif " " <= char <= "~":
            out.append(char)
        else:
            out.extend(f"\\x{byte:02x}" for byte in char.encode("utf-8", "surrogateescape"))
    return "".join(out)


def unescape_field(text: str) -> str:
    """Inverse of `escape_field` for the escapes it writes."""
    raw = bytearray()
    position = 0
    for match in _UNESCAPE.finditer(text):
        raw += text[position : match.start()].encode("ascii")
        hex_digits = match.group(2)
        raw.append(int(hex_digits, 16) if hex_digits is not None else ord(match.group(1)))
        position = match.end()
    raw += text[position:].encode("ascii")
    return raw.decode("utf-8", "surrogateescape")


def _require_utc_seconds(moment: datetime) -> datetime:
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("timestamps must be timezone-aware")
    if moment.microsecond:
        raise ValueError("timestamps are whole seconds")
    return moment.astimezone(UTC)


def format_access_time(moment: datetime) -> str:
    """`dd/Mon/yyyy:HH:MM:SS +0000`, always UTC, English months whatever the locale."""
    utc = _require_utc_seconds(moment)
    return (
        f"{utc.day:02d}/{MONTHS[utc.month - 1]}/{utc.year:04d}:"
        f"{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d} +0000"
    )


def _valid_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def format_access_line(record: AccessRecord) -> str:
    """One access-log line, without the line end."""
    if not _valid_ip(record.client_ip):
        raise ValueError(f"not an IP address: {record.client_ip!r}")
    if not _METHOD.fullmatch(record.method):
        raise ValueError(f"not an HTTP method token: {record.method!r}")
    if not _PROTOCOL.fullmatch(record.protocol):
        raise ValueError(f"not an HTTP protocol: {record.protocol!r}")
    if not 100 <= record.status <= 599:
        raise ValueError(f"status out of range: {record.status}")
    if record.bytes_sent < 0:
        raise ValueError("bytes_sent is negative")
    request = escape_field(f"{record.method} {record.target} {record.protocol}")
    size = str(record.bytes_sent) if record.bytes_sent else MISSING
    headers = [
        MISSING if value is None else escape_field(value)
        for value in (record.referer, record.user_agent, record.origin)
    ]
    return (
        f"{record.client_ip} - - [{format_access_time(record.timestamp)}] "
        f'"{request}" {record.status} {size} "{headers[0]}" "{headers[1]}" "{headers[2]}"'
    )


def _header(text: str) -> str | None:
    # `-` means absent; an escaped real dash cannot be told apart, which is Apache's behaviour too.
    return None if text == MISSING else unescape_field(text)


def parse_access_line(line: str) -> AccessRecord:
    """Parse one access-log line (without the line end). Raises LogParseError."""
    match = _ACCESS_LINE.fullmatch(line) if line.isascii() else None
    if match is None:
        raise LogParseError("not an access-log line")
    if not _valid_ip(match["ip"]):
        raise LogParseError("client address is not an IP address")
    if match["mon"] not in MONTHS:
        raise LogParseError("unknown month")
    try:
        timestamp = datetime.strptime(
            f"{match['year']}-{MONTHS.index(match['mon']) + 1:02d}-{match['day']} {match['hms']}",
            "%Y-%m-%d %H:%M:%S",
        ).replace(tzinfo=UTC)
    except ValueError as error:
        raise LogParseError("invalid date or time") from error
    request = unescape_field(match["request"])
    method, _, rest = request.partition(" ")
    target, _, protocol = rest.rpartition(" ")
    if not (_METHOD.fullmatch(method) and _PROTOCOL.fullmatch(protocol) and target):
        raise LogParseError("malformed request line")
    return AccessRecord(
        client_ip=match["ip"],
        timestamp=timestamp,
        method=method,
        target=target,
        status=int(match["status"]),
        bytes_sent=0 if match["bytes"] == MISSING else int(match["bytes"]),
        referer=_header(match["referer"]),
        user_agent=_header(match["agent"]),
        origin=_header(match["origin"]),
        protocol=protocol,
    )


# -- app log ------------------------------------------------------------------------------------


class Level(StrEnum):
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


class Event(StrEnum):
    PAGE_RENDERED = "page.rendered"
    SEARCH_EXECUTED = "search.executed"
    DB_ERROR = "db.error"
    COMMENT_CREATED = "comment.created"
    AUTH_LOGIN_SUCCEEDED = "auth.login_succeeded"
    AUTH_LOGIN_FAILED = "auth.login_failed"
    AUTH_THROTTLED = "auth.throttled"
    AUTH_LOGOUT = "auth.logout"
    INVOICE_READ = "invoice.read"
    ACCESS_DENIED = "access.denied"
    FILE_SERVED = "file.served"
    FILE_REJECTED = "file.rejected"
    FILE_NOT_FOUND = "file.not_found"
    PING_REQUESTED = "ping.requested"
    INPUT_REJECTED = "input.rejected"
    HTTP_NOT_FOUND = "http.not_found"
    HTTP_METHOD_NOT_ALLOWED = "http.method_not_allowed"


# The closed set of `detail` keys per event, in the order they are written.
DETAIL_KEYS: Mapping[Event, tuple[str, ...]] = MappingProxyType(
    {
        Event.PAGE_RENDERED: ("page",),
        Event.SEARCH_EXECUTED: ("query", "results"),
        Event.DB_ERROR: ("error_class",),
        Event.COMMENT_CREATED: ("comment_id", "length", "body_prefix"),
        Event.AUTH_LOGIN_SUCCEEDED: ("username",),
        Event.AUTH_LOGIN_FAILED: ("username", "reason"),
        Event.AUTH_THROTTLED: ("username", "retry_after_s"),
        Event.AUTH_LOGOUT: (),
        Event.INVOICE_READ: ("invoice_id", "owner"),
        Event.ACCESS_DENIED: ("resource", "resource_id"),
        Event.FILE_SERVED: ("requested", "resolved", "bytes"),
        Event.FILE_REJECTED: ("requested", "reason"),
        Event.FILE_NOT_FOUND: ("requested",),
        Event.PING_REQUESTED: ("host",),
        Event.INPUT_REJECTED: ("param", "reason"),
        Event.HTTP_NOT_FOUND: (),
        Event.HTTP_METHOD_NOT_ALLOWED: (),
    }
)
LOGIN_FAILURE_REASONS = frozenset({"bad_password", "unknown_user"})
BODY_PREFIX_LIMIT = 200

APP_KEYS = (
    "ts",
    "level",
    "event",
    "request_id",
    "client_ip",
    "method",
    "target",
    "status",
    "user",
    "session_id",
    "detail",
)
_REQUEST_ID = re.compile(r"req-[0-9]{6,}")
_SESSION_ID = re.compile(r"sess-[0-9]{4,}")
_RFC3339 = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


@dataclass(frozen=True, slots=True)
class AppRecord:
    """One app-log line. `detail` is stored read-only; its keys are the event's closed set."""

    ts: datetime
    level: Level
    event: Event
    request_id: str
    client_ip: str
    method: str
    target: str
    status: int
    user: str | None
    session_id: str | None
    detail: Mapping[str, DetailValue] = field(hash=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "detail", MappingProxyType(dict(self.detail)))
        problem = _app_record_problem(self)
        if problem is not None:
            raise ValueError(problem)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _session_id_ok(value: object) -> bool:
    return value is None or (isinstance(value, str) and bool(_SESSION_ID.fullmatch(value)))


def _app_record_problem(record: AppRecord) -> str | None:
    """The first reason the record breaks the format, or None."""
    ts = record.ts
    checks: tuple[tuple[bool, str], ...] = (
        (
            ts.tzinfo is not None and ts.utcoffset() is not None and not ts.microsecond,
            "ts must be timezone-aware and whole seconds",
        ),
        (isinstance(record.level, Level), "level is not a Level"),
        (isinstance(record.event, Event), "event is not an Event"),
        (bool(_REQUEST_ID.fullmatch(record.request_id)), "request_id is not req-NNNNNN"),
        (_valid_ip(record.client_ip), "client_ip is not an IP address"),
        (bool(_METHOD.fullmatch(record.method)), "method is not a token"),
        (bool(record.target), "target is empty"),
        (_is_int(record.status) and 100 <= record.status <= 599, "status out of range"),
        (record.user is None or isinstance(record.user, str), "user is not a string or null"),
        (_session_id_ok(record.session_id), "session_id is not sess-NNNN or null"),
    )
    for passed, message in checks:
        if not passed:
            return message
    expected = DETAIL_KEYS[record.event]
    if tuple(record.detail) != expected:
        return f"detail keys of {record.event.value} must be {list(expected)}"
    for key, value in record.detail.items():
        if not (value is None or isinstance(value, str) or _is_int(value)):
            return f"detail value of {key!r} is not a string, an integer or null"
    return None


def format_rfc3339(moment: datetime) -> str:
    """`2026-11-01T09:00:05Z`: RFC 3339 UTC, whole seconds."""
    return _require_utc_seconds(moment).strftime("%Y-%m-%dT%H:%M:%SZ")


def format_app_line(record: AppRecord) -> str:
    """One app-log line (compact JSON, ASCII only), without the line end."""
    obj = {
        "ts": format_rfc3339(record.ts),
        "level": record.level.value,
        "event": record.event.value,
        "request_id": record.request_id,
        "client_ip": record.client_ip,
        "method": record.method,
        "target": record.target,
        "status": record.status,
        "user": record.user,
        "session_id": record.session_id,
        "detail": dict(record.detail),
    }
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise LogParseError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> object:
    raise LogParseError(f"non-standard JSON constant {name}")


def parse_app_line(line: str) -> AppRecord:
    """Parse one app-log line (without the line end). Raises LogParseError."""
    if not line.isascii():
        raise LogParseError("app-log lines are ASCII only")
    try:
        obj = json.loads(line, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except json.JSONDecodeError as error:
        raise LogParseError("not JSON") from error
    if not isinstance(obj, dict) or tuple(obj) != APP_KEYS:
        raise LogParseError(f"an app-log line is an object with exactly the keys {list(APP_KEYS)}")
    ts, level, event, detail = obj["ts"], obj["level"], obj["event"], obj["detail"]
    if not (isinstance(ts, str) and _RFC3339.fullmatch(ts)):
        raise LogParseError("ts is not RFC 3339 UTC with whole seconds")
    known = isinstance(level, str) and level in set(Level) and isinstance(event, str)
    if not (known and event in set(Event) and isinstance(detail, dict)):
        raise LogParseError("unknown level or event, or detail is not an object")
    strings = ("request_id", "client_ip", "method", "target")
    if not all(isinstance(obj[key], str) for key in strings) or not _is_int(obj["status"]):
        raise LogParseError("wrong field type")
    try:
        return AppRecord(
            ts=datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC),
            level=Level(level),
            event=Event(event),
            request_id=obj["request_id"],
            client_ip=obj["client_ip"],
            method=obj["method"],
            target=obj["target"],
            status=obj["status"],
            user=obj["user"],
            session_id=obj["session_id"],
            detail=detail,
        )
    except ValueError as error:
        raise LogParseError(str(error)) from error


# -- files --------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ParsedLog(Generic[T]):
    """Records with their 1-based line numbers, and the line numbers that could not be parsed."""

    records: tuple[tuple[int, T], ...]
    skipped: tuple[int, ...]


def _lines(text: str) -> list[str]:
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()  # the final LF ends the last line; it does not start a new one
    return lines


def parse_access_log(text: str) -> ParsedLog[AccessRecord]:
    """Parse a whole access log. Never raises: bad lines (CRLF included) are skipped."""
    records: list[tuple[int, AccessRecord]] = []
    skipped: list[int] = []
    for number, line in enumerate(_lines(text), start=1):
        try:
            records.append((number, parse_access_line(line)))
        except LogParseError:
            skipped.append(number)
    return ParsedLog(tuple(records), tuple(skipped))


def parse_app_log(text: str) -> ParsedLog[AppRecord]:
    """Parse a whole app log. Never raises: bad lines are skipped."""
    records: list[tuple[int, AppRecord]] = []
    skipped: list[int] = []
    for number, line in enumerate(_lines(text), start=1):
        try:
            records.append((number, parse_app_line(line)))
        except LogParseError:
            skipped.append(number)
    return ParsedLog(tuple(records), tuple(skipped))


def write_access_log(records: Iterable[AccessRecord]) -> str:
    """Access-log text: one line per record, each ended by LF."""
    return "".join(format_access_line(record) + "\n" for record in records)


def write_app_log(records: Iterable[AppRecord]) -> str:
    """App-log text: one line per record, each ended by LF."""
    return "".join(format_app_line(record) + "\n" for record in records)


def pairing_mismatches(access: Sequence[AccessRecord], app: Sequence[AppRecord]) -> list[int]:
    """1-based line numbers where line i of the app log does not belong to line i of the access
    log (D17: same ts, client IP, method, target and status). A length difference reports every
    line past the shorter log."""
    mismatches: list[int] = []
    for index in range(max(len(access), len(app))):
        if index >= len(access) or index >= len(app):
            mismatches.append(index + 1)
            continue
        a, b = access[index], app[index]
        if (a.timestamp, a.client_ip, a.method, a.target, a.status) != (
            b.ts,
            b.client_ip,
            b.method,
            b.target,
            b.status,
        ):
            mismatches.append(index + 1)
    return mismatches

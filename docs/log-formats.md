# Log formats

The toy app writes two logs per request: one access-log line and one app-log line, in the same
order. Both formats are fixed from Phase 1 (PLAN.md D17, section 2.4). Their single definition in
code is `src/webseclab/logs/formats.py`, which holds the writer and the parser for both. Its tests
are in `tests/test_log_formats.py`.

## Access log

Apache `LogFormat`: combined log format plus Origin.

```
%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" "%{Origin}i"
```

- `%h`: client IP, RFC 5737 only (IPv6 only from 2001:db8::/32). `%l`: always `-`. `%u`: always
  `-`. The app uses cookie sessions, not HTTP authentication; the user is in the app log.
- `%t`: `[dd/Mon/yyyy:HH:MM:SS +0000]`, always UTC, English month abbreviations regardless of
  locale.
- `%r`: `METHOD SP raw-request-target SP HTTP/1.1`, percent-encoding exactly as received.
- `%>s`: final status. `%b`: response body bytes, `-` when 0.
- Referer, User-Agent, Origin: the header value, or `-` when absent. Origin is the last field, so
  stock combined-format parsers still read everything before it.
- Escaping inside quoted fields (Apache behaviour): `\` becomes `\\`, `"` becomes `\"`, bytes below
  0x20, 0x7f and every byte of a non-ASCII UTF-8 sequence become `\xhh` (lowercase hex). Lines end
  with LF; the files are pure ASCII.

Example:

```
203.0.113.7 - - [01/Nov/2026:09:00:05 +0000] "GET /search?q=%27+OR+%271%27%3D%271 HTTP/1.1" 200 812 "https://webseclab.test/" "Mozilla/5.0 (synthetic)" "-"
```

Parser: one anchored regular expression. It accepts exactly what the writer produces: printable
ASCII inside the quotes, only the three escapes above, `+0000` only, a known month, a valid date, a
valid IP address, a 3-digit status from 100 to 599. Anything else, CRLF line ends included, is
unparseable. When a whole log is parsed, an unparseable line is counted as skipped and reported by
line number; it never crashes the CLI.

Known ambiguity, as in Apache: a header whose value is exactly `-` cannot be told apart from an
absent header. Bytes that are not valid UTF-8 survive a round trip (they are kept as surrogate
escapes).

## App log

JSONL: one compact JSON object per line (`ensure_ascii=True`, separators `,` and `:`), LF line
ends, keys always in this order:

| Key | Type | Meaning |
|---|---|---|
| `ts` | string | RFC 3339 UTC, whole seconds, `Z` suffix (`2026-11-01T09:00:05Z`); equals the access line's `%t` |
| `level` | string | `INFO`, `WARNING` or `ERROR` |
| `event` | string | closed vocabulary below |
| `request_id` | string | `req-000001`, counted per app instance |
| `client_ip` | string | same value as `%h` |
| `method` | string | same as in `%r` |
| `target` | string | raw request target, same as in `%r` |
| `status` | integer | same as `%>s` |
| `user` | string or null | authenticated user from the session; null when anonymous |
| `session_id` | string or null | `sess-0001` style, sequential, never secret-looking |
| `detail` | object | event-specific keys, a closed set per event, in the order listed below |

Events and their `detail` keys:

| Event | `detail` keys |
|---|---|
| `page.rendered` | `page` |
| `search.executed` | `query`, `results` |
| `db.error` | `error_class` |
| `comment.created` | `comment_id`, `length`, `body_prefix` (first 200 characters) |
| `auth.login_succeeded` | `username` |
| `auth.login_failed` | `username`, `reason` (`bad_password` or `unknown_user`) |
| `auth.throttled` | `username`, `retry_after_s` |
| `auth.logout` | (none) |
| `invoice.read` | `invoice_id`, `owner` |
| `access.denied` | `resource`, `resource_id` |
| `file.served` | `requested`, `resolved`, `bytes` |
| `file.rejected` | `requested`, `reason` |
| `file.not_found` | `requested` |
| `ping.requested` | `host` |
| `input.rejected` | `param`, `reason` |
| `http.not_found` | (none) |
| `http.method_not_allowed` | (none) |

`detail` values are strings, integers or null; nothing nested. The parser refuses non-ASCII
lines, duplicate keys, `NaN` and `Infinity`, keys out of order, unknown levels and events, and a
`detail` whose keys are not exactly the event's set.

## Pairing

Line i of an `*.app.jsonl` file belongs to line i of the matching `*.access.log`: the same
timestamp, client IP, method, target and status. `pairing_mismatches()` in `formats.py` reports
the line numbers that break this; `gen-logs` and the tests check it. Detectors that join the two at
run time use (`ts`, `client_ip`, `method`, `target`).

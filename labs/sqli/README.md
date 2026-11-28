# SQL injection (sqli)

Educational lab, never use against real systems. Every payload here targets only this repository's
toy app, in-process; nothing listens on a port.

## Overview and OWASP mapping

The toy app's catalog search, `GET /search?q=`, looks items up in an in-memory sqlite database. The
vulnerable variant pastes the search term into the SQL text, so a quote in the term ends the string
literal and whatever follows is parsed as SQL. The fixed variant passes the term as a bound
parameter; the database never parses it.

| Field | Value |
|---|---|
| OWASP Top 10 2021 | [A03:2021 Injection](https://owasp.org/Top10/A03_2021-Injection/) |
| CWE | [CWE-89](https://cwe.mitre.org/data/definitions/89.html), improper neutralization of special elements used in an SQL command |
| Rule | WEBLAB-SQLI-001, severity high |
| Endpoint | `GET /search?q=` |

## Log samples

Excerpts of the committed, generated logs in [logs/](logs/) (`webseclab gen-logs` drives the
scenarios through the vulnerable app with an injected clock; nothing is hand-written).

Attack, access log ([logs/attack.access.log](logs/attack.access.log)):

```
203.0.113.7 - - [01/Nov/2026:09:30:00 +0000] "GET /search?q=%27+OR+1%3D1-- HTTP/1.1" 200 642 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
203.0.113.7 - - [01/Nov/2026:09:30:05 +0000] "GET /search?q=%27+UNION+SELECT+username%2C+role+FROM+users-- HTTP/1.1" 200 659 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
203.0.113.7 - - [01/Nov/2026:09:30:10 +0000] "GET /search?q=%27%3B+DROP+TABLE+items-- HTTP/1.1" 500 116 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
```

Attack, app log ([logs/attack.app.jsonl](logs/attack.app.jsonl)): the tautology returned all 12
rows, hidden ones included; the stacked statement made the engine refuse a second statement.

```
{"ts":"2026-11-01T09:30:00Z","level":"INFO","event":"search.executed","request_id":"req-000001","client_ip":"203.0.113.7","method":"GET","target":"/search?q=%27+OR+1%3D1--","status":200,"user":null,"session_id":null,"detail":{"query":"' OR 1=1--","results":12}}
{"ts":"2026-11-01T09:30:10Z","level":"ERROR","event":"db.error","request_id":"req-000003","client_ip":"203.0.113.7","method":"GET","target":"/search?q=%27%3B+DROP+TABLE+items--","status":500,"user":null,"session_id":null,"detail":{"error_class":"ProgrammingError"}}
```

Benign ([logs/benign.access.log](logs/benign.access.log)): shoppers, including the hard negatives
`O'Brien`, `select a plan`, `drop shipping`, `union station`, `rock 'n' roll` and
`order by mail`. On the vulnerable app the apostrophe
in `O'Brien` breaks the SQL, which is a 500 with a `db.error`: the classic symptom that a field is
injectable, logged by a harmless user.

```
198.51.100.20 - - [01/Nov/2026:09:00:05 +0000] "GET /search?q=lamp HTTP/1.1" 200 202 "https://webseclab.test/" "Mozilla/5.0 (synthetic)" "-"
198.51.100.21 - - [01/Nov/2026:09:00:15 +0000] "GET /search?q=O%27Brien HTTP/1.1" 500 116 "https://webseclab.test/" "Mozilla/5.0 (synthetic)" "-"
{"ts":"2026-11-01T09:00:15Z","level":"ERROR","event":"db.error","request_id":"req-000004","client_ip":"198.51.100.21","method":"GET","target":"/search?q=O%27Brien","status":500,"user":null,"session_id":null,"detail":{"error_class":"OperationalError"}}
```

## Detection

Python detector: `src/webseclab/classes/sqli/detector.py`. It decodes the query string (`+` as a
space, up to two rounds of percent-decoding, a length cap) and looks for SQL structure, not SQL
words:

- a quote followed by a boolean tautology (`' OR 1=1`, `' or 'a'='a`);
- `UNION [ALL|DISTINCT] SELECT`;
- a quote followed by `ORDER BY` and a column number (`' ORDER BY 5`);
- a quote followed by a comment (`'--`, `'#`, `'/*`);
- a quote followed by `;` and a statement keyword (`'; DROP`).

Sigma rule: [sigma/weblab_sqli_001.yml](sigma/weblab_sqli_001.yml) (`category: webserver`,
`cs-uri-query|contains`, raw and single-encoded spellings). It passes `sigma check` in the gate.

Example alert ([alert.example.json](alert.example.json), the first alert on the attack log):

```json
{
  "rule_id": "WEBLAB-SQLI-001",
  "severity": "high",
  "timestamp": "2026-11-01T09:30:00+00:00",
  "src_ip": "203.0.113.7",
  "target": "/search?q=%27+OR+1%3D1--",
  "access_lines": [1],
  "app_lines": [1],
  "evidence": "' OR 1=1",
  "message": "SQL injection indicator (tautology) in the query string"
}
```

Python detector vs Sigma rule: both read only the access log's query string. The Python detector
decodes up to two rounds of percent-encoding and matches with whitespace tolerance; the Sigma rule
matches fixed raw and single-encoded substrings, so it misses `%20` and `+` mixes it does not list
and every double-encoded payload. Neither uses the app log; the `db.error` events are triage
context, not a detection signal (they also fire for `O'Brien`).

## Vulnerable and fixed code

[fix.diff](fix.diff) is generated from `vulnerable.py` and `fixed.py` by `webseclab diff` and
drift-checked, so it is the real diff. The core of it:

```diff
-            f" WHERE hidden = 0 AND name LIKE '%{query}%'"
+            " WHERE hidden = 0 AND name LIKE ? ESCAPE '\\'"
...
-            rows = state.db.execute(sql).fetchall()
+            rows = state.db.execute(sql, (like_pattern(query),)).fetchall()
```

`like_pattern` also escapes LIKE's own wildcards, so `100% cotton` matches a literal percent sign
instead of "100, anything, cotton".

Defence in depth in both variants: the connection is `sqlite3.connect(":memory:")` with an
authorizer that refuses ATTACH and DETACH (so `VACUUM INTO 'file'` and attached databases cannot
create a file), and the toy app never calls `executescript` (the AST check bans it), so the stacked
`; DROP TABLE` is refused by `execute` instead of run.

## Tests

`tests/test_sqli.py`, parametrized over both variants:

- twelve attack requests, one textbook technique each, work on VULNERABLE and fail on FIXED, each
  with its own oracle: hidden rows in the page (four tautology forms and a guessed column filter),
  a normal row (the `AND 1=1` boolean probe), the users table's `administrator` role in the page
  (`UNION` and `UNION ALL`), an extra `None` row (the NULL column probe), the `CREATE TABLE` text
  (schema read), a 500 (the refused second statement, and the `ORDER BY` probe); FIXED returns zero
  results for all;
- the stacked payload leaves the `items` table in place on both variants;
- thirty benign requests behave as expected on both variants; `O'Brien`, `rock 'n' roll` and
  `Bob's or Alice's` return a 500 on VULNERABLE (the apostrophe breaks the SQL) and a normal answer
  on FIXED;
- the detector flags every attack line and no benign line, the six hard negatives included, on
  the logs of both variants; double-encoded and whitespace variants are flagged;
- ATTACH, DETACH and `VACUUM INTO` are refused and no file appears.

## MITRE ATT&CK mapping

| Technique | Why |
|---|---|
| [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application | SQL injection against an internet-facing web application |

Tactic: initial access. The owner checks the ids against the current ATT&CK release before a
release; the gate checks only their format.

## What it can't do

- A lone quote (`q=%27`), the usual first probe, is not flagged: it looks exactly like `O'Brien`.
  Triage the 500 and `db.error` pattern instead (several from one IP in a short time).
- At the `db.error` level `O'Brien` and a lone-quote probe such as `q=test'` look the same (a 500
  and a `db.error` on the vulnerable app), and the detector does not tell them apart: it ignores
  the app log and alerts only on SQL structure after a quote (a tautology, a comment, `;` with a
  statement keyword, or `UNION SELECT`), so it flags neither, which fails in both directions, as
  the probe is a false negative and an ordinary quoted word followed by `#`, `--` or `;` (`the
  'best' #1 lamp`) is a false positive.
- Numeric-context injection without a quote (`id=1 OR 1=1`) is covered only by the tautology
  pattern after a quote; `1 OR 1=1` alone is not matched.
- Three or more rounds of percent-encoding, encodings other than percent and `+`, SQL comments
  used as whitespace (`UNION/**/SELECT`), string concatenation and function-based evasion are not
  decoded. The patterns are textbook indicators, not a parser.
- Injection in a request body, a header or a cookie is invisible: only the query string is
  logged and inspected.
- A blind, time-based or boolean-based attack that uses only innocent-looking values produces no
  indicator at all.
- A search term that genuinely contains `union select` or `' or x=y` is a false positive.

Evasion set ([logs/evasion.access.log](logs/evasion.access.log),
[logs/evasion.app.jsonl](logs/evasion.app.jsonl)), four samples: the lone quote, an SQL comment used
as whitespace, a numeric-context tautology and three rounds of percent-encoding. None is flagged.
No sample: a body, header or cookie (the search reads none), string concatenation, function-based
and blind evasion, and other encodings.

A sample works when it gets what it is after on the vulnerable toy app. A working sample that is
not flagged is a real blind spot; the others are only attempts the detector does not see.

- Work on the toy app: `lone-quote`, `comment-whitespace`.
- Do not work on the toy app: `numeric-context`, `triple-encoded`.

## SOC triage checklist

1. Read the decoded `evidence` and the full `target`: which indicator, which parameter?
2. Pull every request from the same `src_ip` in the surrounding hour; look for a probe sequence
   (lone quote, then `ORDER BY`, then `UNION SELECT`).
3. Check the paired app-log lines: a `search.executed` with an unusually high `results` count after
   a tautology means the payload worked; `db.error` means the SQL broke.
4. Compare response sizes (`%b`) of the alert lines with normal searches; a large jump suggests
   extra rows were returned.
5. Confirm the endpoint uses bound parameters (the fixed variant); if not, treat it as an
   incident: rotate any credentials stored in the reachable tables and review database logs.
6. Block or rate-limit the source if the activity continues, and record the case.

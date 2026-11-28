# Cross-site scripting (xss)

Educational lab, never use against real systems. Every payload here targets only this repository's
toy app, in-process; nothing listens on a port.

**Stored XSS is detected from the app log only.** A comment travels in a POST body, which the
access log does not carry, so no access-log rule (WEBLAB-XSS-001 and its Sigma rule included) can
see it. Without the app log, stored XSS goes unnoticed.

## Overview and OWASP mapping

Two places in the toy app put user text into HTML. `GET /greet?name=` reflects the name into the
page, once as element content and once inside a quoted attribute. `POST /comments` stores a comment
that `GET /comments` shows to every later reader. The vulnerable variant pastes the text in as it
arrived, so markup in it becomes part of the page and script in it runs in the reader's browser.
The fixed variant escapes on output and adds a Content-Security-Policy.

| Field | Value |
|---|---|
| OWASP Top 10 2021 | [A03:2021 Injection](https://owasp.org/Top10/A03_2021-Injection/) |
| CWE | [CWE-79](https://cwe.mitre.org/data/definitions/79.html), improper neutralization of input during web page generation |
| Rules | WEBLAB-XSS-001 (reflected, medium), WEBLAB-XSS-002 (stored, high) |
| Endpoints | `GET /greet?name=`, `POST /comments`, `GET /comments` |

## Log samples

Excerpts of the committed, generated logs in [logs/](logs/) (`webseclab gen-logs` drives the
scenarios through the vulnerable app with an injected clock; nothing is hand-written).

Reflected attack, access log ([logs/attack.access.log](logs/attack.access.log)): the payload is in
the query string.

```
203.0.113.23 - - [01/Nov/2026:10:30:00 +0000] "GET /greet?name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E HTTP/1.1" 200 222 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
203.0.113.23 - - [01/Nov/2026:10:30:10 +0000] "GET /greet?name=%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E HTTP/1.1" 200 228 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
```

Stored attack: the access log shows only an ordinary POST.

```
203.0.113.23 - - [01/Nov/2026:10:30:50 +0000] "POST /comments HTTP/1.1" 201 234 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
```

The app log ([logs/attack.app.jsonl](logs/attack.app.jsonl)) keeps the first 200 characters of the
comment, which is where the payload shows:

```
{"ts":"2026-11-01T10:30:50Z","level":"INFO","event":"comment.created","request_id":"req-000011","client_ip":"203.0.113.23","method":"POST","target":"/comments","status":201,"user":null,"session_id":null,"detail":{"comment_id":1,"length":35,"body_prefix":"Nice shop <script>alert(1)</script>"}}
```

Benign ([logs/benign.access.log](logs/benign.access.log)): visitors, including the hard negatives
`<3`, `x < y > z`, `Tom & Jerry`, `javascript tutorial` and `online=yes`, each sent both as a name
and inside a comment.

```
192.0.2.55 - - [01/Nov/2026:10:00:15 +0000] "GET /greet?name=%3C3 HTTP/1.1" 200 176 "https://webseclab.test/" "Mozilla/5.0 (synthetic)" "-"
{"ts":"2026-11-01T10:01:10Z","level":"INFO","event":"comment.created","request_id":"req-000015","client_ip":"198.51.100.30","method":"POST","target":"/comments","status":201,"user":null,"session_id":null,"detail":{"comment_id":1,"length":22,"body_prefix":"Great lamp, thank you."}}
```

## Detection

Python detectors: `src/webseclab/classes/xss/detector.py`. Both look for the same structure, after
HTML entity decoding:

- a dangerous element (`<script`, `<iframe`, `<svg`, `<object`, `<embed`, `<math`, `<base`,
  `<meta`);
- an event handler inside a tag (`<img src=x onerror=`);
- a closing quote followed by an event handler (`" onfocus=`), for attribute breakout;
- a `javascript:` or `data:text/html` URL at the start of a value or after `=`.

WEBLAB-XSS-001 reads the access log's query string (`+` as a space, up to two rounds of
percent-decoding). WEBLAB-XSS-002 reads `body_prefix` of `comment.created` events in the app log.

Sigma rule: [sigma/weblab_xss_001.yml](sigma/weblab_xss_001.yml) (`category: webserver`,
`cs-uri-query|contains`). It passes `sigma check` in the gate.

Example alert ([alert.example.json](alert.example.json), the first alert on the attack log):

```json
{
  "rule_id": "WEBLAB-XSS-001",
  "severity": "medium",
  "timestamp": "2026-11-01T10:30:00+00:00",
  "src_ip": "203.0.113.23",
  "target": "/greet?name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E",
  "access_lines": [1],
  "app_lines": [1],
  "evidence": "<script",
  "message": "Reflected XSS indicator (dangerous element) in the query string"
}
```

Python detector vs Sigma rule: the Sigma rule covers reflected XSS only, with fixed raw and
single-encoded substrings; it misses `+` or `%20` around `=`, double encoding, HTML entities and
handlers it does not list. The Python detectors decode before matching, and only they cover stored
XSS, which needs the app log.

## Vulnerable and fixed code

[fix.diff](fix.diff) is generated from `vulnerable.py` and `fixed.py` by `webseclab diff` and
drift-checked. The core of it:

```diff
-        bodies = [comment.body for comment in state.comments]
-        return comments_page(bodies, status=status)
+        bodies = [html.escape(comment.body) for comment in state.comments]
+        return comments_page(bodies, HEADERS, status=status)
...
-        return greet_page(state, request.query("name"))
+        return greet_page(state, html.escape(request.query("name")), HEADERS)
```

`html.escape` also escapes both quote characters, so the same call protects element content and a
quoted attribute. It would not be enough for an unquoted attribute, a URL, CSS or a script block:
escaping depends on where the text goes. The `Content-Security-Policy`
(`default-src 'none'; form-action 'self'; base-uri 'none'`) tells the browser to refuse inline
script, in case an escape is missed somewhere. The comment is stored as sent and escaped on output.

## Tests

`tests/test_xss.py`, parametrized over both variants:

- fourteen attack requests, one textbook technique each (ten reflected, four stored): the payload
  arrives unescaped in the page on VULNERABLE and escaped on FIXED;
- a stored comment reaches the next reader of `GET /comments` unescaped on VULNERABLE only;
- only FIXED sends the Content-Security-Policy header; the tests check the header, not a browser's
  enforcement of it;
- thirty benign requests work on both variants;
- the detectors flag every attack line exactly once and no benign line, the hard negatives
  included, on the logs of both variants;
- stored attacks produce no alert without the app log, and four without the access log;
- a payload after the first 200 characters of a comment is a tested miss.

## MITRE ATT&CK mapping

| Technique | Why |
|---|---|
| [T1189](https://attack.mitre.org/techniques/T1189/) Drive-by Compromise | a visitor is compromised by loading a page that carries the attacker's script |
| [T1059.007](https://attack.mitre.org/techniques/T1059/007/) Command and Scripting Interpreter: JavaScript | the injected code runs in the browser's JavaScript engine |

Tactics: initial access, execution. The owner checks the ids against the current ATT&CK release
before a release; the gate checks only their format.

## What it can't do

- Stored XSS is invisible without the app log, and only the first 200 characters of a comment are
  logged: a payload placed after them is missed.
- DOM-based XSS happens in the browser; a payload after `#` never reaches the server or its logs.
- Injection into a script block or an unquoted attribute needs no tag and no quote
  (`';alert(1)//`) and is not matched. The toy app has no such context.
- Handlers and elements outside the detector's lists, three or more rounds of percent-encoding,
  other encodings and obfuscated JavaScript are not decoded or matched.
- A POST body to `/greet`, a header or a cookie is not inspected.
- Text that only talks about markup (`how do I use <script> tags?`, or the same written with HTML
  entities) is a false positive, because the detector decodes entities before matching.
- An alert means an attempt, not that script ran: on the fixed app the same request is harmless.

Evasion set ([logs/evasion.access.log](logs/evasion.access.log),
[logs/evasion.app.jsonl](logs/evasion.app.jsonl)), three samples: a payload after the first 200
characters of a comment, a handler outside the detector's list and three rounds of
percent-encoding. None is flagged. No sample: DOM-based XSS, script-block and unquoted-attribute
contexts, a body, header or cookie the app does not read, other encodings and obfuscated
JavaScript.

A sample works when it gets what it is after on the vulnerable toy app (here: its markup arrives in
the page unescaped). A working sample that is not flagged is a real blind spot; the others are only
attempts the detector does not see.

- Work on the toy app: `late-in-a-comment`, `unlisted-handler`.
- Do not work on the toy app: `triple-encoded`.

## SOC triage checklist

1. Which rule? 001 is a request someone must be lured into sending; 002 is already stored and
   runs for every reader, so treat it as the more urgent one.
2. Read the decoded `evidence` and the full `target` or comment: is it markup, or a user quoting
   markup?
3. For 002, find the comment by the id in the message, remove it, and list who loaded
   `GET /comments` after its timestamp.
4. For 001, check the `referer`: a link from another site suggests someone is being lured.
5. Confirm the page escapes on output and sends a Content-Security-Policy (the fixed variant).
6. If script may have run for a signed-in user, end their sessions and review what their account
   did afterwards.

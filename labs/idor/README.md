# Insecure direct object reference (idor)

Educational lab, never use against real systems. Every request here targets only this repository's
toy app, in-process; nothing listens on a port, and the users and invoices are synthetic.

## Overview and OWASP mapping

`GET /api/invoices/<id>` returns one invoice. Ids run from 1001 to 1060: odd ones belong to
`alice`, even ones to `bob`, and `admin` may read all. The vulnerable variant checks that someone is
signed in and never that the invoice is theirs, so changing the number reads other people's data.
The fixed variant checks the owner and answers a foreign id exactly like a missing one.

| Field | Value |
|---|---|
| OWASP Top 10 2021 | [A01:2021 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) |
| CWE | [CWE-639](https://cwe.mitre.org/data/definitions/639.html), authorization bypass through user-controlled key |
| Rules | WEBLAB-IDOR-001 (owner mismatch) and WEBLAB-IDOR-002 (enumeration), severity high |
| Endpoint | `GET /api/invoices/<id>` |

`GET /api/invoices?page=N` lists the signed-in user's own invoices, ten per page, and is the same in
both variants.

## Log samples

Excerpts of the committed, generated logs in [logs/](logs/) (`webseclab gen-logs` drives the
scenarios through the vulnerable app with an injected clock; nothing is hand-written). The attack
log holds three signed-in visits: walking the ids upwards, reading three chosen foreign invoices,
and probing twenty ids downwards, most of which do not exist.

Attack, access log ([logs/attack.access.log](logs/attack.access.log)): every line looks ordinary.

```
203.0.113.60 - - [01/Nov/2026:13:30:55 +0000] "GET /api/invoices/1011 HTTP/1.1" 200 53 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
203.0.113.60 - - [01/Nov/2026:13:31:00 +0000] "GET /api/invoices/1012 HTTP/1.1" 200 51 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
```

Attack, app log ([logs/attack.app.jsonl](logs/attack.app.jsonl)): `user` is `bob`, `owner` is
`alice`. Only the app can say that.

```
{"ts":"2026-11-01T13:30:05Z","level":"INFO","event":"invoice.read","request_id":"req-000002","client_ip":"203.0.113.60","method":"GET","target":"/api/invoices/1001","status":200,"user":"bob","session_id":"sess-0001","detail":{"invoice_id":1001,"owner":"alice"}}
```

Benign ([logs/benign.access.log](logs/benign.access.log)): the hard negatives are a user reading
nineteen of their own invoices in a row (one short of the threshold), an administrator reading
across owners, paging through one's own list, reloading one invoice, and two users behind one
address.

```
198.51.100.60 - - [01/Nov/2026:13:10:15 +0000] "GET /api/invoices/1003 HTTP/1.1" 200 53 "-" "Mozilla/5.0 (synthetic)" "-"
{"ts":"2026-11-01T13:10:15Z","level":"INFO","event":"invoice.read","request_id":"req-000004","client_ip":"198.51.100.60","method":"GET","target":"/api/invoices/1003","status":200,"user":"alice","session_id":"sess-0001","detail":{"invoice_id":1003,"owner":"alice"}}
```

## Detection

Python detectors: `src/webseclab/classes/idor/detector.py`.

- WEBLAB-IDOR-001 reads the app log: an `invoice.read` whose `owner` differs from `user`, for a user
  who is not an administrator. No threshold: one such line is data that already left.
- WEBLAB-IDOR-002 reads the access log: twenty or more different invoice ids requested within 300
  seconds, whatever the answers were. With the app log the requests are grouped per session; without
  it, and for anonymous requests, per client address.

Sigma rule: [sigma/weblab_idor_002.yml](sigma/weblab_idor_002.yml), two documents. A base rule
(`cs-method: GET`, `cs-uri-stem|startswith: /api/invoices/`) and a correlation rule
(`type: value_count`, `field: cs-uri-stem`, `group-by: c-ip`, `timespan: 5m`, `gte: 20`). It passes
`sigma check` in the gate and converts to Splunk. The Lucene target has no correlation support and
refuses it.

Example alert ([alert.example.json](alert.example.json), the first alert on the attack log):

```json
{
  "rule_id": "WEBLAB-IDOR-001",
  "severity": "high",
  "timestamp": "2026-11-01T13:30:05+00:00",
  "src_ip": "203.0.113.60",
  "user": "bob",
  "session_id": "sess-0001",
  "target": "/api/invoices/1001",
  "evidence": "invoice 1001 belongs to alice",
  "message": "User bob was served invoice 1001 of alice"
}
```

The attack log has 56 lines and 53 are flagged: the three sign-ins are not part of either finding.

Python detector vs Sigma rule: there is a Sigma rule for the enumeration only. The owner mismatch
(WEBLAB-IDOR-001) needs the app log, which no webserver rule can see, so three chosen foreign ids
are invisible to Sigma. For enumeration, the Sigma rule groups by `c-ip` because the access log has
no session, counts distinct paths rather than ids, and in its Splunk conversion cuts time into fixed
five-minute buckets; the Python detector groups by session when it can, and its window slides.

## Vulnerable and fixed code

[fix.diff](fix.diff) is generated from `vulnerable.py` and `fixed.py` by `webseclab diff` and
drift-checked. The core of it:

```diff
         invoice = INVOICES.get(invoice_id)
         if invoice is None:
             return no_such_invoice(state)
+        if invoice.owner != session.username and session.username not in ADMIN_USERNAMES:
+            state.log.event(
+                Event.ACCESS_DENIED, Level.WARNING, resource="invoice", resource_id=invoice_id
+            )
+            return not_found_page()
         return show(state, invoice)
```

- The owner comes from the server's data and the user from the server's session; nothing the client
  sends is trusted for either.
- A foreign id answers with the same 404 as a missing one, so ids cannot be probed. The app log
  tells them apart: `access.denied` against `http.not_found`.
- Random ids would make guessing harder, but they are not an access check. A real application puts
  the check where the object is loaded (for example, selects by id and owner), so that no route can
  forget it.

## Tests

`tests/test_idor.py`, parametrized over both variants:

- three attack visits: foreign invoices are served on VULNERABLE and none on FIXED, which answers
  404 and logs `access.denied`;
- fifty-eight benign requests work on both variants, administrator reads included;
- WEBLAB-IDOR-001 flags exactly the foreign reads on the vulnerable log and nothing on the fixed
  one; it ignores administrators;
- WEBLAB-IDOR-002 flags the walk and the probe on both logs; nineteen ids are quiet and twenty are
  not; 300 seconds counts and 301 does not; repeated ids count once;
- grouping: two sessions behind one address are counted apart, one session from two addresses stays
  one, and without the app log the address is the group.

## MITRE ATT&CK mapping

| Technique | Why |
|---|---|
| [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application | the missing check is abused through an internet-facing web application |

Tactic: initial access. ATT&CK has no technique for broken object-level authorization as such, so
this mapping is the closest fit. The owner checks the ids against the current ATT&CK release before
a release; the gate checks only their format.

## What it can't do

Each of these is a way past a detector, written so that it can be scripted as a scenario.

- Spread over several sessions and addresses: nineteen ids per session and per address stays below
  both the Python threshold and the Sigma rule, however many invoices that adds up to.
- Low and slow: one new id every 16 seconds or slower never puts twenty inside any five minutes.
- A few chosen ids: three foreign invoices are far below the enumeration threshold. Only
  WEBLAB-IDOR-001 sees them, and only if the app log is collected.
- Several accounts that each read a little of someone else's data look the same: only the owner
  mismatch catches them, and nothing at all does when the attacker uses the owner's own stolen
  session or an administrator account.
- Only `GET /api/invoices/<number>` is counted. Ids in a query string or a body, other methods,
  other object types and non-numeric ids are not.
- WEBLAB-IDOR-001 depends on the application logging the owner. An application that does not record
  who owns what gives it nothing to read.
- Sigma rule only: ids split across a five-minute bucket boundary are counted separately, and many
  users behind one address are counted together.
- False positives for enumeration: an administrator, an export job or an accounting client that
  reads twenty or more invoices in five minutes, and a user with many invoices opening each one.
- An enumeration alert on a fixed application means probing, not a leak.

Evasion set ([logs/evasion.access.log](logs/evasion.access.log),
[logs/evasion.app.jsonl](logs/evasion.app.jsonl)), three samples: ids spread over two sessions and
addresses, one new id every 16 seconds, and an administrator account reading three invoices. Two are
flagged and one is not. The first two stay below WEBLAB-IDOR-002, as listed above, but they read
other users' invoices, so WEBLAB-IDOR-001 flags them from the app log; without that log all three
are missed. No sample: a few chosen ids (already in the attack log), other ways of naming an object
(the toy app has none), a missing owner field and the Sigma bucket boundary.

A sample works when it gets what it is after on the vulnerable toy app (here: it is served another
user's invoice). A working sample that is not flagged is a real blind spot. All three work. The
administrator account is also served on the fixed app: its reads are allowed, so the owner check
cannot help, and what is needed is protection of the account itself.

- Work on the toy app: `spread-over-sessions`, `low-and-slow`, `administrator-account`.
- Do not work on the toy app: none.
- Marked "also works on the fixed app: needs controls outside this fix (e.g. MFA,
  credential-stuffing defences)": `administrator-account`.

## SOC triage checklist

1. For WEBLAB-IDOR-001, treat it as a disclosure: the line already says who got whose invoice.
2. Group all alerts by `session_id` and list every `invoice_id` and `owner` that was served.
3. For WEBLAB-IDOR-002, check the answers: 200s on foreign invoices mean data left; 404s and
   `access.denied` mean the check held.
4. Look for the same `user` or `src_ip` in other sessions, slower or from other addresses.
5. End the session, review the account (it may itself be compromised), and notify the owners of the
   invoices that were served.
6. Confirm every route that loads an object checks its owner (the fixed variant), not only this one.

# Command injection (cmdi)

Educational lab, never use against real systems. Every payload here targets only this repository's
toy app, in-process, and **nothing is ever executed**: the app calls a fake shell that works out
which commands a shell would run, records them and answers with canned text.

## Overview and OWASP mapping

`GET /ping?host=` pings a host. The vulnerable variant pastes the value into the command line
`ping -c 1 HOST` and hands the line to a shell, so `;`, `&`, `&&`, `||`, `|`, a newline, `$( )` or
backticks in the value start commands of the attacker's choice. The fixed variant accepts only an IP
address or a strict host name and starts the program with a list of arguments, without a shell.

| Field | Value |
|---|---|
| OWASP Top 10 2021 | [A03:2021 Injection](https://owasp.org/Top10/A03_2021-Injection/) |
| CWE | [CWE-78](https://cwe.mitre.org/data/definitions/78.html), improper neutralization of special elements used in an OS command |
| Rule | WEBLAB-CMDI-001, severity critical |
| Endpoint | `GET /ping?host=` |

The fake shell (`src/webseclab/lab/fakeshell.py`) splits a line the way a shell does, including
quotes, backslashes, comments and nested substitutions. It does not expand variables, follow
redirections or look at exit statuses.

## Log samples

Excerpts of the committed, generated logs in [logs/](logs/) (`webseclab gen-logs` drives the
scenarios through the vulnerable app with an injected clock; nothing is hand-written).

Attack, access log ([logs/attack.access.log](logs/attack.access.log)): a second command after `;`,
one behind a pipe, and one in a substitution. Every answer is a 200.

```
203.0.113.60 - - [01/Nov/2026:14:30:00 +0000] "GET /ping?host=192.0.2.10;id HTTP/1.1" 200 192 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
203.0.113.60 - - [01/Nov/2026:14:30:10 +0000] "GET /ping?host=192.0.2.10|whoami HTTP/1.1" 200 196 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
203.0.113.60 - - [01/Nov/2026:14:30:35 +0000] "GET /ping?host=$(id) HTTP/1.1" 200 193 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
```

Attack, app log ([logs/attack.app.jsonl](logs/attack.app.jsonl)): the host as the app received it,
decoded once.

```
{"ts":"2026-11-01T14:30:00Z","level":"INFO","event":"ping.requested","request_id":"req-000001","client_ip":"203.0.113.60","method":"GET","target":"/ping?host=192.0.2.10;id","status":200,"user":null,"session_id":null,"detail":{"host":"192.0.2.10;id"}}
```

Benign ([logs/benign.access.log](logs/benign.access.log)): plain host names, RFC 5737 addresses,
and text with shell characters typed into the catalog search (`AT&T`, `Q&A`, `salt; pepper`,
`a|b testing`).

```
198.51.100.60 - - [01/Nov/2026:14:00:05 +0000] "GET /ping?host=webseclab.test HTTP/1.1" 200 166 "https://webseclab.test/" "Mozilla/5.0 (synthetic)" "-"
198.51.100.61 - - [01/Nov/2026:14:01:10 +0000] "GET /search?q=AT%26T HTTP/1.1" 200 150 "https://webseclab.test/" "Mozilla/5.0 (synthetic)" "-"
```

## Detection

Python detector: `src/webseclab/classes/cmdi/detector.py`. Each query value is percent-decoded up to
two rounds and searched for shell syntax (`;`, `|`, `&`, a newline, `$(` or a backtick) followed,
possibly after spaces and a `/bin/` style path, by one of a short list of command names. Both halves
are needed, so a shell character alone is quiet. The query string is split at raw `&` first, as the
server does: only an encoded ampersand belongs to a value.

Sigma rule: [sigma/weblab_cmdi_001.yml](sigma/weblab_cmdi_001.yml), one regular expression over
`cs-uri-query` with the same command list. It passes `sigma check` in the gate.

Example alert ([alert.example.json](alert.example.json), the first alert on the attack log):

```json
{
  "rule_id": "WEBLAB-CMDI-001",
  "severity": "critical",
  "timestamp": "2026-11-01T14:30:00+00:00",
  "src_ip": "203.0.113.60",
  "target": "/ping?host=192.0.2.10;id",
  "evidence": "192.0.2.10;id",
  "message": "Command injection indicator (command separator) in the query string"
}
```

Python detector vs Sigma rule: both look for shell syntax followed by a listed command in the query
string. The Python detector decodes up to two rounds and then matches, so it also sees double
encoding, `${IFS}` written in place of a space, and `/usr/local/bin/` paths. The Sigma expression
matches the raw and single-encoded spellings only and misses those three. Neither sees a request
body.

## Vulnerable and fixed code

[fix.diff](fix.diff) is generated from `vulnerable.py` and `fixed.py` by `webseclab diff` and
drift-checked. The core of it:

```diff
-        output = state.shell.run(f"{' '.join(PING)} {host}")
+        if not (is_address(host) or is_hostname(host)):
+            return refuse(state, "not_a_host")
+        # No shell: the program gets exactly these arguments, whatever they contain.
+        output = state.executor.run_argv((*PING, host))
```

- **No shell** is the fix: with a list of arguments, `;id` is only part of an odd host name. In real
  code this is a process call with an argument list and the shell turned off.
- **Validation** is the second layer. A host name is labels of letters, digits and inner hyphens, so
  it cannot start with `-` and be read as an option (argument injection needs no shell).
- An address is checked with `ipaddress`, after refusing `%` (see the finding below).
- Escaping the value for the shell is the weaker choice: one missed context and it is back.

**Notable finding: a validator that accepts a shell payload.** "Parse it as an IP address" looks
like a strict check, and it is not. An IPv6 address may carry a zone id after `%`, and Python's
`ipaddress.ip_address` takes almost any text there: `2001:db8::1%;id` parses as a valid address. An
app that validates this way and then builds a shell line is still injectable through `;id`. The fixed
variant refuses `%` before calling `ipaddress`, and does not use a shell in any case, so neither
layer is the only one. `tests/test_cmdi.py` pins both halves: the library accepts the value and the
fixed app refuses it.

## Tests

`tests/test_cmdi.py`; the assertions are on the record of what would run:

- `;`, `&&`, `||`, `|` and a newline each add a second recorded command on VULNERABLE; `$( )` and
  backticks record their command before the ping;
- every attack records at least two commands on VULNERABLE, and on FIXED is a 400 with nothing
  recorded;
- the fixed app records exactly one argument list for a host name or address, and refuses options,
  zone ids, mistyped addresses and shell syntax;
- the fake shell keeps quoted and escaped characters literal and runs nothing of a line with an open
  quote or substitution;
- benign requests work on both variants; the detector flags every attack line of both variants and
  no benign line; the listed misses and one false positive are pinned.

The tests cannot start a process: the AST check forbids process APIs in the app and the tests, and
the pytest guard makes them fail.

## MITRE ATT&CK mapping

| Technique | Why |
|---|---|
| [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application | the injection arrives through a web request |
| [T1059.004](https://attack.mitre.org/techniques/T1059/004/) Command and Scripting Interpreter: Unix Shell | the goal is to run shell commands on the server |

Tactics: initial access and execution. The owner checks the ids against the current ATT&CK release
before a release; the gate checks only their format.

## What it can't do

Each of these is a way past the detector, written so that it can be scripted as a scenario.

- A command outside the list, such as `;date` or `;find`. Words that are common in English were
  left out to keep ordinary text quiet.
- A disguised name: `w''hoami`, `wh\oami`, or a name built from variables.
- Three layers of percent-encoding.
- Injection through a POST body or a header, which these logs do not carry.
- Argument injection, such as a host that starts with `-`: there is no shell syntax to see.
- A redirection that writes a file without naming a command.
- The access log does not say whether anything ran: a blind injection answers like any request.
- False positives: free text with a listed word after a separator, such as `eat; sleep; repeat` or
  `dog | cat videos`. Critical severity makes these expensive.
- The fixed variant limits what is accepted, not which host may be pinged: it still pings any
  address a visitor names, and it refuses names with underscores or non-ASCII letters.

Evasion set ([logs/evasion.access.log](logs/evasion.access.log),
[logs/evasion.app.jsonl](logs/evasion.app.jsonl)), five samples: a command outside the list, a
disguised name, three layers of percent-encoding, argument injection and a redirection. None is
flagged. No sample: a POST body or header (the app reads neither); a blind injection answers like
any request and is not an evasion of the detector.

A sample works when it gets what it is after on the vulnerable toy app's command line, where nothing
is executed. A working sample that is not flagged is a real blind spot. The triple-encoded one
arrives as an odd host name and gets nowhere.

- Work on the toy app: `unlisted-command`, `disguised-name`, `argument-injection`, `redirection`.
- Do not work on the toy app: `triple-encoded`.

## SOC triage checklist

1. Read `evidence`: which command follows the shell syntax?
2. Treat a 200 as possibly executed. In the app log, `ping.requested` means the value reached the
   program; `input.rejected` means it was refused.
3. On the host, check process and audit logs around `timestamp` for the web server's user starting
   a shell or the named command, and look for outbound connections.
4. List everything else the same `src_ip` requested, before and after.
5. If it ran: isolate the host, keep its logs, rotate every secret the web user could read.
6. Fix the call: no shell, an argument list, and a strict check of the value.

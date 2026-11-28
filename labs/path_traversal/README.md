# Path traversal (path_traversal)

Educational lab, never use against real systems. Every payload here targets only this repository's
toy app, in-process; nothing listens on a port, and the app serves an in-memory virtual filesystem
only. No real file is ever read.

## Overview and OWASP mapping

`GET /download?file=` serves a file from the folder `/srv/webseclab/files` of the virtual
filesystem. The vulnerable variant decodes the name once more than the query parser already did and
joins it to the folder unchecked, so `../` climbs out of the folder and an absolute name replaces
it. The fixed variant decodes once, refuses names that cannot be right, and checks that the
normalized path is still inside the folder. Every virtual file outside the folder carries the
marker `VFS-OUTSIDE-ROOT`, which is how the tests know a traversal worked.

| Field | Value |
|---|---|
| OWASP Top 10 2021 | [A01:2021 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) |
| CWE | [CWE-22](https://cwe.mitre.org/data/definitions/22.html), improper limitation of a pathname to a restricted directory |
| Rule | WEBLAB-PATH-001, severity high |
| Endpoint | `GET /download?file=` |

The virtual filesystem has POSIX path rules only: no symlinks, no Windows backslash or drive
semantics, no case folding. It ends a path at a NUL byte, as C file APIs do, to show the classic
`%00` truncation (Python's own `open` refuses a NUL).

## Log samples

Excerpts of the committed, generated logs in [logs/](logs/) (`webseclab gen-logs` drives the
scenarios through the vulnerable app with an injected clock; nothing is hand-written).

Attack, access log ([logs/attack.access.log](logs/attack.access.log)): plain, double-encoded and
NUL-terminated.

```
203.0.113.41 - - [01/Nov/2026:11:30:00 +0000] "GET /download?file=../../../etc/passwd HTTP/1.1" 200 57 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
203.0.113.41 - - [01/Nov/2026:11:30:20 +0000] "GET /download?file=..%252f..%252f..%252fetc%252fpasswd HTTP/1.1" 200 57 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
203.0.113.41 - - [01/Nov/2026:11:30:40 +0000] "GET /download?file=../../../etc/passwd%00.pdf HTTP/1.1" 200 57 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
```

Attack, app log ([logs/attack.app.jsonl](logs/attack.app.jsonl)): `requested` is what the app saw,
`resolved` is where it led. A `resolved` outside `/srv/webseclab/files` means the traversal worked.

```
{"ts":"2026-11-01T11:30:20Z","level":"INFO","event":"file.served","request_id":"req-000005","client_ip":"203.0.113.41","method":"GET","target":"/download?file=..%252f..%252f..%252fetc%252fpasswd","status":200,"user":null,"session_id":null,"detail":{"requested":"..%2f..%2f..%2fetc%2fpasswd","resolved":"/etc/passwd","bytes":57}}
```

Benign ([logs/benign.access.log](logs/benign.access.log)): downloads, including the dotted-name
hard negatives `report.final.v2.pdf`, `archive.tar.gz`, `notes..txt`, `a/b/c.txt`,
`v1..v2-changes.txt`, `...and-more.txt` and `etc/notes.txt`.

```
192.0.2.66 - - [01/Nov/2026:11:00:15 +0000] "GET /download?file=report.final.v2.pdf HTTP/1.1" 200 41 "https://webseclab.test/" "Mozilla/5.0 (synthetic)" "-"
{"ts":"2026-11-01T11:00:25Z","level":"INFO","event":"file.served","request_id":"req-000006","client_ip":"198.51.100.41","method":"GET","target":"/download?file=notes..txt","status":200,"user":null,"session_id":null,"detail":{"requested":"notes..txt","resolved":"/srv/webseclab/files/notes..txt","bytes":33}}
```

## Detection

Python detector: `src/webseclab/classes/path_traversal/detector.py`. It takes the request path and
each query value, percent-decodes them up to two rounds, and looks at whole path segments:

- a segment that is exactly `..` (separated by `/` or `\`);
- a query value that starts at a system folder (`/etc/`, `/proc/`, `/var/` and a few others);
- a NUL byte.

Dots inside a name (`notes..txt`, `...and-more.txt`) are not a segment, so they stay quiet.

Sigma rule: [sigma/weblab_path_001.yml](sigma/weblab_path_001.yml) (`category: webserver`,
`cs-uri-query|contains`). It passes `sigma check` in the gate.

Example alert ([alert.example.json](alert.example.json), the first alert on the attack log):

```json
{
  "rule_id": "WEBLAB-PATH-001",
  "severity": "high",
  "timestamp": "2026-11-01T11:30:00+00:00",
  "src_ip": "203.0.113.41",
  "target": "/download?file=../../../etc/passwd",
  "access_lines": [1],
  "app_lines": [1],
  "evidence": "../../../etc/passwd",
  "message": "Path traversal indicator (dot-dot segment) in the request target"
}
```

Python detector vs Sigma rule: both read only the access log. The Sigma rule matches substrings of
the query string, so it would also fire on a name such as `wait../x` and it misses spellings it
does not list (backslashes, mixed single and double encoding, dot segments in the request path).
The Python detector decodes first and compares whole segments. Neither uses the app log; its
`resolved` field is triage context that shows whether the attempt worked.

## Vulnerable and fixed code

[fix.diff](fix.diff) is generated from `vulnerable.py` and `fixed.py` by `webseclab diff` and
drift-checked. The core of it:

```diff
-        path = posixpath.join(SERVED_ROOT, unquote(requested))
+        reason = rejection_reason(requested)
+        if reason is not None:
+            return refuse(state, requested, reason)
+        path = posixpath.normpath(posixpath.join(SERVED_ROOT, requested))
+        if not inside_root(path):
+            return refuse(state, requested, "outside_root")
```

Three things matter, in this order: decode exactly once; refuse NUL, backslash and absolute names;
normalize first and only then check containment with `commonpath` (a plain `startswith` would let
`/srv/webseclab/files-other` through). On a filesystem with symlinks, resolve them
(`realpath`) before the containment check.

## Tests

`tests/test_path_traversal.py`, parametrized over both variants:

- fourteen attack requests, one textbook technique each, including `../`, `%2e%2e%2f`, `..%252f`,
  absolute paths and a NUL: each returns the `VFS-OUTSIDE-ROOT` marker on VULNERABLE, and a 400 or
  404 without it on FIXED;
- FIXED logs why it refused (`nul_byte`, `backslash`, `absolute_path`, `outside_root`, `empty`),
  and a double-encoded name is just a missing file after one decode;
- twenty-eight benign requests work on both variants, the dotted names included;
- the detector flags every attack line and no benign line, on the logs of both variants;
- the virtual filesystem resolves `.`, `..` and NUL as described, and refuses a step through a
  missing folder or a file.

## MITRE ATT&CK mapping

| Technique | Why |
|---|---|
| [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application | the traversal abuses an internet-facing web application |
| [T1083](https://attack.mitre.org/techniques/T1083/) File and Directory Discovery | the attacker walks the filesystem looking for files |

Tactics: initial access, discovery. The owner checks the ids against the current ATT&CK release
before a release; the gate checks only their format.

## What it can't do

- Three or more rounds of percent-encoding, overlong UTF-8, Unicode look-alike dots and other
  encodings are not decoded.
- Variants such as `..;/` or `....//`, which some servers or naive filters turn into `..`, are not
  matched.
- A traversal through a symlink needs no `..` at all and leaves nothing to match.
- A file name in a POST body, a header or a cookie is not inspected.
- The system-folder list is short and POSIX only: Windows paths (`C:\`) and other folders given as
  absolute paths are missed.
- An application that passes relative `../` links as parameters on purpose is a false positive.
- An alert means an attempt: the 200 or 404 and the app log's `resolved` say whether it worked.

Evasion set ([logs/evasion.access.log](logs/evasion.access.log),
[logs/evasion.app.jsonl](logs/evasion.app.jsonl)), three samples: three rounds of percent-encoding,
`....//` and an absolute Windows path. None is flagged. No sample: a symlink (the virtual
filesystem has none), a body, header or cookie the app does not read, overlong UTF-8, look-alike
dots and other encodings.

A sample works when it gets what it is after on the vulnerable toy app (here: a file outside the
download folder). None of the three does (the app decodes twice and its virtual filesystem is
POSIX), so this set shows no real blind spot, only attempts the detector does not see.

- Work on the toy app: none.
- Do not work on the toy app: `triple-encoded`, `four-dots`, `windows-path`.

## SOC triage checklist

1. Read the decoded `evidence` and the raw `target`: which file was wanted, and how was it encoded?
   Encoding layers show intent to get past a filter.
2. Check the status and size of the alert lines: a 200 with a body means something was returned.
3. In the app log, look at `file.served` for the same request: is `resolved` outside the download
   folder? Then treat it as a disclosure and list every such file.
4. Pull all requests from the same `src_ip` around that time; traversal usually comes as a series
   of depths and encodings.
5. Rotate anything secret that was in a disclosed file, and review who else asked for it.
6. Confirm the endpoint decodes once and checks containment (the fixed variant); block or
   rate-limit the source if it continues.

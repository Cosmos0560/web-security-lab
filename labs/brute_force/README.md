# Brute force (brute_force)

Educational lab, never use against real systems. Every attack here targets only this repository's
toy app, in-process; nothing listens on a port, the accounts are synthetic and their passwords are
placeholders.

## Overview and OWASP mapping

`POST /login` checks a user name and a password. The vulnerable variant answers any number of
guesses, compares plaintext passwords, and says "No such user." or "Wrong password.", which tells a
guesser which names exist. The fixed variant stores salted PBKDF2 hashes, answers every failure
with the same message, and throttles after five failures in five minutes, counted per account and
per client address.

| Field | Value |
|---|---|
| OWASP Top 10 2021 | [A07:2021 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/) |
| CWE | [CWE-307](https://cwe.mitre.org/data/definitions/307.html), improper restriction of excessive authentication attempts |
| Rules | WEBLAB-AUTH-001 (failed-login burst), severity medium; WEBLAB-AUTH-002 (success after a burst), severity high |
| Endpoint | `POST /login` |

The seed users and their placeholder passwords are defined once, in `src/webseclab/lab/seed.py`.
They are not secrets.

## Log samples

Excerpts of the committed, generated logs in [logs/](logs/) (`webseclab gen-logs` drives the
scenarios through the vulnerable app with an injected clock; nothing is hand-written). The attack
log holds five campaigns: guessing one account, spraying one password over twelve names, trying ten
default credentials, guessing from one address with the sign-in coming from another, and a long
campaign of 64 guesses, one every twelve seconds, that gets in eleven minutes after it crossed the
threshold.

Attack, access log ([logs/attack.access.log](logs/attack.access.log)): the first guess, the guess
that got in, and the first sprayed name.

```
203.0.113.50 - - [01/Nov/2026:12:30:00 +0000] "POST /login HTTP/1.1" 401 119 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
203.0.113.50 - - [01/Nov/2026:12:30:55 +0000] "POST /login HTTP/1.1" 200 114 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
203.0.113.51 - - [01/Nov/2026:12:41:00 +0000] "POST /login HTTP/1.1" 401 119 "-" "Mozilla/5.0 (synthetic; attacker)" "-"
```

Attack, app log ([logs/attack.app.jsonl](logs/attack.app.jsonl)): the access log has no user name,
the app log does. Passwords are in neither.

```
{"ts":"2026-11-01T12:30:00Z","level":"WARNING","event":"auth.login_failed","request_id":"req-000001","client_ip":"203.0.113.50","method":"POST","target":"/login","status":401,"user":null,"session_id":null,"detail":{"username":"alice","reason":"bad_password"}}
{"ts":"2026-11-01T12:30:55Z","level":"INFO","event":"auth.login_succeeded","request_id":"req-000012","client_ip":"203.0.113.50","method":"POST","target":"/login","status":200,"user":"alice","session_id":"sess-0001","detail":{"username":"alice"}}
```

Benign ([logs/benign.access.log](logs/benign.access.log)): the hard negatives are two typos then a
success, nine failures in under a minute (one short of the threshold) and the right password a few
minutes later, four typos then a success, two users behind one address, and a monitoring client that
signs in twelve times in a row.

```
198.51.100.50 - - [01/Nov/2026:12:00:05 +0000] "POST /login HTTP/1.1" 401 119 "-" "Mozilla/5.0 (synthetic)" "-"
198.51.100.50 - - [01/Nov/2026:12:00:15 +0000] "POST /login HTTP/1.1" 200 114 "-" "Mozilla/5.0 (synthetic)" "-"
```

## Detection

Python detectors: `src/webseclab/classes/brute_force/detector.py`.

WEBLAB-AUTH-001. A failed login is a 401 answer to `POST /login` in the access log. Per client
address, a window of 120 seconds slides over the failures; ten or more inside it flag every line in
the window, and windows that share lines become one alert. Exactly 120 seconds apart still counts.
The app log adds the attempted names: one name means one targeted account, many means a spray.

WEBLAB-AUTH-002, severity high: a successful login (app log `auth.login_succeeded`) within ten
minutes after the last failure of a burst, when it comes from the burst's address or is for an
account the burst had tried by then. A burst starts when AUTH-001's threshold is crossed and stays
active while each next failure from that address arrives within 120 seconds of the one before, even
if the pace has dropped below the threshold; a longer pause ends it. So a long campaign that gets in
late is still tied to its burst. One alert per successful login; its `evidence` says how long after
the last failure it was, how many failures there had been, where they came from and which of the two
matched. It needs the app log.

Sigma rule (WEBLAB-AUTH-001): [sigma/weblab_auth_001.yml](sigma/weblab_auth_001.yml), two documents. A base rule
(`cs-method: POST`, `cs-uri-stem: /login`, `sc-status: 401`) and a correlation rule
(`type: event_count`, `group-by: c-ip`, `timespan: 2m`, `gte: 10`). It passes `sigma check` in the
gate and converts to Splunk. The Lucene target has no correlation support and refuses it.

Example alert ([alert.example.json](alert.example.json), the first alert on the attack log):

```json
{
  "rule_id": "WEBLAB-AUTH-001",
  "severity": "medium",
  "timestamp": "2026-11-01T12:30:00+00:00",
  "src_ip": "203.0.113.50",
  "user": "alice",
  "target": "/login",
  "evidence": "11 failed logins over 50 s; user names: alice",
  "message": "11 failed logins from 203.0.113.50 over 50 s"
}
```

The attack log has 111 lines and all are flagged: 107 failures by WEBLAB-AUTH-001 and the four
logins that got in by WEBLAB-AUTH-002. The third of the four comes from an address that did no
guessing, so only the account ties it to the burst. The fourth ends the long campaign, eleven
minutes after the tenth failure and seconds after the last:

```
WEBLAB-AUTH-002 ... line 46: ... evidence "login of bob succeeded 125 s after the last of 10 failed logins from 203.0.113.53; matched by account"
WEBLAB-AUTH-002 ... line 111: ... evidence "login of alice succeeded 12 s after the last of 64 failed logins from 203.0.113.55; matched by address and account"
```

Python detector vs Sigma rule: for WEBLAB-AUTH-001 both count 401 answers to `POST /login` per
address, threshold ten in two minutes. The Python window slides with the events; the Splunk
conversion of the Sigma rule cuts time into fixed two-minute buckets, so it can miss a burst that a
bucket boundary splits in two. The Python detector also decodes the path (`/%6cogin`) and names the
attempted users from the app log; the Sigma rule sees only the access log. WEBLAB-AUTH-002 is
Python only, with no Sigma rule: a `temporal_ordered` correlation over the burst rule and a success
rule passes validation, but the pinned Splunk backend refuses that correlation type, and the access
log does not say which account signed in.

## Vulnerable and fixed code

[fix.diff](fix.diff) is generated from `vulnerable.py` and `fixed.py` by `webseclab diff` and
drift-checked. The core of it:

```diff
-        if username not in passwords:
-            log_failure(state, username, "unknown_user")
-            return refused("No such user.")
-        if password != passwords[username]:
-            log_failure(state, username, "bad_password")
-            return refused("Wrong password.")
-        return signed_in(state, username)
+        now = state.request.received
+        keys = (("account", username), ("ip", request.client_ip))
+        wait = retry_after(keys, now)
+        if wait is not None:
+            state.log.event(
+                Event.AUTH_THROTTLED, Level.WARNING, username=username, retry_after_s=wait
+            )
+            return refused(GENERIC_MESSAGE)
```

- Throttling is checked before the password, so a locked-out guesser learns nothing, not even that
  a guess was right. Throttled attempts are not counted again, so the block ends on time.
- A throttled attempt gets the same 401 and page as a wrong password: a generic response gives an
  attacker no throttling oracle. The server's own log still says `auth.throttled` with
  `retry_after_s`.
- Per account stops one account guessed from many addresses; per address stops one address trying
  many accounts. Unknown names are counted like real ones.
- Passwords are stored as salted PBKDF2-HMAC-SHA256 with 600,000 iterations and compared in
  constant time. Tests and scripted scenarios pass a small work factor to `make_app`, as they pass a
  clock. The toy derives the hashes from the seed on first use; a real user table stores only them.

The session cookie is a random token (`HttpOnly; Secure; SameSite=Strict`) in both variants; the
logs carry a separate label such as `sess-0001`.

## Tests

`tests/test_brute_force.py`, parametrized over both variants:

- four campaigns end in the right password: it gets in on VULNERABLE and is refused on FIXED;
- throttling is proven by moving an injected clock, never by waiting: five failures block the next
  attempt, per account and per address, until the first failure is five minutes old, and throttled
  attempts do not extend the block;
- a throttled answer is byte-identical to a wrong password; only FIXED hides whether a name exists;
- forty-two benign requests work on both variants;
- WEBLAB-AUTH-001 flags the failed attempts of every burst on the logs of both variants and nothing
  in benign traffic; nine failures are quiet and ten are not; 120 seconds counts and 121 does not;
- WEBLAB-AUTH-002 flags each of the four logins that got in, by address, by account or both;
  nine failures before a success are quiet; ten minutes after the last failure counts and one
  second more does not; the long campaign is flagged; slow failures keep a burst active and a pause
  over 120 seconds ends it;
- no log line holds a password.

`tests/test_window.py` covers the sliding window itself, and `tests/test_evasion.py` the evasion
samples.

## MITRE ATT&CK mapping

| Technique | Why |
|---|---|
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing | repeated guesses against one account |
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Brute Force: Password Spraying | one password tried over many names from one address |

Tactic: credential access. Both AUTH rules carry both ids: they count failures per address and do
not tell the two apart (the `evidence` of AUTH-001, one name or many, does). The owner checks the
ids against the current ATT&CK release before a release; the gate checks only their format.

## What it can't do

Each of these is a way past the detector, written so that it can be scripted as a scenario.

- Many addresses against one account: twenty addresses with nine guesses each is 180 guesses and no
  alert, because the count is per address. (The fixed app's per-account throttle still limits it.)
- Low and slow: one guess every 14 seconds or slower never puts ten inside any two minutes.
- Bursts below the threshold: nine guesses, a pause of more than two minutes, nine more, for as long
  as it takes.
- A spray over many accounts from many addresses, one or two tries each, passes both this detector
  and the throttle.
- Credential stuffing with a password that is right the first time produces no failure at all.
- A login that fails with a 200 and an error page, or another way to authenticate (an API token
  endpoint, a password reset), is not counted: only 401 answers to `POST /login`.
- Splunk conversion of the Sigma rule only: five failures just before a two-minute boundary and five
  just after it fall into two buckets of five.
- A guesser who waits more than ten minutes after the last failure of a burst before signing in is
  missed by WEBLAB-AUTH-002, and so is anyone whose guessing never crossed the AUTH-001 threshold.
- A pause of more than two minutes ends a burst: guessing that resumes slowly after it does not move
  the ten minutes on.
- A sign-in from another address with an account the burst never tried is not connected to it.
- False positives: many users behind one address mistyping at once, or a client that keeps retrying
  a password that was changed. For AUTH-002, the real owner of a targeted account who signs in
  within ten minutes of a spray raises a high alert, and so does a neighbour behind the same address
  as a burst; while a burst stays active, however slowly, so does every success that matches it.
- The fixed variant has costs of its own: five wrong guesses lock the real owner out for five
  minutes, the counters live in one process's memory, and there is no second factor.

Evasion set ([logs/evasion.access.log](logs/evasion.access.log),
[logs/evasion.app.jsonl](logs/evasion.app.jsonl)), seven samples: many addresses (three here, nine
guesses each), low and slow, bursts below the threshold, a spray from many addresses, a password
right the first time, a sign-in eleven minutes after a burst, and a sign-in with an account the
burst never tried. None is flagged. In the last two the burst itself raises WEBLAB-AUTH-001; the
sample is about the sign-in. No sample: a login that fails with a 200 or another way to
authenticate (the toy app has neither), and the Splunk bucket boundary (the Sigma rule is not
measured).

A sample works when it gets what it is after on the vulnerable toy app: every one of its guesses is
checked (none is refused unread), or its sign-in succeeds. A working sample that is not flagged is a
real blind spot. All seven work here. Four of them also get through on the fixed app, whose throttle
does not claim to stop them: it counts failures, per account and per address, over five minutes. For
`late-sign-in` and `untried-account` it is the sign-in that gets through; the burst before it is
still throttled there.

- Work on the toy app: `many-addresses`, `low-and-slow`, `bursts-below-threshold`,
  `spray-from-many-addresses`, `right-first-time`, `late-sign-in`, `untried-account`.
- Do not work on the toy app: none.
- Marked "also works on the fixed app: needs controls outside this fix (e.g. MFA,
  credential-stuffing defences)": `spray-from-many-addresses`, `right-first-time`, `late-sign-in`,
  `untried-account`.

## SOC triage checklist

1. Read `evidence`: one user name (that account is targeted) or many (spraying)?
2. Is there a WEBLAB-AUTH-002 alert for the same source? Treat that account as compromised unless
   its owner confirms the sign-in. Past its ten minutes, search the access log for a 200 to
   `POST /login` from the burst's `src_ip`, and the app log for a success of a targeted account.
3. In the app log, take that success's `user` and `session_id` and list everything the session did.
4. Check whether the same names are being tried from other addresses at lower rates.
5. Reset the affected passwords, end their sessions, and block or rate-limit the source.
6. Confirm the login throttles per account and per address and answers failures identically; ask for
   a second factor on accounts that matter.

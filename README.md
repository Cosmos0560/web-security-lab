# web-security-lab

> **Warning:** educational lab, never use against real systems.

Blue-team writeups for six web vulnerability classes (SQL injection, XSS, brute force, IDOR, path
traversal, command injection), each built on a deliberately vulnerable, standard-library-only toy WSGI
app that runs only in-process. For every class: how the attack shows up in logs, how it is detected
(Python detector and Sigma rule), how it is fixed, and how the fix is proven by tests.

This README is a Phase 1 stub; the full README is written in Phase 6. The log formats are defined in
[docs/log-formats.md](docs/log-formats.md).

License: MIT.

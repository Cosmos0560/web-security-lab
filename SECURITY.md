# Security policy

Educational lab, never use against real systems.

## Reporting a vulnerability

Use GitHub private vulnerability reporting: open the repository's **Security** tab and choose
**Report a vulnerability**. It works once the repository is public and private vulnerability
reporting is enabled in its settings. Please do not open a public issue for a security problem.

## What counts

The toy app is vulnerable on purpose: the SQL injection, XSS, missing throttle, missing owner check,
path traversal and command injection in its `vulnerable.py` files are the subject of the lab, not
reports.

Worth reporting:

- anything that lets the toy app, a test or a command of this package execute a real process, read
  or write a real file it was not given, or use the network;
- a crafted log file that makes `webseclab detect` do more than print its findings, such as sending
  control characters to the terminal;
- a real secret, personal data or a real third-party address in the repository.

A way to evade a detector is welcome as an ordinary issue: detectors have documented blind spots,
listed under "What it can't do" in each class writeup.

## Supported versions

Version 1.0.x. There is no schedule for fixes.

# Class README template

Every `labs/CLASS/README.md` (PLAN.md section 2.3) has a level-1 title and exactly these level-2
sections, in this order. `scripts/repo_check.py` checks the order (check `class-readme`) and the
folder contents (check `class-structure`). The reference class is [SQL injection](../labs/sqli/README.md).

## Overview and OWASP mapping

(a) A short explanation of the bug in the toy app, and a table with the OWASP Top 10 2021 category
(`A03:2021` style), the CWE (`CWE-89` style), the rule ids and the endpoint.

## Log samples

(b) Excerpts of the generated `logs/attack.*` and `logs/benign.*` files, access log and app log.

## Detection

(c) The Python detector, the Sigma rule, an example alert from `alert.example.json`, and one
paragraph that starts with "Python detector vs Sigma rule:" and states what each one covers.

## Vulnerable and fixed code

(d) The core of the generated `fix.diff`, and why the fix works.

## Tests

(e) What the tests prove: the payload works against VULNERABLE and fails against FIXED; benign
traffic works on both; the detector flags every attack line and no benign line or hard negative.

## MITRE ATT&CK mapping

(f) Technique ids (`T1190` style) with a one-line reason each.

## What it can't do

(g) Bypasses, evasion, heuristic limits and blind spots, stated plainly.

## SOC triage checklist

(h) A short numbered checklist for the analyst who receives the alert.

Required files next to the README: `fix.diff`, `alert.example.json`, `logs/attack.access.log`,
`logs/attack.app.jsonl`, `logs/benign.access.log`, `logs/benign.app.jsonl`,
`logs/evasion.access.log`, `logs/evasion.app.jsonl`, and at least one `sigma/*.yml` rule.

The evasion logs hold one sample per item of "What it can't do" that the toy app can express.
`tests/test_evasion.py` pins, per sample, the item it demonstrates and the rules that flag it.

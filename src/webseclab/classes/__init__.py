"""Vulnerability classes. Each subpackage has `vulnerable.py`, `fixed.py`, `detector.py` and
`scenarios.py`; its `__init__.py` holds the ClassInfo and the helpers both variants share, so the
generated `fix.diff` shows only the fix (PLAN.md section 2.2, D28)."""

from __future__ import annotations

from dataclasses import dataclass

from webseclab.detect.model import Severity


@dataclass(frozen=True, slots=True)
class ClassInfo:
    class_id: str
    title: str
    owasp: str  # OWASP Top 10 2021 id and name, for example "A03:2021 Injection"
    cwe: str  # for example "CWE-89"
    attack_ids: tuple[str, ...]
    rule_ids: tuple[str, ...]
    severity: Severity

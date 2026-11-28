"""WEBLAB-SQLI-001: SQL injection indicators in the decoded query string.

Each indicator needs SQL *structure*, not just SQL words: a quote that closes a string and is
followed by a boolean tautology, a comment, a second statement or a numbered `ORDER BY`, or
`UNION [ALL] SELECT`. So `O'Brien` (a quote followed by letters), `select a plan`, `drop shipping`
(no quote, no `;`), `union station` (no SELECT) and `order by mail` (no quote) stay quiet. A lone
quote is not flagged: it looks exactly like `O'Brien` (see the README, "What it can't do").
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from webseclab.classes.sqli import INFO
from webseclab.detect.base import AppIndex, NumberedAccess, NumberedApp, truncate_evidence
from webseclab.detect.decode import decode_query
from webseclab.detect.model import Alert, DetectorInfo

SIGMA_RULE_ID = "12de50b6-ea3b-4001-8f23-f972500a833e"

# The last operand may lack its closing quote: the vulnerable query supplies it (`'a'='a`).
_OPERAND = r"(?:'[^']{0,40}'?|[0-9]{1,10}|[a-z_][a-z0-9_]{0,40})"
_COMPARISON = r"(?:=|<>|!=|<=|>=|<|>|\blike\b)"
INDICATORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "tautology",
        re.compile(
            rf"'\s*(?:or|and|\|\|)\s*(?<=\s|\|)"
            rf"(?:{_OPERAND}\s*{_COMPARISON}\s*{_OPERAND}|true\b|not\b)",
        ),
    ),
    ("union select", re.compile(r"\bunion(?:\s+(?:all|distinct))?\s+select\b")),
    # Column-count enumeration: `' ORDER BY 5`. The number keeps `order by mail` quiet.
    ("order by probe", re.compile(r"'\s*\)?\s*order\s+by\s+[0-9]{1,3}\b")),
    ("quote then comment", re.compile(r"'\s*(?:--|#|/\*)")),
    (
        "stacked statement",
        re.compile(
            r"'\s*\)?\s*;\s*(?:drop|delete|insert|update|alter|create|attach|pragma|select)\b"
        ),
    ),
)


def find_indicator(decoded: str) -> tuple[str, str] | None:
    """(indicator name, matched text) for the first indicator found, or None."""
    lowered = decoded.lower()
    for name, pattern in INDICATORS:
        match = pattern.search(lowered)
        if match is not None:
            return name, decoded[match.start() : match.end()]
    return None


class SqliDetector:
    info = DetectorInfo(
        rule_id="WEBLAB-SQLI-001",
        class_id=INFO.class_id,
        title="SQL injection indicator in the query string",
        severity=INFO.severity,
        attack_ids=INFO.attack_ids,
        sigma_rule_ids=(SIGMA_RULE_ID,),
    )

    def detect(
        self,
        access: Sequence[NumberedAccess],
        app: Sequence[NumberedApp],
        *,
        source_file: str,
    ) -> list[Alert]:
        index = AppIndex(app)
        alerts: list[Alert] = []
        for line, record in access:
            paired = index.pair(record)
            found = find_indicator(decode_query(record.target))
            if found is None:
                continue
            name, evidence = found
            app_record = paired[1] if paired is not None else None
            alerts.append(
                Alert(
                    rule_id=self.info.rule_id,
                    rule_name=self.info.title,
                    class_id=self.info.class_id,
                    severity=self.info.severity,
                    timestamp=record.timestamp,
                    src_ip=record.client_ip,
                    user=app_record.user if app_record is not None else None,
                    session_id=app_record.session_id if app_record is not None else None,
                    method=record.method,
                    target=record.target,
                    user_agent=record.user_agent,
                    http_status=record.status,
                    source_file=source_file,
                    access_lines=(line,),
                    app_lines=(paired[0],) if paired is not None else (),
                    evidence=truncate_evidence(evidence),
                    message=f"SQL injection indicator ({name}) in the query string",
                )
            )
        return alerts

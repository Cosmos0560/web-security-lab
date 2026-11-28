"""The internal Alert model (PLAN.md section 2.6) and detector metadata (section 2.5)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any

EVIDENCE_LIMIT = 200


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class DetectorInfo:
    rule_id: str
    class_id: str
    title: str
    severity: Severity
    attack_ids: tuple[str, ...]
    sigma_rule_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Alert:
    rule_id: str
    rule_name: str
    class_id: str
    severity: Severity
    timestamp: datetime
    src_ip: str
    user: str | None
    session_id: str | None
    method: str
    target: str
    user_agent: str | None
    http_status: int
    source_file: str
    access_lines: tuple[int, ...]
    app_lines: tuple[int, ...]
    evidence: str
    message: str

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise ValueError("alert timestamps are timezone-aware UTC")
        if len(self.evidence) > EVIDENCE_LIMIT:
            raise ValueError(f"evidence is at most {EVIDENCE_LIMIT} characters")

    def to_dict(self) -> dict[str, Any]:
        """Plain JSON types, keys in model order."""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "class_id": self.class_id,
            "severity": self.severity.value,
            "timestamp": self.timestamp.isoformat(),
            "src_ip": self.src_ip,
            "user": self.user,
            "session_id": self.session_id,
            "method": self.method,
            "target": self.target,
            "user_agent": self.user_agent,
            "http_status": self.http_status,
            "source_file": self.source_file,
            "access_lines": list(self.access_lines),
            "app_lines": list(self.app_lines),
            "evidence": self.evidence,
            "message": self.message,
        }


def alerts_json(alerts: Sequence[Alert], group_ids: Sequence[str] | None = None) -> str:
    """A JSON array of alerts, two-space indented, ASCII only, ending with LF. With `group_ids`
    (one per alert) each object starts with its `group_id`."""
    objects = [alert.to_dict() for alert in alerts]
    if group_ids is not None:
        objects = [{"group_id": g, **o} for g, o in zip(group_ids, objects, strict=True)]
    return json.dumps(objects, indent=2, ensure_ascii=True) + "\n"


def alert_json(alert: Alert) -> str:
    """One alert as a JSON object (used for `labs/<class>/alert.example.json`)."""
    return json.dumps(alert.to_dict(), indent=2, ensure_ascii=True) + "\n"

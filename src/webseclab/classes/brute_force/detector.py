"""WEBLAB-AUTH-001: ten or more failed logins from one client address within two minutes.

A failed login is a 401 answer to `POST /login` in the access log, which is what the Sigma rule
counts too; the fixed app answers throttled attempts the same way, so they keep counting. The app
log adds the attempted user names, which is how guessing one account and spraying many differ.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from urllib.parse import unquote

from webseclab.classes.brute_force import INFO
from webseclab.detect.base import AppIndex, NumberedAccess, NumberedApp, truncate_evidence
from webseclab.detect.decode import split_target
from webseclab.detect.model import Alert, DetectorInfo
from webseclab.detect.window import bursts
from webseclab.logs.formats import AccessRecord, Event

SIGMA_BASE_ID = "1f6c9a52-3b84-4d17-9e65-2a8c4f0b7d31"
SIGMA_RULE_ID = "8d2e5b17-6a49-4c03-b1f8-95d7e3a2c640"
THRESHOLD = 10
SPAN = timedelta(minutes=2)
_LOGIN_EVENTS = frozenset({Event.AUTH_LOGIN_FAILED, Event.AUTH_THROTTLED})

Attempt = tuple[int, AccessRecord, NumberedApp | None]


def is_failed_login(record: AccessRecord) -> bool:
    # The server decodes the path once before routing, so `/%6cogin` is a login too.
    path = unquote(split_target(record.target)[0])
    return record.method == "POST" and record.status == 401 and path == "/login"


class BruteForceDetector:
    info = DetectorInfo(
        rule_id="WEBLAB-AUTH-001",
        class_id=INFO.class_id,
        title="Repeated failed logins from one address",
        severity=INFO.severity,
        attack_ids=INFO.attack_ids,
        sigma_rule_ids=(SIGMA_RULE_ID, SIGMA_BASE_ID),
    )

    def detect(
        self,
        access: Sequence[NumberedAccess],
        app: Sequence[NumberedApp],
        *,
        source_file: str,
    ) -> list[Alert]:
        index = AppIndex(app)
        by_address: dict[str, list[Attempt]] = {}
        for line, record in access:
            paired = index.pair(record)
            if is_failed_login(record):
                by_address.setdefault(record.client_ip, []).append((line, record, paired))
        alerts: list[Alert] = []
        for attempts in by_address.values():
            attempts.sort(key=lambda attempt: (attempt[1].timestamp, attempt[0]))
            times = [record.timestamp for _, record, _ in attempts]
            lines = [line for line, _, _ in attempts]
            for burst in bursts(times, lines, span=SPAN, threshold=THRESHOLD):
                alerts.append(self._alert([attempts[i] for i in burst], source_file))
        return alerts

    def _alert(self, attempts: list[Attempt], source_file: str) -> Alert:
        first, last = attempts[0][1], attempts[-1][1]
        seconds = int((last.timestamp - first.timestamp).total_seconds())
        app_lines = [paired for _, _, paired in attempts if paired is not None]
        names = list(
            dict.fromkeys(
                str(record.detail["username"])
                for _, record in app_lines
                if record.event in _LOGIN_EVENTS
            )
        )
        listed = ", ".join(names) if names else "unknown without the app log"
        return Alert(
            rule_id=self.info.rule_id,
            rule_name=self.info.title,
            class_id=self.info.class_id,
            severity=self.info.severity,
            timestamp=first.timestamp,
            src_ip=first.client_ip,
            # One targeted account is worth naming; a spray has no single user.
            user=names[0] if len(names) == 1 else None,
            session_id=None,
            method=first.method,
            target=first.target,
            user_agent=first.user_agent,
            http_status=first.status,
            source_file=source_file,
            access_lines=tuple(line for line, _, _ in attempts),
            app_lines=tuple(line for line, _ in app_lines),
            evidence=truncate_evidence(
                f"{len(attempts)} failed logins over {seconds} s; user names: {listed}"
            ),
            message=f"{len(attempts)} failed logins from {first.client_ip} over {seconds} s",
        )

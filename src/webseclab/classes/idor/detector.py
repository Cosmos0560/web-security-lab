"""WEBLAB-IDOR-001 (a user was served someone else's invoice, from the app log) and
WEBLAB-IDOR-002 (invoice id enumeration, from the access log).

IDOR-001 needs no threshold: the app log names the session's user and the invoice's owner, and one
mismatch is a broken access control that already happened. A fixed app logs `access.denied`
instead, so it stays quiet.

IDOR-002 counts distinct invoice ids requested within five minutes, whatever the answer was. The
requests come from the access log; with the app log they are grouped per session, without it (or for
anonymous requests) per client address, which is all the access log has.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import timedelta
from urllib.parse import unquote

from webseclab.classes.idor import INFO
from webseclab.detect.base import (
    AccessIndex,
    AppIndex,
    NumberedAccess,
    NumberedApp,
    truncate_evidence,
)
from webseclab.detect.decode import split_target
from webseclab.detect.model import Alert, DetectorInfo
from webseclab.detect.window import bursts
from webseclab.lab.seed import ADMIN_USERNAMES
from webseclab.logs.formats import AccessRecord, Event

SIGMA_BASE_ID = "5a0d7c93-1e28-4f6b-8c44-b7f2a9e15d08"
SIGMA_RULE_ID = "c47b0e86-92d5-4a1f-a3b9-0e6d8f215c7a"
THRESHOLD = 20
SPAN = timedelta(minutes=5)
_INVOICE_PATH = re.compile(r"/api/invoices/([0-9]{1,9})")

Asked = tuple[int, AccessRecord, NumberedApp | None, int]  # line, record, app line, invoice id


def requested_invoice(record: AccessRecord) -> int | None:
    """The invoice id a `GET` asked for, or None. The path is decoded once, as the server does."""
    if record.method != "GET":
        return None
    match = _INVOICE_PATH.fullmatch(unquote(split_target(record.target)[0]))
    return None if match is None else int(match.group(1))


class IdorOwnerDetector:
    info = DetectorInfo(
        rule_id="WEBLAB-IDOR-001",
        class_id=INFO.class_id,
        title="Invoice served to a user who does not own it",
        severity=INFO.severity,
        attack_ids=INFO.attack_ids,
        sigma_rule_ids=(),  # app-log only: a webserver rule cannot know who owns an invoice (D7)
    )

    def detect(
        self,
        access: Sequence[NumberedAccess],
        app: Sequence[NumberedApp],
        *,
        source_file: str,
    ) -> list[Alert]:
        index = AccessIndex(access)
        alerts: list[Alert] = []
        for line, record in app:
            paired = index.pair(record)
            if record.event is not Event.INVOICE_READ or record.user is None:
                continue
            owner = str(record.detail["owner"])
            if owner == record.user or record.user in ADMIN_USERNAMES:
                continue
            invoice_id = record.detail["invoice_id"]
            alerts.append(
                Alert(
                    rule_id=self.info.rule_id,
                    rule_name=self.info.title,
                    class_id=self.info.class_id,
                    severity=self.info.severity,
                    timestamp=record.ts,
                    src_ip=record.client_ip,
                    user=record.user,
                    session_id=record.session_id,
                    method=record.method,
                    target=record.target,
                    user_agent=paired[1].user_agent if paired is not None else None,
                    http_status=record.status,
                    source_file=source_file,
                    access_lines=(paired[0],) if paired is not None else (),
                    app_lines=(line,),
                    evidence=truncate_evidence(f"invoice {invoice_id} belongs to {owner}"),
                    message=f"User {record.user} was served invoice {invoice_id} of {owner}",
                )
            )
        return alerts


class IdorEnumerationDetector:
    info = DetectorInfo(
        rule_id="WEBLAB-IDOR-002",
        class_id=INFO.class_id,
        title="Many different invoice ids requested in a short time",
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
        groups: dict[tuple[str, str], list[Asked]] = {}
        for line, record in access:
            paired = index.pair(record)
            invoice_id = requested_invoice(record)
            if invoice_id is None:
                continue
            session_id = paired[1].session_id if paired is not None else None
            group = ("session", session_id) if session_id else ("address", record.client_ip)
            groups.setdefault(group, []).append((line, record, paired, invoice_id))
        alerts: list[Alert] = []
        for (kind, name), requests in groups.items():
            requests.sort(key=lambda item: (item[1].timestamp, item[0]))
            times = [record.timestamp for _, record, _, _ in requests]
            ids = [invoice_id for _, _, _, invoice_id in requests]
            for burst in bursts(times, ids, span=SPAN, threshold=THRESHOLD):
                chosen = [requests[i] for i in burst]
                alerts.append(self._alert(chosen, f"{kind} {name}", source_file))
        return alerts

    def _alert(self, requests: list[Asked], group: str, source_file: str) -> Alert:
        first, last = requests[0][1], requests[-1][1]
        paired = requests[0][2]
        seconds = int((last.timestamp - first.timestamp).total_seconds())
        ids = {invoice_id for _, _, _, invoice_id in requests}
        return Alert(
            rule_id=self.info.rule_id,
            rule_name=self.info.title,
            class_id=self.info.class_id,
            severity=self.info.severity,
            timestamp=first.timestamp,
            src_ip=first.client_ip,
            user=paired[1].user if paired is not None else None,
            session_id=paired[1].session_id if paired is not None else None,
            method=first.method,
            target=first.target,
            user_agent=first.user_agent,
            http_status=first.status,
            source_file=source_file,
            access_lines=tuple(line for line, _, _, _ in requests),
            app_lines=tuple(item[0] for _, _, item, _ in requests if item is not None),
            evidence=truncate_evidence(
                f"{len(ids)} distinct invoice ids between {min(ids)} and {max(ids)} "
                f"over {seconds} s ({group})"
            ),
            message=f"{len(ids)} different invoices requested over {seconds} s by one {group}",
        )

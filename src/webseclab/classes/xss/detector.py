"""WEBLAB-XSS-001 (reflected, from the access log) and WEBLAB-XSS-002 (stored, from the app log).

Each indicator needs markup or script *structure*: a dangerous element, an event handler inside a
tag or after a closing quote, or a `javascript:` / `data:text/html` URL. So `<3`, `x < y > z` (a
`<` followed by a space is not a tag), `Tom & Jerry`, `javascript tutorial` (no URL) and
`online=yes` (not an event name) stay quiet.

Stored XSS arrives in a POST body, which the access log does not carry: WEBLAB-XSS-002 reads the
`body_prefix` of `comment.created` events and cannot work without the app log.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from webseclab.classes.xss import INFO
from webseclab.detect.base import (
    AccessIndex,
    AppIndex,
    NumberedAccess,
    NumberedApp,
    truncate_evidence,
)
from webseclab.detect.decode import decode_html, decode_query
from webseclab.detect.model import Alert, DetectorInfo, Severity
from webseclab.logs.formats import Event

SIGMA_RULE_ID = "7c0b1f4e-2a53-4c8f-9d1e-6b3a8f05c2d4"

_EVENTS = (
    "(?:abort|animationend|animationstart|begin|blur|change|click|contextmenu|dblclick|error|"
    "focus|focusin|input|keydown|keypress|keyup|load|mousedown|mouseenter|mousemove|mouseout|"
    "mouseover|mouseup|pointerdown|pointerenter|pointerover|start|submit|toggle|wheel)"
)
INDICATORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "dangerous element",
        re.compile(r"<(?:script|iframe|object|embed|svg|math|base|meta)(?=[\s/>]|$)"),
    ),
    (
        "event handler in a tag",
        re.compile(rf"<[a-z][a-z0-9-]{{0,30}}[\s/][^<>]{{0,300}}?(?<=[\s/\"'])on{_EVENTS}\s*="),
    ),
    (
        "attribute breakout",
        re.compile(rf"[\"'][\s/]*(?:[a-z-]{{1,30}}[\s/]+){{0,3}}on{_EVENTS}\s*="),
    ),
)
# A URL scheme counts where a URL can be: at the start of a value or after an attribute's `=`.
SCRIPT_URL = re.compile(r"(?:^|=)\s*[\"']?\s*(?:javascript:(?=\S)|data:text/html)")
# Browsers ignore these inside a URL scheme (`java<TAB>script:`).
_URL_NOISE = str.maketrans("", "", "\t\r\n\x00")


def find_indicator(decoded: str) -> tuple[str, str] | None:
    """(indicator name, matched text) for the first indicator found, or None."""
    lowered = decoded.lower()
    for name, pattern in INDICATORS:
        match = pattern.search(lowered)
        if match is not None:
            return name, decoded[match.start() : match.end()]
    match = SCRIPT_URL.search(lowered.translate(_URL_NOISE))
    if match is not None:
        return "script URL", match.group()
    return None


class XssReflectedDetector:
    info = DetectorInfo(
        rule_id="WEBLAB-XSS-001",
        class_id=INFO.class_id,
        title="Reflected XSS indicator in the query string",
        severity=Severity.MEDIUM,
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
            found = find_indicator(decode_html(decode_query(record.target)))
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
                    message=f"Reflected XSS indicator ({name}) in the query string",
                )
            )
        return alerts


class XssStoredDetector:
    info = DetectorInfo(
        rule_id="WEBLAB-XSS-002",
        class_id=INFO.class_id,
        title="Stored XSS indicator in a new comment",
        severity=Severity.HIGH,
        attack_ids=INFO.attack_ids,
        sigma_rule_ids=(),  # app-log only: no webserver Sigma rule can see a POST body (D7)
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
            if record.event is not Event.COMMENT_CREATED:
                continue
            found = find_indicator(decode_html(str(record.detail["body_prefix"])))
            if found is None:
                continue
            name, evidence = found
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
                    evidence=truncate_evidence(evidence),
                    message=(
                        f"Stored XSS indicator ({name}) in comment {record.detail['comment_id']}"
                    ),
                )
            )
        return alerts

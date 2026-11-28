"""Command injection (CWE-78): `GET /ping?host=` over the fake shell (D12). Shared by both
variants. Nothing is ever executed."""

from __future__ import annotations

import html

from webseclab.classes import ClassInfo
from webseclab.detect.model import Severity
from webseclab.lab.state import AppState
from webseclab.logs.formats import Event, Level
from webseclab.wsgi.http import Response, html_page

INFO = ClassInfo(
    class_id="cmdi",
    title="Command injection",
    owasp="A03:2021 Injection",
    cwe="CWE-78",
    attack_ids=("T1190", "T1059.004"),
    rule_ids=("WEBLAB-CMDI-001",),
    severity=Severity.CRITICAL,
)

PING = ("ping", "-c", "1")


def report(state: AppState, host: str, output: str) -> Response:
    """Answer with the command's output and log what was asked for."""
    state.log.event(Event.PING_REQUESTED, host=host)
    return html_page("Ping", f"<pre>{html.escape(output)}</pre>")


def refuse(state: AppState, reason: str) -> Response:
    state.log.event(Event.INPUT_REJECTED, Level.WARNING, param="host", reason=reason)
    return html_page("Ping", "<p>Give one host name or IP address.</p>", status=400)

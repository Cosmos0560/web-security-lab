"""Path traversal (CWE-22): `GET /download?file=` over the virtual filesystem (D13). Shared by
both variants."""

from __future__ import annotations

from webseclab.classes import ClassInfo
from webseclab.detect.model import Severity
from webseclab.lab.state import AppState
from webseclab.lab.vfs import VfsNotFoundError
from webseclab.logs.formats import Event, Level
from webseclab.wsgi.http import Response, html_page

INFO = ClassInfo(
    class_id="path_traversal",
    title="Path traversal",
    owasp="A01:2021 Broken Access Control",
    cwe="CWE-22",
    attack_ids=("T1190", "T1083"),
    rule_ids=("WEBLAB-PATH-001",),
    severity=Severity.HIGH,
)

FILE_TYPE = "text/plain; charset=utf-8"


def send_file(state: AppState, requested: str, path: str) -> Response:
    """Answer with the file at `path`. The app log keeps what was asked for and where it really
    led, which is what an analyst needs to see whether a traversal worked."""
    try:
        resolved = state.vfs.resolve(path)
        data = state.vfs.read(path)
    except VfsNotFoundError:
        state.log.event(Event.FILE_NOT_FOUND, Level.WARNING, requested=requested)
        return html_page("Download", "<p>No such file.</p>", status=404)
    state.log.event(Event.FILE_SERVED, requested=requested, resolved=resolved, bytes=len(data))
    return Response(200, data, content_type=FILE_TYPE)


def refuse(state: AppState, requested: str, reason: str) -> Response:
    state.log.event(Event.FILE_REJECTED, Level.WARNING, requested=requested, reason=reason)
    return html_page("Download", "<p>That file name is not allowed.</p>", status=400)

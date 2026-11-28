"""SQL injection: `GET /search?q=` over the catalog (CWE-89). Shared by both variants."""

from __future__ import annotations

import html
from collections.abc import Sequence

from webseclab.classes import ClassInfo
from webseclab.detect.model import Severity
from webseclab.lab.state import AppState
from webseclab.logs.formats import Event, Level
from webseclab.wsgi.http import Response, html_page

INFO = ClassInfo(
    class_id="sqli",
    title="SQL injection",
    owasp="A03:2021 Injection",
    cwe="CWE-89",
    attack_ids=("T1190",),
    rule_ids=("WEBLAB-SQLI-001",),
    severity=Severity.HIGH,
)

Row = Sequence[object]


def format_price(value: object) -> str:
    """Cents as `12.50`. Other values (what a UNION can put in the column) as plain text."""
    if isinstance(value, int) and not isinstance(value, bool):
        return f"{value // 100}.{value % 100:02d}"
    return str(value)


def results_page(state: AppState, query: str, rows: list[Row]) -> Response:
    state.log.event(Event.SEARCH_EXECUTED, query=query, results=len(rows))
    items = "\n".join(
        f"<li>{html.escape(str(row[0]))} - {html.escape(format_price(row[1]))}</li>" for row in rows
    )
    summary = f"<p>{len(rows)} result(s) for &quot;{html.escape(query)}&quot;</p>"
    return html_page("Search", f"{summary}\n<ul>\n{items}\n</ul>")


def error_page(state: AppState, error: Exception) -> Response:
    # The error class is logged; the message (which may echo SQL) is not shown to the client.
    state.log.event(Event.DB_ERROR, Level.ERROR, error_class=type(error).__name__)
    return html_page("Search", "<p>Search failed.</p>", status=500)

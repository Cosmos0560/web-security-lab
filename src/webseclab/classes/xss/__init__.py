"""Cross-site scripting (CWE-79): reflected `GET /greet?name=`, stored `POST /comments` and
`GET /comments`. Shared by both variants.

The page builders take text that is already safe to place in HTML: the variants differ only in
whether they escape it first, and in the headers they add.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

from webseclab.classes import ClassInfo
from webseclab.detect.model import Severity
from webseclab.lab.state import AppState
from webseclab.logs.formats import BODY_PREFIX_LIMIT, Event, Level
from webseclab.wsgi.http import Response, html_page

INFO = ClassInfo(
    class_id="xss",
    title="Cross-site scripting",
    owasp="A03:2021 Injection",
    cwe="CWE-79",
    attack_ids=("T1189", "T1059.007"),
    rule_ids=("WEBLAB-XSS-001", "WEBLAB-XSS-002"),
    severity=Severity.HIGH,
)

Headers = tuple[tuple[str, str], ...]


def greet_page(state: AppState, name_html: str, headers: Headers = ()) -> Response:
    """The name appears twice: as element content and inside a quoted attribute."""
    state.log.event(Event.PAGE_RENDERED, page="greet")
    body = (
        f"<p>Hello, {name_html}!</p>\n"
        f'<form action="/greet"><input name="name" value="{name_html}"></form>'
    )
    return replace(html_page("Greeting", body), extra_headers=headers)


def comments_page(bodies_html: Sequence[str], headers: Headers = (), status: int = 200) -> Response:
    items = "\n".join(f"<li>{body}</li>" for body in bodies_html)
    page = html_page(
        "Comments",
        f'<ul>\n{items}\n</ul>\n<form action="/comments" method="post">'
        '<textarea name="body"></textarea></form>',
        status=status,
    )
    return replace(page, extra_headers=headers)


def listed(state: AppState) -> None:
    state.log.event(Event.PAGE_RENDERED, page="comments")


def store_comment(state: AppState, body: str) -> None:
    """Keep the comment as sent. The app log gets its first 200 characters: a POST body is not in
    the access log, so this is the only place stored XSS can be seen."""
    comment = state.add_comment(body)
    state.log.event(
        Event.COMMENT_CREATED,
        comment_id=comment.comment_id,
        length=len(body),
        body_prefix=body[:BODY_PREFIX_LIMIT],
    )


def empty_comment(state: AppState) -> Response:
    state.log.event(Event.INPUT_REJECTED, Level.WARNING, param="body", reason="empty")
    return html_page("Comments", "<p>A comment cannot be empty.</p>", status=400)

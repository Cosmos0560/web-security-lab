"""Brute force (CWE-307): `POST /login`. Shared by both variants."""

from __future__ import annotations

from webseclab.classes import ClassInfo
from webseclab.detect.model import Severity
from webseclab.lab.sessions import SESSION_COOKIE
from webseclab.lab.state import AppState
from webseclab.logs.formats import Event, Level
from webseclab.wsgi.http import Request, Response, html_page

INFO = ClassInfo(
    class_id="brute_force",
    title="Brute force",
    owasp="A07:2021 Identification and Authentication Failures",
    cwe="CWE-307",
    attack_ids=("T1110.001", "T1110.003"),
    rule_ids=("WEBLAB-AUTH-001", "WEBLAB-AUTH-002"),
    severity=Severity.MEDIUM,
)

# Long enough for any real user name; a longer one is refused before it reaches a log.
MAX_USERNAME = 64


def credentials(state: AppState, request: Request) -> tuple[str, str] | Response:
    """The posted (username, password), or the 400 answer when they are unusable."""
    username, password = request.form("username"), request.form("password")
    for name, value in (("username", username), ("password", password)):
        if not value:
            return _rejected(state, name, "missing")
    if len(username) > MAX_USERNAME:
        return _rejected(state, "username", "too_long")
    return username, password


def _rejected(state: AppState, param: str, reason: str) -> Response:
    state.log.event(Event.INPUT_REJECTED, Level.WARNING, param=param, reason=reason)
    return html_page("Sign in", "<p>User name and password are required.</p>", status=400)


def refused(message: str) -> Response:
    """The 401 answer to a login that did not succeed. `message` must already be safe HTML."""
    return html_page("Sign in", f"<p>{message}</p>", status=401)


def log_failure(state: AppState, username: str, reason: str) -> None:
    state.log.event(Event.AUTH_LOGIN_FAILED, Level.WARNING, username=username, reason=reason)


def signed_in(state: AppState, username: str) -> Response:
    """Start a session for a user who proved the password, and log who it is."""
    token, session = state.sessions.create(username)
    state.request.session = session
    state.log.event(Event.AUTH_LOGIN_SUCCEEDED, username=username)
    page = html_page("Sign in", "<p>Signed in.</p>")
    cookie = f"{SESSION_COOKIE}={token}; HttpOnly; Secure; SameSite=Strict; Path=/"
    return Response(page.status, page.body, extra_headers=(("Set-Cookie", cookie),))

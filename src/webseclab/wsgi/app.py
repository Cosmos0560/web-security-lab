"""`make_app(variant, *, clock, sink)` (PLAN.md section 2.2): the toy app as a WSGI callable.

Every class registers either its vulnerable or its fixed routes. The app owns a fresh AppState, so
two apps never share anything. Each request gets exactly one access-log line (the middleware) and
exactly one app-log line (the dispatcher, from the single event its handler logged).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import TYPE_CHECKING

from webseclab.lab.sessions import SESSION_COOKIE
from webseclab.lab.state import PBKDF2_ITERATIONS, AppState
from webseclab.logs.formats import (
    AccessRecord,
    AppRecord,
    Event,
    Level,
    write_access_log,
    write_app_log,
)
from webseclab.wsgi.accesslog import TIMESTAMP_KEY, AccessLogMiddleware, Clock
from webseclab.wsgi.http import Request, Response, html_page
from webseclab.wsgi.router import PathParams, Route, Router

if TYPE_CHECKING:
    from wsgiref.types import StartResponse, WSGIEnvironment

# D18: the synthetic logs start here.
DEFAULT_START = datetime(2026, 11, 1, 9, 0, 0, tzinfo=UTC)
DEFAULT_STEP = timedelta(seconds=5)


class Variant(StrEnum):
    VULNERABLE = "vulnerable"
    FIXED = "fixed"


class SteppingClock:
    """Deterministic clock: `start`, then `start + step`, and so on, one reading per call."""

    def __init__(self, start: datetime = DEFAULT_START, step: timedelta = DEFAULT_STEP) -> None:
        if start.tzinfo is None or start.microsecond:
            raise ValueError("start must be timezone-aware and whole seconds")
        if step.total_seconds() < 1 or step.microseconds:
            raise ValueError("step must be whole seconds, at least one")
        self._next = start
        self._step = step

    def now(self) -> datetime:
        moment = self._next
        self._next = moment + self._step
        return moment

    def advance(self, seconds: int) -> None:
        """Let `seconds` pass before the next reading (time moves only forward)."""
        if seconds < 0:
            raise ValueError("a clock does not go back")
        self._next += timedelta(seconds=seconds)


@dataclass(slots=True)
class LogSink:
    """The in-memory access log and app log of one app, line i of each belonging together."""

    access: list[AccessRecord] = field(default_factory=list)
    app: list[AppRecord] = field(default_factory=list)

    def add_access(self, record: AccessRecord) -> None:
        self.access.append(record)

    def access_text(self) -> str:
        return write_access_log(self.access)

    def app_text(self) -> str:
        return write_app_log(self.app)


def index_routes(state: AppState) -> list[Route]:
    """The routes every app has, whatever the variant."""

    def index(request: Request, params: PathParams) -> Response:
        state.log.event(Event.PAGE_RENDERED, page="index")
        return html_page("webseclab", '<p><a href="/search?q=lamp">Search the catalog</a></p>')

    return [Route("GET", "/", index)]


class ToyApp:
    """The WSGI callable returned by `make_app`. Exposes `.state`, `.sink` and `.variant`."""

    def __init__(
        self,
        variant: Variant,
        *,
        clock: Clock,
        sink: LogSink,
        password_iterations: int = PBKDF2_ITERATIONS,
    ) -> None:
        # Imported here: the class modules import the WSGI helpers, not the other way round.
        from webseclab.classes.catalog import CLASSES

        self.variant = variant
        self.state = AppState(password_iterations)
        self.sink = sink
        self.router = Router(index_routes(self.state))
        for entry in CLASSES:
            factory = entry.routes_factory(vulnerable=variant is Variant.VULNERABLE)
            for route in factory(self.state):
                self.router.add(route)
        self._wsgi = AccessLogMiddleware(self._dispatch, clock, sink)

    def __call__(self, environ: WSGIEnvironment, start_response: StartResponse) -> Iterable[bytes]:
        return self._wsgi(environ, start_response)

    def close(self) -> None:
        self.state.close()

    def _dispatch(self, environ: WSGIEnvironment, start_response: StartResponse) -> list[bytes]:
        request = Request.from_environ(environ)
        request_id = self.state.next_request_id()
        log = self.state.log
        log.begin()
        cookie = request.cookie(SESSION_COOKIE)
        self.state.begin_request(environ[TIMESTAMP_KEY], self.state.sessions.get(cookie))
        try:
            response = self._respond(request)
            pending = log.finish()
        except BaseException:
            log.abort()
            raise
        # Read after the handler: a successful login belongs to the session it just created.
        session = self.state.request.session
        self.sink.app.append(
            AppRecord(
                ts=environ[TIMESTAMP_KEY],
                level=pending.level,
                event=pending.event,
                request_id=request_id,
                client_ip=request.client_ip,
                method=request.method,
                target=request.raw_target,
                status=response.status,
                user=session.username if session is not None else None,
                session_id=session.session_id if session is not None else None,
                detail=pending.detail,
            )
        )
        start_response(response.status_line, response.headers())
        return [response.body]

    def _respond(self, request: Request) -> Response:
        match = self.router.match(request.method, request.path)
        if match.route is not None and match.params is not None:
            return match.route.handler(request, match.params)
        if match.status == 405:
            self.state.log.event(Event.HTTP_METHOD_NOT_ALLOWED, Level.WARNING)
            page = html_page("Method not allowed", "<p>Method not allowed.</p>", status=405)
            return Response(
                page.status, page.body, extra_headers=(("Allow", ", ".join(match.allowed)),)
            )
        self.state.log.event(Event.HTTP_NOT_FOUND, Level.WARNING)
        return html_page("Not found", "<p>No such page.</p>", status=404)


def make_app(
    variant: Variant,
    *,
    clock: Clock | None = None,
    sink: LogSink | None = None,
    password_iterations: int = PBKDF2_ITERATIONS,
) -> ToyApp:
    """A fresh toy app. Without a clock, the D18 stepping clock; without a sink, a new one."""
    return ToyApp(
        variant,
        clock=clock if clock is not None else SteppingClock(),
        sink=sink if sink is not None else LogSink(),
        password_iterations=password_iterations,
    )

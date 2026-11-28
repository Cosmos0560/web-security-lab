"""Access-log middleware: one access-log line per response (PLAN.md section 2.2, D17)."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime
from typing import TYPE_CHECKING, Any, Protocol

from webseclab.logs.formats import AccessRecord

if TYPE_CHECKING:
    from wsgiref.types import StartResponse, WSGIApplication, WSGIEnvironment

TIMESTAMP_KEY = "webseclab.timestamp"


class Clock(Protocol):
    def now(self) -> datetime: ...


class AccessSink(Protocol):
    def add_access(self, record: AccessRecord) -> None: ...


def _header(environ: WSGIEnvironment, key: str) -> str | None:
    value = environ.get(key)
    return None if value in (None, "") else str(value)


class AccessLogMiddleware:
    """Takes one clock reading per request (stored in the environ for the app log), lets the inner
    app answer, then writes the access-log record with the final status and body size."""

    def __init__(self, inner: WSGIApplication, clock: Clock, sink: AccessSink) -> None:
        self.inner = inner
        self.clock = clock
        self.sink = sink

    def __call__(self, environ: WSGIEnvironment, start_response: StartResponse) -> Iterable[bytes]:
        environ[TIMESTAMP_KEY] = self.clock.now()
        status: list[int] = []

        def capture(status_line: str, headers: Any, exc_info: Any = None) -> Callable[[bytes], Any]:
            status.append(int(status_line.split(" ", 1)[0]))
            return start_response(status_line, headers, exc_info)

        result = self.inner(environ, capture)
        try:
            body = b"".join(result)
        finally:
            close = getattr(result, "close", None)
            if close is not None:
                close()
        path = str(environ.get("PATH_INFO", "/"))
        query = str(environ.get("QUERY_STRING", ""))
        self.sink.add_access(
            AccessRecord(
                client_ip=str(environ["REMOTE_ADDR"]),
                timestamp=environ[TIMESTAMP_KEY],
                method=str(environ["REQUEST_METHOD"]),
                target=str(environ.get("REQUEST_URI") or path + ("?" + query if query else "")),
                status=status[-1],
                bytes_sent=len(body),
                referer=_header(environ, "HTTP_REFERER"),
                user_agent=_header(environ, "HTTP_USER_AGENT"),
                origin=_header(environ, "HTTP_ORIGIN"),
            )
        )
        return [body]

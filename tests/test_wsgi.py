"""WSGI core (PLAN.md section 2.2): router, Request/Response, make_app, the access-log middleware,
the one-event-per-request protocol and the in-process test client (every request through
wsgiref.validate)."""

from __future__ import annotations

import io
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from webseclab.lab.state import EventProtocolError
from webseclab.logs.formats import Event, Level, pairing_mismatches
from webseclab.wsgi.accesslog import AccessLogMiddleware
from webseclab.wsgi.app import (
    DEFAULT_START,
    LogSink,
    SteppingClock,
    ToyApp,
    Variant,
    make_app,
)
from webseclab.wsgi.http import Request, Response, html_page
from webseclab.wsgi.router import Route, RouteError, Router
from webseclab.wsgi.testclient import APP_HOST, TestClient


def _ok(request: Request, params: Any) -> Response:
    return Response(200, repr(dict(params)).encode())


# -- router -------------------------------------------------------------------------------------


def test_router_matches_static_and_typed_segments() -> None:
    router = Router(
        [
            Route("GET", "/", _ok),
            Route("GET", "/api/invoices/<int:invoice_id>", _ok),
            Route("GET", "/files/<name>", _ok),
        ]
    )
    assert router.match("GET", "/").params == {}
    found = router.match("GET", "/api/invoices/42")
    assert found.status == 200
    assert found.params == {"invoice_id": 42}
    assert isinstance(found.params["invoice_id"], int)
    assert router.match("GET", "/files/a.txt").params == {"name": "a.txt"}
    assert len(router.routes) == 3


@pytest.mark.parametrize(
    "path",
    ["/api/invoices/abc", "/api/invoices/", "/api/invoices/1/2", "/files/a/b", "/nope", ""],
)
def test_router_404(path: str) -> None:
    router = Router([Route("GET", "/api/invoices/<int:id>", _ok), Route("GET", "/files/<n>", _ok)])
    assert router.match("GET", path).status == 404


def test_router_405_lists_allowed_methods() -> None:
    router = Router([Route("GET", "/search", _ok), Route("HEAD", "/search", _ok)])
    found = router.match("POST", "/search")
    assert (found.status, found.allowed, found.route) == (405, ("GET", "HEAD"), None)


def test_router_escapes_literal_parts() -> None:
    router = Router([Route("GET", "/a.b", _ok)])
    assert router.match("GET", "/aXb").status == 404
    assert router.match("GET", "/a.b").status == 200


@pytest.mark.parametrize(
    "routes",
    [
        [Route("GET", "nope", _ok)],
        [Route("GET", "/<a>/<a>", _ok)],
        [Route("GET", "/x", _ok), Route("GET", "/x", _ok)],
    ],
)
def test_router_refuses_bad_definitions(routes: list[Route]) -> None:
    with pytest.raises(RouteError):
        Router(routes)


def test_int_segment_has_a_length_cap() -> None:
    router = Router([Route("GET", "/i/<int:n>", _ok)])
    assert router.match("GET", "/i/123456789").status == 200
    assert router.match("GET", "/i/1234567890").status == 404


# -- request and response -----------------------------------------------------------------------


def environ(**extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "REQUEST_METHOD": "GET",
        "PATH_INFO": "/search",
        "QUERY_STRING": "q=a+b&q=second&empty=",
        "REMOTE_ADDR": "192.0.2.1",
        "HTTP_USER_AGENT": "UA",
        "wsgi.input": io.BytesIO(b""),
    }
    base.update(extra)
    return base


def test_request_from_environ() -> None:
    request = Request.from_environ(environ(REQUEST_URI="/search?q=a+b&q=second&empty="))
    assert request.query("q") == "a b"
    assert request.query("empty") == ""
    assert request.query("missing", "d") == "d"
    assert request.header("User-Agent") == "UA"
    assert request.raw_target == "/search?q=a+b&q=second&empty="
    assert request.client_ip == "192.0.2.1"
    with pytest.raises(TypeError):
        request.headers["x"] = "y"  # type: ignore[index]  # read-only mapping, on purpose


def test_request_target_falls_back_without_request_uri() -> None:
    assert Request.from_environ(environ()).raw_target == "/search?q=a+b&q=second&empty="
    assert Request.from_environ(environ(QUERY_STRING="")).raw_target == "/search"
    assert Request.from_environ(environ(PATH_INFO="")).path == "/"


def test_request_reads_the_body_by_content_length() -> None:
    request = Request.from_environ(
        environ(
            REQUEST_METHOD="POST",
            CONTENT_LENGTH="3",
            CONTENT_TYPE="text/plain",
            **{"wsgi.input": io.BytesIO(b"abcdef")},
        )
    )
    assert request.body == b"abc"
    assert request.header("content-type") == "text/plain"
    assert Request.from_environ(environ(CONTENT_LENGTH="x")).body == b""


def test_response_headers_and_status_line() -> None:
    response = Response(404, b"abc", extra_headers=(("Allow", "GET"),))
    assert response.status_line == "404 Not Found"
    assert response.headers() == [
        ("Content-Type", "text/html; charset=utf-8"),
        ("Content-Length", "3"),
        ("Allow", "GET"),
    ]


def test_html_page_escapes_the_title() -> None:
    page = html_page("<b>", "<p>ok</p>", status=201)
    assert page.status == 201
    assert b"&lt;b&gt;" in page.body
    assert b"<p>ok</p>" in page.body


# -- clock --------------------------------------------------------------------------------------


def test_stepping_clock() -> None:
    clock = SteppingClock()
    assert [clock.now(), clock.now()] == [DEFAULT_START, DEFAULT_START + timedelta(seconds=5)]


@pytest.mark.parametrize(
    ("start", "step"),
    [
        (datetime(2026, 11, 1), timedelta(seconds=1)),
        (datetime(2026, 11, 1, microsecond=5, tzinfo=UTC), timedelta(seconds=1)),
        (DEFAULT_START, timedelta(0)),
        (DEFAULT_START, timedelta(seconds=1, microseconds=1)),
    ],
)
def test_stepping_clock_refuses_bad_values(start: datetime, step: timedelta) -> None:
    with pytest.raises(ValueError, match="must be"):
        SteppingClock(start, step)


# -- the app ------------------------------------------------------------------------------------


@pytest.fixture(params=list(Variant))
def app(request: pytest.FixtureRequest) -> Iterator[ToyApp]:
    toy = make_app(request.param)
    yield toy
    toy.close()


def test_index_404_and_405_each_log_one_paired_line(app: ToyApp) -> None:
    client = TestClient(app)
    assert client.get("/").status == 200
    assert client.get("/nowhere?x=1").status == 404
    not_allowed = client.post("/search", body=b"q=1", content_type="text/plain")
    assert not_allowed.status == 405
    assert not_allowed.header("Allow") == "GET"
    assert [r.event for r in app.sink.app] == [
        Event.PAGE_RENDERED,
        Event.HTTP_NOT_FOUND,
        Event.HTTP_METHOD_NOT_ALLOWED,
    ]
    assert [r.level for r in app.sink.app] == [Level.INFO, Level.WARNING, Level.WARNING]
    assert dict(app.sink.app[2].detail) == {}
    assert '"event":"http.method_not_allowed"' in app.sink.app_text()
    assert "input.rejected" not in app.sink.app_text()
    assert [r.request_id for r in app.sink.app] == ["req-000001", "req-000002", "req-000003"]
    assert pairing_mismatches(app.sink.access, app.sink.app) == []
    access = app.sink.access[1]
    assert (access.target, access.status, access.client_ip) == (
        "/nowhere?x=1",
        404,
        "198.51.100.20",
    )
    assert access.bytes_sent == len(client.get("/nowhere?x=1").body)


def test_access_line_records_headers_and_clock(app: ToyApp) -> None:
    client = TestClient(app, client_ip="203.0.113.9", user_agent=None)
    client.get("/", headers={"Referer": "https://webseclab.test/a", "Origin": "https://x.test"})
    record = app.sink.access[0]
    assert record.timestamp == DEFAULT_START
    assert (record.referer, record.user_agent, record.origin) == (
        "https://webseclab.test/a",
        None,
        "https://x.test",
    )
    assert app.sink.access_text().startswith("203.0.113.9 - - [01/Nov/2026:09:00:00 +0000]")
    assert app.sink.app_text().startswith('{"ts":"2026-11-01T09:00:00Z"')


def test_apps_share_nothing() -> None:
    first, second = make_app(Variant.VULNERABLE), make_app(Variant.VULNERABLE)
    TestClient(first).get("/")
    assert (len(first.sink.access), len(second.sink.access)) == (1, 0)
    assert first.state is not second.state
    first.close()
    second.close()


def _app_with(handler: Any) -> ToyApp:
    toy = make_app(Variant.FIXED, sink=LogSink())
    toy.router.add(Route("GET", "/test", handler))
    return toy


def test_a_handler_without_an_event_raises() -> None:
    toy = _app_with(lambda request, params: Response(200, b""))
    with pytest.raises(EventProtocolError, match="no app-log event"):
        TestClient(toy).get("/test")
    # The protocol is reset: the next request works.
    assert TestClient(toy).get("/").status == 200
    toy.close()


def test_a_second_event_raises() -> None:
    def twice(request: Request, params: Any) -> Response:
        toy.state.log.event(Event.PAGE_RENDERED, page="a")
        toy.state.log.event(Event.PAGE_RENDERED, page="b")
        return Response(200, b"")

    toy = _app_with(twice)
    with pytest.raises(EventProtocolError, match="second app-log event"):
        TestClient(toy).get("/test")
    toy.close()


def test_event_detail_keys_are_the_closed_set() -> None:
    def wrong(request: Request, params: Any) -> Response:
        toy.state.log.event(Event.PAGE_RENDERED, title="a")
        return Response(200, b"")

    toy = _app_with(wrong)
    with pytest.raises(EventProtocolError, match="detail keys"):
        TestClient(toy).get("/test")
    toy.close()


def test_event_log_protocol_errors() -> None:
    toy = make_app(Variant.FIXED)
    log = toy.state.log
    with pytest.raises(EventProtocolError, match="no request"):
        log.event(Event.HTTP_NOT_FOUND)
    with pytest.raises(EventProtocolError, match="no request"):
        log.finish()
    log.begin()
    with pytest.raises(EventProtocolError, match="already"):
        log.begin()
    log.abort()
    toy.close()


# -- test client --------------------------------------------------------------------------------


def test_client_refuses_relative_targets(app: ToyApp) -> None:
    with pytest.raises(ValueError, match="start with"):
        TestClient(app).get("search")


def test_client_keeps_cookies_and_sends_them() -> None:
    seen: list[str | None] = []

    def cookie(request: Request, params: Any) -> Response:
        seen.append(request.header("cookie"))
        toy.state.log.event(Event.PAGE_RENDERED, page="cookie")
        return Response(200, b"", extra_headers=(("Set-Cookie", "sid=sess-0001; HttpOnly"),))

    toy = _app_with(cookie)
    client = TestClient(toy)
    response = client.get("/test")
    assert response.header("set-cookie") == "sid=sess-0001; HttpOnly"
    assert response.header("x-missing") is None
    client.get("/test")
    assert seen == [None, "sid=sess-0001"]
    assert client.cookies == {"sid": "sess-0001"}
    toy.close()


def test_client_decodes_path_info_as_latin1_and_keeps_raw_target() -> None:
    paths: list[str] = []

    def path(request: Request, params: Any) -> Response:
        paths.append(request.path)
        toy.state.log.event(Event.PAGE_RENDERED, page="p")
        return Response(200, b"")

    toy = make_app(Variant.FIXED)
    toy.router.add(Route("GET", "/<name>", path))
    TestClient(toy).get("/caf%C3%A9")
    assert paths == ["/cafÃ©"]  # UTF-8 bytes carried as latin-1 (PEP 3333)
    assert toy.sink.access[0].target == "/caf%C3%A9"
    assert toy.sink.app[0].target == "/caf%C3%A9"
    toy.close()


def test_client_text_and_host() -> None:
    hosts: list[str | None] = []

    def host(request: Request, params: Any) -> Response:
        hosts.append(request.header("host"))
        toy.state.log.event(Event.PAGE_RENDERED, page="h")
        return Response(200, b"\xff")

    toy = _app_with(host)
    assert TestClient(toy).get("/test").text == "�"
    assert hosts == [APP_HOST]
    toy.close()


def test_middleware_closes_the_inner_result() -> None:
    closed: list[bool] = []

    class Body(list[bytes]):
        def close(self) -> None:
            closed.append(True)

    def inner(environ: Any, start_response: Any) -> Body:
        start_response("200 OK", [("Content-Type", "text/plain")])
        return Body([b"ab", b"c"])

    sink = LogSink()
    middleware = AccessLogMiddleware(inner, SteppingClock(), sink)
    response = TestClient(middleware).get("/x?y=1")
    assert (response.body, closed) == (b"abc", [True])
    assert (sink.access[0].bytes_sent, sink.access[0].target) == (3, "/x?y=1")


def test_wsgi_validator_catches_a_broken_app() -> None:
    def broken(environ: Any, start_response: Any) -> list[bytes]:
        start_response("200 OK", [])  # no Content-Type: a PEP 3333 / wsgiref.validate error
        return [b"x"]

    with pytest.raises(AssertionError, match="Content-Type"):
        TestClient(broken).get("/")

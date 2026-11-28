"""A minimal in-process WSGI test client (PLAN.md D3, section 2.2). No server, no socket, no port.

Every request goes through `wsgiref.validate.validator`, so a PEP 3333 violation by the app fails
the test that made the request.
"""

from __future__ import annotations

import io
from collections.abc import Mapping
from dataclasses import dataclass
from http.cookies import SimpleCookie
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote_to_bytes
from wsgiref.util import setup_testing_defaults
from wsgiref.validate import validator

if TYPE_CHECKING:
    from wsgiref.types import WSGIApplication

APP_HOST = "webseclab.test"
DEFAULT_CLIENT_IP = "198.51.100.20"
DEFAULT_USER_AGENT = "Mozilla/5.0 (synthetic)"


@dataclass(frozen=True, slots=True)
class TestResponse:
    __test__ = False  # not a pytest test class

    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header(self, name: str) -> str | None:
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return None


class TestClient:
    """Sends requests to a WSGI app in-process and keeps a cookie jar."""

    __test__ = False  # not a pytest test class

    def __init__(
        self,
        app: WSGIApplication,
        *,
        client_ip: str = DEFAULT_CLIENT_IP,
        user_agent: str | None = DEFAULT_USER_AGENT,
    ) -> None:
        self.app = validator(app)
        self.client_ip = client_ip
        self.user_agent = user_agent
        self.cookies: dict[str, str] = {}

    def get(self, target: str, **kwargs: Any) -> TestResponse:
        return self.request("GET", target, **kwargs)

    def post(self, target: str, **kwargs: Any) -> TestResponse:
        return self.request("POST", target, **kwargs)

    def request(
        self,
        method: str,
        target: str,
        *,
        body: bytes = b"",
        content_type: str | None = None,
        headers: Mapping[str, str] | None = None,
        client_ip: str | None = None,
    ) -> TestResponse:
        """`target` is the raw request target (`/search?q=%27`), sent and logged as given."""
        if not target.startswith("/"):
            raise ValueError("the request target must start with '/'")
        raw_path, _, query = target.partition("?")
        environ: dict[str, Any] = {
            "REQUEST_METHOD": method,
            "SCRIPT_NAME": "",
            # PEP 3333: PATH_INFO is the percent-decoded path, bytes carried as latin-1.
            "PATH_INFO": unquote_to_bytes(raw_path).decode("latin-1"),
            "QUERY_STRING": query,
            "REQUEST_URI": target,
            "REMOTE_ADDR": client_ip if client_ip is not None else self.client_ip,
            "HTTP_HOST": APP_HOST,
            "SERVER_NAME": APP_HOST,
            "SERVER_PORT": "80",
            "SERVER_PROTOCOL": "HTTP/1.1",
            "wsgi.input": io.BytesIO(body),
        }
        if body:
            environ["CONTENT_LENGTH"] = str(len(body))
        if content_type is not None:
            environ["CONTENT_TYPE"] = content_type
        if self.user_agent is not None:
            environ["HTTP_USER_AGENT"] = self.user_agent
        for name, value in (headers or {}).items():
            environ["HTTP_" + name.upper().replace("-", "_")] = value
        if self.cookies:
            environ["HTTP_COOKIE"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        setup_testing_defaults(environ)

        captured: dict[str, Any] = {}

        def start_response(status: str, response_headers: Any, exc_info: Any = None) -> Any:
            captured["status"] = int(status.split(" ", 1)[0])
            captured["headers"] = tuple(response_headers)
            return lambda data: None

        result = self.app(environ, start_response)
        try:
            response_body = b"".join(result)
        finally:
            close = getattr(result, "close", None)
            if close is not None:
                close()
        response = TestResponse(captured["status"], captured["headers"], response_body)
        for key, value in response.headers:
            if key.lower() == "set-cookie":
                for name, morsel in SimpleCookie(value).items():
                    self.cookies[name] = morsel.value
        return response

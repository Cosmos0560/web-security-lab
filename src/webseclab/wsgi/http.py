"""Request and Response for the toy app (PLAN.md section 2.2). Standard library only."""

from __future__ import annotations

import html
from collections.abc import Mapping
from dataclasses import dataclass, field
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from types import MappingProxyType
from typing import Any
from urllib.parse import parse_qs

HTML_TYPE = "text/html; charset=utf-8"
MAX_BODY = 64 * 1024


@dataclass(frozen=True, slots=True)
class Request:
    """One parsed request. `raw_target` is the request target exactly as received (D17)."""

    method: str
    path: str
    query_string: str
    raw_target: str
    client_ip: str
    headers: Mapping[str, str] = field(hash=False)
    body: bytes = b""

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))

    def query(self, name: str, default: str = "") -> str:
        """The first value of a query parameter (`+` is a space, `%xx` decoded once)."""
        values = parse_qs(self.query_string, keep_blank_values=True).get(name)
        return values[0] if values else default

    def form(self, name: str, default: str = "") -> str:
        """The first value of a field in an `application/x-www-form-urlencoded` body."""
        text = self.body.decode("utf-8", "replace")
        values = parse_qs(text, keep_blank_values=True).get(name)
        return values[0] if values else default

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())

    def cookie(self, name: str) -> str | None:
        """The value of one cookie, or None (also when the Cookie header is unreadable)."""
        jar: SimpleCookie = SimpleCookie()
        try:
            jar.load(self.header("cookie") or "")
        except CookieError:
            return None
        morsel = jar.get(name)
        return None if morsel is None else morsel.value

    @classmethod
    def from_environ(cls, environ: Mapping[str, Any]) -> Request:
        """Build a Request from a PEP 3333 environ."""
        headers: dict[str, str] = {}
        for key, value in environ.items():
            if key.startswith("HTTP_"):
                headers[key[5:].replace("_", "-").lower()] = str(value)
        for key in ("CONTENT_TYPE", "CONTENT_LENGTH"):
            if environ.get(key):
                headers[key.replace("_", "-").lower()] = str(environ[key])
        query_string = str(environ.get("QUERY_STRING", ""))
        path = str(environ.get("PATH_INFO", "") or "/")
        raw_target = str(
            environ.get("REQUEST_URI") or path + ("?" + query_string if query_string else "")
        )
        body = b""
        length_text = str(environ.get("CONTENT_LENGTH") or "0")
        length = int(length_text) if length_text.isdigit() else 0
        if length:
            # wsgiref.validate requires read() with exactly one size argument.
            body = environ["wsgi.input"].read(min(length, MAX_BODY))
        return cls(
            method=str(environ["REQUEST_METHOD"]),
            path=path,
            query_string=query_string,
            raw_target=raw_target,
            client_ip=str(environ.get("REMOTE_ADDR", "")),
            headers=headers,
            body=body,
        )


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    body: bytes
    content_type: str = HTML_TYPE
    extra_headers: tuple[tuple[str, str], ...] = ()

    @property
    def status_line(self) -> str:
        return f"{self.status} {HTTPStatus(self.status).phrase}"

    def headers(self) -> list[tuple[str, str]]:
        return [
            ("Content-Type", self.content_type),
            ("Content-Length", str(len(self.body))),
            *self.extra_headers,
        ]


def html_page(title: str, body_html: str, *, status: int = 200) -> Response:
    """A small HTML page. `title` is escaped here; `body_html` must already be safe."""
    text = (
        "<!doctype html>\n"
        f"<html><head><title>{html.escape(title)}</title></head>\n"
        f"<body><h1>{html.escape(title)}</h1>\n{body_html}\n</body></html>\n"
    )
    return Response(status, text.encode("utf-8"))

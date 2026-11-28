"""A tiny router: `(method, pattern)` pairs with `<int:name>` and `<name>` path segments (PLAN.md
section 2.2). A path that matches no pattern is a 404; a path that matches only under another
method is a 405."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from webseclab.wsgi.http import Request, Response

PathParams = Mapping[str, str | int]
Handler = Callable[["Request", PathParams], "Response"]

_SEGMENT = re.compile(r"<(?:(int):)?([A-Za-z_][A-Za-z0-9_]*)>")


class RouteError(ValueError):
    """A route definition is malformed or duplicated."""


@dataclass(frozen=True, slots=True)
class Route:
    method: str
    pattern: str
    handler: Handler


@dataclass(frozen=True, slots=True)
class _Compiled:
    route: Route
    regex: re.Pattern[str]
    converters: tuple[tuple[str, bool], ...]  # (name, is_int)


def _compile(route: Route) -> _Compiled:
    if not route.pattern.startswith("/"):
        raise RouteError(f"pattern must start with '/': {route.pattern!r}")
    parts: list[str] = []
    converters: list[tuple[str, bool]] = []
    position = 0
    for match in _SEGMENT.finditer(route.pattern):
        parts.append(re.escape(route.pattern[position : match.start()]))
        is_int = match.group(1) == "int"
        parts.append(r"([0-9]{1,9})" if is_int else r"([^/]+)")
        converters.append((match.group(2), is_int))
        position = match.end()
    parts.append(re.escape(route.pattern[position:]))
    if len({name for name, _ in converters}) != len(converters):
        raise RouteError(f"duplicate parameter name in {route.pattern!r}")
    return _Compiled(route, re.compile("".join(parts)), tuple(converters))


@dataclass(frozen=True, slots=True)
class Match:
    """The result of a lookup: a route with its parameters, or a 404 / 405 status."""

    status: int
    route: Route | None = None
    params: PathParams | None = None
    allowed: tuple[str, ...] = ()


class Router:
    def __init__(self, routes: Iterable[Route] = ()) -> None:
        self._compiled: list[_Compiled] = []
        for route in routes:
            self.add(route)

    def add(self, route: Route) -> None:
        if any(
            (c.route.method, c.route.pattern) == (route.method, route.pattern)
            for c in self._compiled
        ):
            raise RouteError(f"duplicate route {route.method} {route.pattern}")
        self._compiled.append(_compile(route))

    @property
    def routes(self) -> Sequence[Route]:
        return tuple(c.route for c in self._compiled)

    def match(self, method: str, path: str) -> Match:
        allowed: list[str] = []
        for compiled in self._compiled:
            found = compiled.regex.fullmatch(path)
            if found is None:
                continue
            if compiled.route.method != method:
                allowed.append(compiled.route.method)
                continue
            params: dict[str, str | int] = {}
            for (name, is_int), value in zip(compiled.converters, found.groups(), strict=True):
                params[name] = int(value) if is_int else value
            return Match(200, compiled.route, params)
        if allowed:
            return Match(405, allowed=tuple(sorted(set(allowed))))
        return Match(404)

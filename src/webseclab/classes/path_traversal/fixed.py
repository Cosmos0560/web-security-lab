"""Path traversal, fixed variant: decode once, refuse what can never be a file name here, then
check that the normalized path is still inside the download folder."""

from __future__ import annotations

import posixpath

from webseclab.classes.path_traversal import refuse, send_file
from webseclab.lab.seed import SERVED_ROOT
from webseclab.lab.state import AppState
from webseclab.wsgi.http import Request, Response
from webseclab.wsgi.router import PathParams, Route


def rejection_reason(name: str) -> str | None:
    """Why `name` is refused before any path is built, or None."""
    if not name:
        return "empty"
    if "\x00" in name:
        return "nul_byte"
    if "\\" in name:
        return "backslash"
    if posixpath.isabs(name):
        return "absolute_path"
    return None


def inside_root(path: str) -> bool:
    return posixpath.commonpath([SERVED_ROOT, path]) == SERVED_ROOT


def routes(state: AppState) -> list[Route]:
    def download(request: Request, params: PathParams) -> Response:
        requested = request.query("file")  # decoded exactly once, by the query parser
        reason = rejection_reason(requested)
        if reason is not None:
            return refuse(state, requested, reason)
        path = posixpath.normpath(posixpath.join(SERVED_ROOT, requested))
        if not inside_root(path):
            return refuse(state, requested, "outside_root")
        return send_file(state, requested, path)

    return [Route("GET", "/download", download)]

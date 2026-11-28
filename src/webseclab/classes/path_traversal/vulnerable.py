"""Path traversal, vulnerable variant: the name is joined to the download folder unchecked, after
one decode too many."""

from __future__ import annotations

import posixpath
from urllib.parse import unquote

from webseclab.classes.path_traversal import send_file
from webseclab.lab.seed import SERVED_ROOT
from webseclab.lab.state import AppState
from webseclab.wsgi.http import Request, Response
from webseclab.wsgi.router import PathParams, Route


def routes(state: AppState) -> list[Route]:
    def download(request: Request, params: PathParams) -> Response:
        requested = request.query("file")
        # Decodes a second time, so `..%252f` arrives as `../`. `join` keeps every `..`, and an
        # absolute name replaces the folder altogether.
        path = posixpath.join(SERVED_ROOT, unquote(requested))
        return send_file(state, requested, path)

    return [Route("GET", "/download", download)]

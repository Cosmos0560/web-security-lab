"""Command injection, vulnerable variant: the host is pasted into a command line for a shell."""

from __future__ import annotations

from webseclab.classes.cmdi import PING, refuse, report
from webseclab.lab.state import AppState
from webseclab.wsgi.http import Request, Response
from webseclab.wsgi.router import PathParams, Route


def routes(state: AppState) -> list[Route]:
    def ping(request: Request, params: PathParams) -> Response:
        host = request.query("host")
        if not host:
            return refuse(state, "missing")
        # The whole line goes to a shell, which splits it at `;`, `|`, `&` and newlines and runs
        # `$( )` and backticks first. (The shell is fake: it only records what would run.)
        output = state.shell.run(f"{' '.join(PING)} {host}")
        return report(state, host, output)

    return [Route("GET", "/ping", ping)]

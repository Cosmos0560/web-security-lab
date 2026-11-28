"""Command injection, fixed variant: accept only an IP address or a strict host name, and pass it
as one argument to a program started without a shell."""

from __future__ import annotations

import ipaddress
import re

from webseclab.classes.cmdi import PING, refuse, report
from webseclab.lab.state import AppState
from webseclab.wsgi.http import Request, Response
from webseclab.wsgi.router import PathParams, Route

MAX_HOSTNAME = 253
# Letters, digits and inner hyphens. No leading hyphen, so a name is never read as an option.
LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def is_address(value: str) -> bool:
    # An IPv6 zone id (after `%`) may hold any characters, and `ipaddress` accepts it.
    if "%" in value:
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def is_hostname(value: str) -> bool:
    if len(value) > MAX_HOSTNAME:
        return False
    labels = value.split(".")
    # A name whose last label is a number is a mistyped address.
    if labels[-1].isdigit():
        return False
    return all(LABEL.fullmatch(label) for label in labels)


def routes(state: AppState) -> list[Route]:
    def ping(request: Request, params: PathParams) -> Response:
        host = request.query("host")
        if not host:
            return refuse(state, "missing")
        if not (is_address(host) or is_hostname(host)):
            return refuse(state, "not_a_host")
        # No shell: the program gets exactly these arguments, whatever they contain.
        output = state.executor.run_argv((*PING, host))
        return report(state, host, output)

    return [Route("GET", "/ping", ping)]

"""IDOR, fixed variant: the invoice must belong to the signed-in user (administrators may read
all). A foreign id gets the same 404 as a missing one, and the app log says `access.denied`."""

from __future__ import annotations

from webseclab.classes.idor import (
    list_route,
    no_such_invoice,
    not_found_page,
    show,
    sign_in_required,
)
from webseclab.lab.seed import ADMIN_USERNAMES, INVOICES
from webseclab.lab.state import AppState
from webseclab.logs.formats import Event, Level
from webseclab.wsgi.http import Request, Response
from webseclab.wsgi.router import PathParams, Route


def routes(state: AppState) -> list[Route]:
    def read_invoice(request: Request, params: PathParams) -> Response:
        invoice_id = int(params["id"])
        session = state.request.session
        if session is None:
            return sign_in_required(state, "invoice", invoice_id)
        invoice = INVOICES.get(invoice_id)
        if invoice is None:
            return no_such_invoice(state)
        if invoice.owner != session.username and session.username not in ADMIN_USERNAMES:
            state.log.event(
                Event.ACCESS_DENIED, Level.WARNING, resource="invoice", resource_id=invoice_id
            )
            return not_found_page()
        return show(state, invoice)

    return [Route("GET", "/api/invoices/<int:id>", read_invoice), list_route(state)]

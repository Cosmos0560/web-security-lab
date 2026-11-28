"""IDOR, vulnerable variant: it checks that someone is signed in, never that the invoice is
theirs."""

from __future__ import annotations

from webseclab.classes.idor import list_route, no_such_invoice, show, sign_in_required
from webseclab.lab.seed import INVOICES
from webseclab.lab.state import AppState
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
        return show(state, invoice)

    return [Route("GET", "/api/invoices/<int:id>", read_invoice), list_route(state)]

"""Insecure direct object reference (CWE-639): `GET /api/invoices/<id>`. Shared by both
variants: sign-in requirement, the invoice answer and the paginated list of one's own invoices."""

from __future__ import annotations

import json

from webseclab.classes import ClassInfo
from webseclab.detect.model import Severity
from webseclab.lab.seed import INVOICES, Invoice
from webseclab.lab.state import AppState
from webseclab.logs.formats import Event, Level
from webseclab.wsgi.http import Request, Response, html_page
from webseclab.wsgi.router import PathParams, Route

INFO = ClassInfo(
    class_id="idor",
    title="Insecure direct object reference",
    owasp="A01:2021 Broken Access Control",
    cwe="CWE-639",
    attack_ids=("T1190",),
    rule_ids=("WEBLAB-IDOR-001", "WEBLAB-IDOR-002"),
    severity=Severity.HIGH,
)

JSON_TYPE = "application/json"
PAGE_SIZE = 10


def _json(payload: object) -> Response:
    body = (json.dumps(payload, ensure_ascii=True) + "\n").encode("ascii")
    return Response(200, body, content_type=JSON_TYPE)


def _fields(invoice: Invoice) -> dict[str, object]:
    return {"id": invoice.invoice_id, "owner": invoice.owner, "amount_cents": invoice.amount_cents}


def sign_in_required(state: AppState, resource: str, resource_id: int | None) -> Response:
    state.log.event(Event.ACCESS_DENIED, Level.WARNING, resource=resource, resource_id=resource_id)
    return html_page("Invoices", "<p>Sign in first.</p>", status=401)


def not_found_page() -> Response:
    """One answer for "no such invoice" and "not yours", so ids cannot be probed."""
    return html_page("Invoices", "<p>No such invoice.</p>", status=404)


def no_such_invoice(state: AppState) -> Response:
    state.log.event(Event.HTTP_NOT_FOUND, Level.WARNING)
    return not_found_page()


def show(state: AppState, invoice: Invoice) -> Response:
    """The app log keeps who the invoice belongs to: with the session's user next to it, a read
    of someone else's invoice is visible even though the request looks ordinary."""
    state.log.event(Event.INVOICE_READ, invoice_id=invoice.invoice_id, owner=invoice.owner)
    return _json(_fields(invoice))


def list_route(state: AppState) -> Route:
    """`GET /api/invoices?page=N`: the signed-in user's own invoices, ten per page."""

    def own_invoices(request: Request, params: PathParams) -> Response:
        session = state.request.session
        if session is None:
            return sign_in_required(state, "invoices", None)
        text = request.query("page", "1")
        page = int(text) if text.isdigit() and len(text) <= 4 else 1
        mine = [i for i in INVOICES.values() if i.owner == session.username]
        shown = mine[(page - 1) * PAGE_SIZE : page * PAGE_SIZE] if page > 0 else []
        state.log.event(Event.PAGE_RENDERED, page="invoices")
        return _json({"page": page, "invoices": [_fields(i) for i in shown]})

    return Route("GET", "/api/invoices", own_invoices)

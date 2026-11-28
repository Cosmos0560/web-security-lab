"""XSS, vulnerable variant: user text is pasted into the HTML as it arrived."""

from __future__ import annotations

from webseclab.classes.xss import (
    comments_page,
    empty_comment,
    greet_page,
    listed,
    store_comment,
)
from webseclab.lab.state import AppState
from webseclab.wsgi.http import Request, Response
from webseclab.wsgi.router import PathParams, Route


def routes(state: AppState) -> list[Route]:
    def render_comments(status: int = 200) -> Response:
        bodies = [comment.body for comment in state.comments]
        return comments_page(bodies, status=status)

    def greet(request: Request, params: PathParams) -> Response:
        return greet_page(state, request.query("name"))

    def add_comment(request: Request, params: PathParams) -> Response:
        body = request.form("body")
        if not body:
            return empty_comment(state)
        store_comment(state, body)
        return render_comments(status=201)

    def list_comments(request: Request, params: PathParams) -> Response:
        listed(state)
        return render_comments()

    return [
        Route("GET", "/greet", greet),
        Route("POST", "/comments", add_comment),
        Route("GET", "/comments", list_comments),
    ]

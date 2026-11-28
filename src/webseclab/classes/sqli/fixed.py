"""SQLi, fixed variant: the search term is a bound parameter, never SQL text."""

from __future__ import annotations

import sqlite3

from webseclab.classes.sqli import error_page, results_page
from webseclab.lab.state import AppState
from webseclab.wsgi.http import Request, Response
from webseclab.wsgi.router import PathParams, Route


def like_pattern(term: str) -> str:
    """`%term%` with LIKE's own wildcards escaped, so `100%` matches a literal percent sign."""
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def routes(state: AppState) -> list[Route]:
    def search(request: Request, params: PathParams) -> Response:
        query = request.query("q")
        sql = (
            "SELECT name, price_cents FROM items"
            " WHERE hidden = 0 AND name LIKE ? ESCAPE '\\'"
            " ORDER BY name"
        )
        try:
            rows = state.db.execute(sql, (like_pattern(query),)).fetchall()
        except sqlite3.Error as error:
            return error_page(state, error)
        return results_page(state, query, rows)

    return [Route("GET", "/search", search)]

"""SQLi, vulnerable variant: the search term is pasted into the SQL text."""

from __future__ import annotations

import sqlite3

from webseclab.classes.sqli import error_page, results_page
from webseclab.lab.state import AppState
from webseclab.wsgi.http import Request, Response
from webseclab.wsgi.router import PathParams, Route


def routes(state: AppState) -> list[Route]:
    def search(request: Request, params: PathParams) -> Response:
        query = request.query("q")
        sql = (
            "SELECT name, price_cents FROM items"
            f" WHERE hidden = 0 AND name LIKE '%{query}%'"
            " ORDER BY name"
        )
        try:
            rows = state.db.execute(sql).fetchall()
        except sqlite3.Error as error:
            return error_page(state, error)
        return results_page(state, query, rows)

    return [Route("GET", "/search", search)]

"""Brute force, vulnerable variant: any number of guesses, plaintext passwords, and an answer that
says whether the user name exists."""

from __future__ import annotations

from webseclab.classes.brute_force import credentials, log_failure, refused, signed_in
from webseclab.lab.seed import USERS
from webseclab.lab.state import AppState
from webseclab.wsgi.http import Request, Response
from webseclab.wsgi.router import PathParams, Route


def routes(state: AppState) -> list[Route]:
    passwords = {user.username: user.password for user in USERS}

    def login(request: Request, params: PathParams) -> Response:
        posted = credentials(state, request)
        if isinstance(posted, Response):
            return posted
        username, password = posted
        if username not in passwords:
            log_failure(state, username, "unknown_user")
            return refused("No such user.")
        if password != passwords[username]:
            log_failure(state, username, "bad_password")
            return refused("Wrong password.")
        return signed_in(state, username)

    return [Route("POST", "/login", login)]

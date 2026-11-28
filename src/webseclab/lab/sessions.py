"""Cookie sessions of the toy app (PLAN.md section 2.4).

The cookie carries a random token; the logs carry a sequential label (`sess-0001`). The label is
what an analyst correlates on, and it is useless to anyone who reads the log and tries to use it as
a cookie. The token never reaches a log or a response body, so generated files stay deterministic.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

SESSION_COOKIE = "session"


@dataclass(frozen=True, slots=True)
class Session:
    session_id: str
    username: str


class SessionStore:
    def __init__(self) -> None:
        self._by_token: dict[str, Session] = {}

    def create(self, username: str) -> tuple[str, Session]:
        """A new session for a user who just authenticated: (cookie token, session)."""
        token = secrets.token_urlsafe(32)
        session = Session(f"sess-{len(self._by_token) + 1:04d}", username)
        self._by_token[token] = session
        return token, session

    def get(self, token: str | None) -> Session | None:
        return None if token is None else self._by_token.get(token)

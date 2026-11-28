"""Brute force, fixed variant: salted PBKDF2 hashes, one generic answer, and throttling after five
failures in five minutes, counted per account and per client address.

A throttled attempt gets the same 401 as a wrong password, so a guesser cannot tell when to wait,
and the password is not checked at all. The app log says `auth.throttled`.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta

from webseclab.classes.brute_force import credentials, log_failure, refused, signed_in
from webseclab.lab.seed import USERS
from webseclab.lab.state import AppState
from webseclab.logs.formats import Event, Level
from webseclab.wsgi.http import Request, Response
from webseclab.wsgi.router import PathParams, Route

MAX_FAILURES = 5
WINDOW = timedelta(minutes=5)
GENERIC_MESSAGE = "Wrong user name or password."


def password_digest(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def routes(state: AppState) -> list[Route]:
    passwords = {user.username: user.password for user in USERS}

    def stored(username: str) -> tuple[bytes, bytes]:
        """(salt, digest) as a user table would hold them, derived on first use from the seed."""
        if username not in state.password_hashes:
            salt = secrets.token_bytes(16)
            digest = password_digest(passwords[username], salt, state.password_iterations)
            state.password_hashes[username] = (salt, digest)
        return state.password_hashes[username]

    def failure_reason(username: str, password: str) -> str | None:
        if username not in passwords:
            # Hash anyway, so an unknown name takes as long as a wrong password.
            password_digest(password, bytes(16), state.password_iterations)
            return "unknown_user"
        salt, expected = stored(username)
        digest = password_digest(password, salt, state.password_iterations)
        return None if hmac.compare_digest(digest, expected) else "bad_password"

    def recent(key: tuple[str, str], now: datetime) -> list[datetime]:
        failures = [moment for moment in state.login_failures.get(key, []) if now - moment < WINDOW]
        state.login_failures[key] = failures
        return failures

    def retry_after(keys: tuple[tuple[str, str], ...], now: datetime) -> int | None:
        """Seconds until every key is below the limit again, or None when none is at it."""
        waits = [
            int((failures[-MAX_FAILURES] + WINDOW - now).total_seconds())
            for failures in (recent(key, now) for key in keys)
            if len(failures) >= MAX_FAILURES
        ]
        return max(waits) if waits else None

    def login(request: Request, params: PathParams) -> Response:
        posted = credentials(state, request)
        if isinstance(posted, Response):
            return posted
        username, password = posted
        now = state.request.received
        keys = (("account", username), ("ip", request.client_ip))
        wait = retry_after(keys, now)
        if wait is not None:
            state.log.event(
                Event.AUTH_THROTTLED, Level.WARNING, username=username, retry_after_s=wait
            )
            return refused(GENERIC_MESSAGE)
        reason = failure_reason(username, password)
        if reason is None:
            return signed_in(state, username)
        for key in keys:
            state.login_failures[key].append(now)
        log_failure(state, username, reason)
        return refused(GENERIC_MESSAGE)

    return [Route("POST", "/login", login)]

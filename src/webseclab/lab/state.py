"""Per-app state (PLAN.md section 2.2): a fresh AppState per app, no module-level state."""

from __future__ import annotations

import sqlite3
import weakref
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType

from webseclab.lab import db, seed, vfs
from webseclab.lab.fakeshell import FakeExecutor, FakeShell
from webseclab.lab.sessions import Session, SessionStore
from webseclab.logs.formats import DETAIL_KEYS, DetailValue, Event, Level

# PBKDF2-HMAC-SHA256 work factor of the fixed login (the OWASP password storage recommendation).
# `make_app` takes a lower one for tests and scripted scenarios, as it takes a clock.
PBKDF2_ITERATIONS = 600_000


class EventProtocolError(RuntimeError):
    """A request logged no app-log event, or more than one (D17: exactly one per request)."""


@dataclass(frozen=True, slots=True)
class PendingEvent:
    event: Event
    level: Level
    detail: Mapping[str, DetailValue] = field(hash=False)


class EventLog:
    """Collects the single app-log event of the request in progress."""

    def __init__(self) -> None:
        self._open = False
        self._pending: PendingEvent | None = None

    def begin(self) -> None:
        if self._open:
            raise EventProtocolError("a request is already in progress")
        self._open = True
        self._pending = None

    def event(self, event: Event, level: Level = Level.INFO, **detail: DetailValue) -> None:
        """Record this request's event. `detail` must have exactly the event's closed key set."""
        if not self._open:
            raise EventProtocolError("no request in progress")
        if self._pending is not None:
            raise EventProtocolError(
                f"second app-log event {event.value} after {self._pending.event.value}"
            )
        expected = DETAIL_KEYS[event]
        if set(detail) != set(expected):
            raise EventProtocolError(f"detail keys of {event.value} must be {list(expected)}")
        ordered = {key: detail[key] for key in expected}
        self._pending = PendingEvent(event, level, MappingProxyType(ordered))

    def finish(self) -> PendingEvent:
        if not self._open:
            raise EventProtocolError("no request in progress")
        self._open = False
        pending, self._pending = self._pending, None
        if pending is None:
            raise EventProtocolError("the request logged no app-log event")
        return pending

    def abort(self) -> None:
        """Forget the request in progress (used when a handler raised)."""
        self._open = False
        self._pending = None


@dataclass(frozen=True, slots=True)
class Comment:
    comment_id: int
    body: str


@dataclass(slots=True)
class RequestContext:
    """The request in progress: when it arrived (the injected clock) and who sent it."""

    received: datetime
    session: Session | None = None


class AppState:
    """Everything one app instance owns."""

    def __init__(self, password_iterations: int = PBKDF2_ITERATIONS) -> None:
        self.db: sqlite3.Connection = db.connect()
        self.log = EventLog()
        self.comments: list[Comment] = []
        self.vfs = vfs.VirtualFileSystem(seed.VFS_FILES)
        # Command injection (D12): both only record what would run.
        self.shell = FakeShell()
        self.executor = FakeExecutor()
        self.sessions = SessionStore()
        # Failed logins per ("account", name) and per ("ip", address), for throttling.
        self.login_failures: dict[tuple[str, str], list[datetime]] = {}
        self.password_iterations = password_iterations
        self.password_hashes: dict[str, tuple[bytes, bytes]] = {}  # user: (salt, digest)
        self._request: RequestContext | None = None
        self._request_counter = 0
        # Close the connection when the state goes away, so no ResourceWarning depends on when
        # (or whether) a caller remembers to close it.
        self._finalizer = weakref.finalize(self, self.db.close)

    def begin_request(self, received: datetime, session: Session | None) -> None:
        self._request = RequestContext(received, session)

    @property
    def request(self) -> RequestContext:
        if self._request is None:
            raise EventProtocolError("no request in progress")
        return self._request

    def close(self) -> None:
        self._finalizer()

    def add_comment(self, body: str) -> Comment:
        comment = Comment(len(self.comments) + 1, body)
        self.comments.append(comment)
        return comment

    def next_request_id(self) -> str:
        self._request_counter += 1
        return f"req-{self._request_counter:06d}"

"""Per-app state (PLAN.md section 2.2): a fresh AppState per app, no module-level state."""

from __future__ import annotations

import sqlite3
import weakref
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from webseclab.lab import db, seed, vfs
from webseclab.logs.formats import DETAIL_KEYS, DetailValue, Event, Level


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


class AppState:
    """Everything one app instance owns. Later classes add their parts (shell, sessions)."""

    def __init__(self) -> None:
        self.db: sqlite3.Connection = db.connect()
        self.log = EventLog()
        self.comments: list[Comment] = []
        self.vfs = vfs.VirtualFileSystem(seed.VFS_FILES)
        self._request_counter = 0
        # Close the connection when the state goes away, so no ResourceWarning depends on when
        # (or whether) a caller remembers to close it.
        self._finalizer = weakref.finalize(self, self.db.close)

    def close(self) -> None:
        self._finalizer()

    def add_comment(self, body: str) -> Comment:
        comment = Comment(len(self.comments) + 1, body)
        self.comments.append(comment)
        return comment

    def next_request_id(self) -> str:
        self._request_counter += 1
        return f"req-{self._request_counter:06d}"

"""The lab database: sqlite in memory only (CLAUDE.md section 2, PLAN.md D15).

The connection refuses ATTACH and DETACH through an authorizer (owner decision, PLAN.md changelog
2026-11-28): the vulnerable SQLi variant runs attacker-shaped SQL, and an attached database would
be a real file on disk. `VACUUM INTO 'file'` is refused by the same rule, because SQLite implements
it by attaching the target file. The toy app never calls `executescript` (the AST check bans it),
so an injected `; second statement` is rejected by `execute` instead of run.
"""

from __future__ import annotations

import sqlite3

from webseclab.lab.seed import ITEMS, USERS

DENIED_ACTIONS = frozenset({sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH})


def _authorizer(
    action: int, arg1: str | None, arg2: str | None, db_name: str | None, trigger: str | None
) -> int:
    return sqlite3.SQLITE_DENY if action in DENIED_ACTIONS else sqlite3.SQLITE_OK


def connect() -> sqlite3.Connection:
    """A fresh, seeded in-memory database with the ATTACH / DETACH authorizer installed."""
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL,"
        " price_cents INTEGER NOT NULL, hidden INTEGER NOT NULL)"
    )
    conn.executemany(
        "INSERT INTO items (name, price_cents, hidden) VALUES (?, ?, ?)",
        [(item.name, item.price_cents, int(item.hidden)) for item in ITEMS],
    )
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, role TEXT)")
    conn.executemany(
        "INSERT INTO users (username, role) VALUES (?, ?)",
        [(user.username, user.role) for user in USERS],
    )
    conn.commit()
    # Installed after seeding, so it governs everything a request can run.
    conn.set_authorizer(_authorizer)
    return conn

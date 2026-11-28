"""The lab database (owner-accepted P2 hardening, PLAN.md changelog 2026-11-28): sqlite in memory
only, ATTACH / DETACH / VACUUM INTO refused, and no file ever appears."""

from __future__ import annotations

import gc
import os
import sqlite3
import warnings
from collections.abc import Iterator
from pathlib import Path

import pytest

from webseclab.lab import db
from webseclab.lab.seed import HIDDEN_MARKER, ITEMS, USERS
from webseclab.lab.state import AppState


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    connection = db.connect()
    yield connection
    connection.close()


def _attempts(target: Path) -> list[str]:
    # Paths as SQL string literals; tmp paths never contain a quote.
    literal = target.as_posix()
    return [
        f"ATTACH DATABASE '{literal}' AS other",
        f"VACUUM INTO '{literal}'",
        f"VACUUM main INTO '{literal}'",
    ]


@pytest.mark.parametrize("index", range(3))
def test_attach_and_vacuum_into_are_refused_and_no_file_appears(
    conn: sqlite3.Connection, tmp_path: Path, index: int
) -> None:
    target = tmp_path / "escape.db"
    with pytest.raises(sqlite3.DatabaseError, match=r"not authorized|authorization denied"):
        conn.execute(_attempts(target)[index])
    assert list(tmp_path.iterdir()) == []


def test_relative_attach_creates_no_file_in_the_working_directory(
    conn: sqlite3.Connection, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    for sql in ("ATTACH 'relative.db' AS r", "ATTACH DATABASE ':memory:' AS m"):
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute(sql)
    assert os.listdir(tmp_path) == []


def test_detach_is_refused(conn: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
        conn.execute("DETACH DATABASE main")


def test_the_database_is_in_memory(conn: sqlite3.Connection) -> None:
    # PRAGMA database_list reports an empty file name for an in-memory database.
    assert [row[2] for row in conn.execute("PRAGMA database_list")] == [""]


def test_seed_data(conn: sqlite3.Connection) -> None:
    items = conn.execute("SELECT name, hidden FROM items ORDER BY id").fetchall()
    assert [name for name, _ in items] == [item.name for item in ITEMS]
    assert {name for name, hidden in items if hidden} == {
        item.name for item in ITEMS if item.hidden
    }
    assert all(HIDDEN_MARKER in item.name for item in ITEMS if item.hidden)
    assert all(HIDDEN_MARKER not in item.name for item in ITEMS if not item.hidden)
    users = conn.execute("SELECT username, role FROM users ORDER BY id").fetchall()
    assert users == [(u.username, u.role) for u in USERS]


def test_ordinary_statements_still_work(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TEMP TABLE t (x)")
    conn.execute("INSERT INTO t VALUES (1)")
    assert conn.execute("SELECT x FROM t").fetchall() == [(1,)]


def test_execute_refuses_a_second_statement(conn: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.ProgrammingError, match="one statement"):
        conn.execute("SELECT 1; DROP TABLE items")
    assert conn.execute("SELECT count(*) FROM items").fetchone() == (len(ITEMS),)


def test_app_state_closes_its_connection() -> None:
    state = AppState()
    state.close()
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        state.db.execute("SELECT 1")
    state.close()  # idempotent


def test_a_dropped_state_leaves_no_resource_warning() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        state = AppState()
        state.db.execute("SELECT 1")
        del state
        gc.collect()

"""The pytest guard (D33 and its refinement). These tests never import socket or subprocess."""

from __future__ import annotations

import os

import pytest

from scripts import pytest_guard


def test_every_guarded_call_is_refused() -> None:
    results = pytest_guard.self_check()
    failures = [result for result in results if not result.refused]
    assert failures == []
    assert {result.target for result in results} >= pytest_guard.REQUIRED_TARGETS
    assert all(result.detail == "refused by the guard" for result in results)


def test_wrapper_raises_guard_error() -> None:
    wrapper = pytest_guard._WRAPPERS["os.system"]
    with pytest.raises(pytest_guard.GuardError, match=r"os\.system is blocked"):
        wrapper("exit 0")


def test_install_is_idempotent() -> None:
    before = dict(pytest_guard._WRAPPERS)
    pytest_guard.install()
    assert before == pytest_guard._WRAPPERS


def test_unwrapped_target_is_reported_and_never_called(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[object] = []
    monkeypatch.setattr(os, "system", lambda *args: calls.append(args))
    result = pytest_guard.check_target(target_named("os.system"))
    assert not result.refused
    assert result.detail == "FAIL: not wrapped by the guard (not called)"
    assert calls == []


def test_a_wrapper_that_returns_is_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def returns(*args: object) -> None:
        return None

    monkeypatch.setitem(pytest_guard._WRAPPERS, "os.system", returns)
    monkeypatch.setattr(os, "system", returns)
    result = pytest_guard.check_target(target_named("os.system"))
    assert (result.refused, result.detail) == (False, "FAIL: the call was not refused")


def test_a_wrapper_raising_something_else_is_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def raises(*args: object) -> None:
        raise ValueError("wrong kind")

    monkeypatch.setitem(pytest_guard._WRAPPERS, "os.system", raises)
    monkeypatch.setattr(os, "system", raises)
    result = pytest_guard.check_target(target_named("os.system"))
    assert (result.refused, result.detail) == (False, "FAIL: unexpected ValueError")


def test_without_the_guard_nothing_is_called_and_everything_fails() -> None:
    pytest_guard.uninstall()
    try:
        results = pytest_guard.self_check()
    finally:
        pytest_guard.install()
    assert results
    assert all(not result.refused for result in results)
    assert all("not called" in result.detail for result in results)
    assert all(result.refused for result in pytest_guard.self_check())


def test_a_fresh_load_guards_and_leaves_the_session_guarded() -> None:
    before = {result.target for result in pytest_guard.self_check()}
    results = pytest_guard.rehearse()
    assert {result.target for result in results} == before
    assert [result for result in results if not result.refused] == []
    assert all(result.refused for result in pytest_guard.self_check())


def test_a_fresh_load_does_not_install_a_guard_that_was_not_there() -> None:
    pytest_guard.uninstall()
    try:
        assert all(result.refused for result in pytest_guard.rehearse())
        assert not any(result.refused for result in pytest_guard.self_check())
    finally:
        pytest_guard.install()
    assert all(result.refused for result in pytest_guard.self_check())


def target_named(name: str) -> pytest_guard.Target:
    return next(target for target in pytest_guard.TARGETS if target.name == name)

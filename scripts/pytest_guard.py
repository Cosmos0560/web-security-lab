"""pytest plugin that makes network and process calls fail for the whole test session (PLAN.md
section 5, D33). Loaded with `-p scripts.pytest_guard` (pyproject addopts and the gate).

When pytest configures, every target below is replaced by a wrapper that raises GuardError before
doing anything: it never calls the original. `self_check()` proves the guard works without tests
importing `socket` or `subprocess` (D33, with the 2026-11-28 refinement): for each target it
first checks, by identity, that the attribute is this guard's own wrapper, and only then calls it.
A target that is not wrapped is reported as FAIL without being called, so a broken guard can never
open a connection or start a process. Probe sockets get a 0.1 s timeout.

This module is in `scripts/`, which is exempt from the AST check (CLAUDE.md section 2).
"""

from __future__ import annotations

import os
import runpy
import socket
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, NoReturn

import pytest

PROBE_ADDRESS = ("192.0.2.1", 9)  # RFC 5737 TEST-NET-1, discard port
PROBE_TIMEOUT = 0.1

# The calls D33 names; self_check must report every one of them.
REQUIRED_TARGETS = frozenset(
    {
        "socket.socket.connect",
        "socket.socket.bind",
        "socket.create_connection",
        "subprocess.Popen",
        "os.system",
    }
)

_OS_PROCESS_FUNCTIONS = (
    "popen",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "posix_spawn",
    "posix_spawnp",
    "fork",
    "forkpty",
    "startfile",
)


class GuardError(RuntimeError):
    """Raised by every guarded call during a test session."""


@dataclass(frozen=True, slots=True)
class Target:
    name: str
    owner: Any  # the module or class that holds the attribute
    attribute: str


@dataclass(frozen=True, slots=True)
class CheckResult:
    target: str
    refused: bool
    detail: str


def _collect_targets() -> tuple[Target, ...]:
    targets = [
        Target("socket.socket.connect", socket.socket, "connect"),
        Target("socket.socket.connect_ex", socket.socket, "connect_ex"),
        Target("socket.socket.bind", socket.socket, "bind"),
        Target("socket.create_connection", socket, "create_connection"),
        Target("socket.create_server", socket, "create_server"),
        Target("subprocess.Popen", subprocess, "Popen"),
        # Subclasses of Popen created before the guard was installed still end up here.
        Target("subprocess.Popen._execute_child", subprocess.Popen, "_execute_child"),
        Target("os.system", os, "system"),
    ]
    targets.extend(
        Target(f"os.{name}", os, name) for name in _OS_PROCESS_FUNCTIONS if hasattr(os, name)
    )
    return tuple(targets)


# Collected at import time, before install() replaces subprocess.Popen.
TARGETS = _collect_targets()
_ORIGINALS: dict[str, object] = {}
_WRAPPERS: dict[str, Callable[..., NoReturn]] = {}


def _blocker(name: str) -> Callable[..., NoReturn]:
    def blocked(*args: object, **kwargs: object) -> NoReturn:
        raise GuardError(f"pytest_guard: {name} is blocked during tests")

    blocked.__name__ = f"blocked_{name.replace('.', '_')}"
    return blocked


def install() -> None:
    """Replace every target with its wrapper (idempotent)."""
    if _WRAPPERS:
        return
    for target in TARGETS:
        wrapper = _blocker(target.name)
        _ORIGINALS[target.name] = getattr(target.owner, target.attribute)
        setattr(target.owner, target.attribute, wrapper)
        _WRAPPERS[target.name] = wrapper


def uninstall() -> None:
    """Put the originals back."""
    for target in reversed(TARGETS):
        if target.name in _ORIGINALS:
            setattr(target.owner, target.attribute, _ORIGINALS.pop(target.name))
    _WRAPPERS.clear()


def _probe(target: Target, current: Callable[..., object]) -> None:
    """Call the (already identity-checked) wrapper with harmless arguments."""
    if target.owner is socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(PROBE_TIMEOUT)
            getattr(sock, target.attribute)(PROBE_ADDRESS)
        finally:
            sock.close()
    elif target.name == "socket.create_connection":
        current(PROBE_ADDRESS, timeout=PROBE_TIMEOUT)
    elif target.name == "socket.create_server":
        current(PROBE_ADDRESS)
    elif target.name == "subprocess.Popen":
        current([sys.executable, "-c", "pass"])
    elif target.name == "os.system":
        current("exit 0")
    else:
        current()


def check_target(target: Target) -> CheckResult:
    current = getattr(target.owner, target.attribute, None)
    wrapper = _WRAPPERS.get(target.name)
    if wrapper is None or current is not wrapper:
        return CheckResult(target.name, False, "FAIL: not wrapped by the guard (not called)")
    try:
        _probe(target, current)
    except GuardError:
        return CheckResult(target.name, True, "refused by the guard")
    except Exception as error:  # a wrapper always raises GuardError; anything else is a failure
        return CheckResult(target.name, False, f"FAIL: unexpected {type(error).__name__}")
    return CheckResult(target.name, False, "FAIL: the call was not refused")


def self_check() -> list[CheckResult]:
    """Which guarded calls are refused right now (one result per target)."""
    return [check_target(target) for target in TARGETS]


def rehearse() -> list[CheckResult]:
    """Run a fresh copy of this file through its whole life cycle and return its `self_check()`.

    pytest imports a `-p` plugin before coverage starts, so the session's own load is invisible to
    coverage; this second load is measured. The session guard is taken down for the duration and
    put back afterwards. `self_check()` never calls a target that is not wrapped, so no real socket
    or process call can happen in between.
    """
    was_installed = bool(_WRAPPERS)
    uninstall()
    try:
        fresh = runpy.run_path(__file__)
        fresh["pytest_configure"](None)
        try:
            fresh["install"]()  # idempotent
            results: list[CheckResult] = fresh["self_check"]()
        finally:
            fresh["pytest_unconfigure"](None)
            fresh["uninstall"]()  # idempotent
    finally:
        if was_installed:
            install()
    return results


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config: pytest.Config) -> None:
    install()


@pytest.hookimpl(trylast=True)
def pytest_unconfigure(config: pytest.Config) -> None:
    uninstall()

"""The mixed log of `examples/demo/` (PLAN.md section 2.9): all six classes plus benign traffic,
interleaved on one VULNERABLE app, generated like the class datasets (D18).

Nothing here is a new request: every one is picked by name from a class's attack or benign
scenarios. The benign sign-ins come before the guessing, because a success within ten minutes of a
burst at the same account is what WEBLAB-AUTH-002 flags (a false positive its writeup names).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime

from webseclab.classes.brute_force import scenarios as brute
from webseclab.classes.cmdi import scenarios as cmdi
from webseclab.classes.idor import scenarios as idor
from webseclab.classes.path_traversal import scenarios as path
from webseclab.classes.scenarios import Scenario
from webseclab.classes.sqli import scenarios as sqli
from webseclab.classes.xss import scenarios as xss

DEMO_START = datetime(2026, 11, 1, 8, 0, 0, tzinfo=UTC)
# The class datasets give the command-injection attacker and the invoice walker the same address;
# in one log they are two people.
WALKER_IP = "203.0.113.99"


def pick(scenarios: Sequence[Scenario], *names: str) -> tuple[Scenario, ...]:
    """The scenarios with these names, in the order named; each name must match exactly one."""
    chosen: list[Scenario] = []
    for name in names:
        found = [s for s in scenarios if s.name == name]
        if len(found) != 1:
            raise LookupError(f"{len(found)} scenarios named {name!r}")
        chosen.append(found[0])
    return tuple(chosen)


def _session(scenarios: Sequence[Scenario], session: str) -> tuple[Scenario, ...]:
    return tuple(s for s in scenarios if s.session == session)


def demo_attacks() -> tuple[Scenario, ...]:
    """The attack requests of the demo log, in log order."""
    return tuple(s for part, attack in _parts() if attack for s in part)


def demo_scenarios() -> tuple[Scenario, ...]:
    """Every request of the demo log, in order."""
    return tuple(s for part, _ in _parts() for s in part)


def _parts() -> list[tuple[tuple[Scenario, ...], bool]]:
    """(requests, is an attack) in log order."""
    walk = idor.CAMPAIGNS[0].requests
    return [
        (pick(sqli.BENIGN, "index", "lamp", "O'Brien", "union station"), False),
        (pick(xss.BENIGN, "alice", "<3", "Tom & Jerry", "first comment"), False),
        (pick(sqli.ATTACKS, "tautology", "union", "order-by-probe"), True),
        (pick(path.BENIGN, "readme", "report.final.v2.pdf", "notes..txt"), False),
        (pick(path.ATTACKS, "dot-dot-slash", "double-encoded-slash", "nul-truncation"), True),
        (pick(cmdi.BENIGN, "app host", "AT&T", "test-net-1"), False),
        (pick(xss.ATTACKS, "script-element", "img-onerror", "stored-script", "stored-img"), True),
        (_session(idor.BENIGN, "own-bob"), False),
        (pick(brute.BENIGN, "typo-1", "typo-2", "after-two-typos"), False),
        (pick(cmdi.ATTACKS, "semicolon", "pipe", "substitution"), True),
        (tuple(replace(s, client_ip=WALKER_IP) for s in walk), True),
        (pick(sqli.BENIGN, "desk", "missing page"), False),
        (pick(path.BENIGN, "catalog"), False),
        (brute.CAMPAIGNS[0].requests, True),
        (pick(sqli.BENIGN, "chair", "gnome"), False),
    ]

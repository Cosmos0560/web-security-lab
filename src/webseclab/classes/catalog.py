"""Every class with its two variants. `make_app` registers one variant of each."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from types import ModuleType

from webseclab.classes import ClassInfo, sqli
from webseclab.classes.scenarios import Scenario
from webseclab.classes.sqli import fixed as sqli_fixed
from webseclab.classes.sqli import scenarios as sqli_scenarios
from webseclab.classes.sqli import vulnerable as sqli_vulnerable
from webseclab.lab.state import AppState
from webseclab.wsgi.router import Route

RoutesFactory = Callable[[AppState], list[Route]]


@dataclass(frozen=True, slots=True)
class ClassEntry:
    info: ClassInfo
    vulnerable: ModuleType
    fixed: ModuleType
    attacks: tuple[Scenario, ...]
    attack_start: datetime
    benign: tuple[Scenario, ...]
    benign_start: datetime

    def routes_factory(self, *, vulnerable: bool) -> RoutesFactory:
        factory: RoutesFactory = (self.vulnerable if vulnerable else self.fixed).routes
        return factory


CLASSES: tuple[ClassEntry, ...] = (
    ClassEntry(
        sqli.INFO,
        sqli_vulnerable,
        sqli_fixed,
        sqli_scenarios.ATTACKS,
        sqli_scenarios.ATTACK_START,
        sqli_scenarios.BENIGN,
        sqli_scenarios.BENIGN_START,
    ),
)


def entry(class_id: str) -> ClassEntry:
    for item in CLASSES:
        if item.info.class_id == class_id:
            return item
    raise KeyError(class_id)

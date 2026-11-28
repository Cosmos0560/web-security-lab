"""Every class with its two variants. `make_app` registers one variant of each."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from types import ModuleType

from webseclab.classes import ClassInfo, path_traversal, sqli, xss
from webseclab.classes.path_traversal import fixed as path_fixed
from webseclab.classes.path_traversal import scenarios as path_scenarios
from webseclab.classes.path_traversal import vulnerable as path_vulnerable
from webseclab.classes.scenarios import Scenario
from webseclab.classes.sqli import fixed as sqli_fixed
from webseclab.classes.sqli import scenarios as sqli_scenarios
from webseclab.classes.sqli import vulnerable as sqli_vulnerable
from webseclab.classes.xss import fixed as xss_fixed
from webseclab.classes.xss import scenarios as xss_scenarios
from webseclab.classes.xss import vulnerable as xss_vulnerable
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
    ClassEntry(
        xss.INFO,
        xss_vulnerable,
        xss_fixed,
        xss_scenarios.ATTACKS,
        xss_scenarios.ATTACK_START,
        xss_scenarios.BENIGN,
        xss_scenarios.BENIGN_START,
    ),
    ClassEntry(
        path_traversal.INFO,
        path_vulnerable,
        path_fixed,
        path_scenarios.ATTACKS,
        path_scenarios.ATTACK_START,
        path_scenarios.BENIGN,
        path_scenarios.BENIGN_START,
    ),
)


def entry(class_id: str) -> ClassEntry:
    for item in CLASSES:
        if item.info.class_id == class_id:
            return item
    raise KeyError(class_id)

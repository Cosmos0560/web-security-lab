"""Every class with its two variants. `make_app` registers one variant of each."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from types import ModuleType

from webseclab.classes import ClassInfo, brute_force, cmdi, idor, path_traversal, sqli, xss
from webseclab.classes.brute_force import fixed as brute_fixed
from webseclab.classes.brute_force import scenarios as brute_scenarios
from webseclab.classes.brute_force import vulnerable as brute_vulnerable
from webseclab.classes.cmdi import fixed as cmdi_fixed
from webseclab.classes.cmdi import scenarios as cmdi_scenarios
from webseclab.classes.cmdi import vulnerable as cmdi_vulnerable
from webseclab.classes.idor import fixed as idor_fixed
from webseclab.classes.idor import scenarios as idor_scenarios
from webseclab.classes.idor import vulnerable as idor_vulnerable
from webseclab.classes.path_traversal import fixed as path_fixed
from webseclab.classes.path_traversal import scenarios as path_scenarios
from webseclab.classes.path_traversal import vulnerable as path_vulnerable
from webseclab.classes.scenarios import Evasion, Scenario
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
    evasions: tuple[Evasion, ...]
    evasion_start: datetime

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
        sqli_scenarios.EVASIONS,
        sqli_scenarios.EVASION_START,
    ),
    ClassEntry(
        xss.INFO,
        xss_vulnerable,
        xss_fixed,
        xss_scenarios.ATTACKS,
        xss_scenarios.ATTACK_START,
        xss_scenarios.BENIGN,
        xss_scenarios.BENIGN_START,
        xss_scenarios.EVASIONS,
        xss_scenarios.EVASION_START,
    ),
    ClassEntry(
        brute_force.INFO,
        brute_vulnerable,
        brute_fixed,
        brute_scenarios.ATTACKS,
        brute_scenarios.ATTACK_START,
        brute_scenarios.BENIGN,
        brute_scenarios.BENIGN_START,
        brute_scenarios.EVASIONS,
        brute_scenarios.EVASION_START,
    ),
    ClassEntry(
        idor.INFO,
        idor_vulnerable,
        idor_fixed,
        idor_scenarios.ATTACKS,
        idor_scenarios.ATTACK_START,
        idor_scenarios.BENIGN,
        idor_scenarios.BENIGN_START,
        idor_scenarios.EVASIONS,
        idor_scenarios.EVASION_START,
    ),
    ClassEntry(
        path_traversal.INFO,
        path_vulnerable,
        path_fixed,
        path_scenarios.ATTACKS,
        path_scenarios.ATTACK_START,
        path_scenarios.BENIGN,
        path_scenarios.BENIGN_START,
        path_scenarios.EVASIONS,
        path_scenarios.EVASION_START,
    ),
    ClassEntry(
        cmdi.INFO,
        cmdi_vulnerable,
        cmdi_fixed,
        cmdi_scenarios.ATTACKS,
        cmdi_scenarios.ATTACK_START,
        cmdi_scenarios.BENIGN,
        cmdi_scenarios.BENIGN_START,
        cmdi_scenarios.EVASIONS,
        cmdi_scenarios.EVASION_START,
    ),
)


def entry(class_id: str) -> ClassEntry:
    for item in CLASSES:
        if item.info.class_id == class_id:
            return item
    raise KeyError(class_id)

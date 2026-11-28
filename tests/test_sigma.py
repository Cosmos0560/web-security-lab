"""Sigma rules and the gate's validation configuration (PLAN.md D10, risk R3).

R3 answer (P2): pySigma 1.5.1's `attacktag` and `d3_fendtag` validators download the ATT&CK STIX
bundle and the D3FEND ontology from the internet on first use, so `sigma check` needs the network.
The gate passes `--validation-config sigma-validation.yml`, which runs every other validator. These
tests run under the pytest guard: if any configured validator tried to connect, it would fail.
"""

from __future__ import annotations

from pathlib import Path
from typing import cast

import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma.plugins import InstalledSigmaPlugins
from sigma.rule import SigmaRule
from sigma.validation import SigmaValidator
from sigma.validators.base import SigmaRuleValidator

REPO = Path(__file__).resolve().parent.parent
CONFIG = REPO / "sigma-validation.yml"
NETWORK_VALIDATORS = ("attacktag", "d3_fendtag")


def test_config_excludes_exactly_the_network_validators() -> None:
    config = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))
    assert config == {"validators": ["all", *(f"-{name}" for name in NETWORK_VALIDATORS)]}


@pytest.mark.reads_repository
def test_rules_validate_offline_with_the_gate_config() -> None:
    validators = InstalledSigmaPlugins.autodiscover().validators
    for name in (*NETWORK_VALIDATORS, "tag_format", "namespace_tag", "fieldname_logsource"):
        assert name in validators  # the config is not stale
    # The plugin registry holds validator classes; pySigma 1.5.1 annotates them as instances.
    classes = cast("dict[str, type[SigmaRuleValidator]]", validators)
    validator = SigmaValidator.from_yaml(CONFIG.read_text(encoding="utf-8"), classes)
    rule_files = sorted((REPO / "labs").glob("*/sigma/*.yml"))
    assert rule_files, "no Sigma rules found"
    collection = SigmaCollection.load_ruleset([str(path) for path in rule_files])
    rules = [rule for rule in collection.rules if isinstance(rule, SigmaRule)]
    assert len(rules) == len(rule_files)
    assert list(validator.validate_rules(iter(rules))) == []

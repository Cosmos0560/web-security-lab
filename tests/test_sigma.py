"""Sigma rules and the gate's validation configuration (PLAN.md D10, risk R3).

R3 answer (P2): pySigma 1.5.1's `attacktag` and `d3_fendtag` validators download the ATT&CK STIX
bundle and the D3FEND ontology from the internet on first use, so `sigma check` needs the network.
The gate passes `--validation-config sigma-validation.yml`, which runs every other validator. These
tests run under the pytest guard: if any configured validator tried to connect, it would fail.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import cast

import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.plugins import InstalledSigmaPlugins
from sigma.rule import SigmaRule
from sigma.validation import SigmaValidator
from sigma.validators.base import SigmaRuleValidator

from webseclab.classes.brute_force import detector as brute_force
from webseclab.classes.idor import detector as idor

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
    # A file may hold two documents: a base rule and its correlation (D8).
    documents = [
        document
        for path in rule_files
        for document in yaml.safe_load_all(path.read_text(encoding="utf-8"))
    ]
    rules = [rule for rule in collection.rules if isinstance(rule, SigmaRule)]
    correlations = [r for r in collection.rules if isinstance(r, SigmaCorrelationRule)]
    assert len(rules) + len(correlations) == len(documents)
    assert len(correlations) == sum("correlation" in document for document in documents) == 2
    # pySigma 1.5.1 annotates the argument as normal rules only; it validates correlations too.
    every = cast("Iterator[SigmaRule]", iter(collection.rules))
    assert list(validator.validate_rules(every)) == []


@pytest.mark.reads_repository
@pytest.mark.parametrize(
    ("path", "kind", "threshold", "span", "field"),
    [
        (
            "brute_force/sigma/weblab_auth_001.yml",
            "event_count",
            brute_force.THRESHOLD,
            brute_force.SPAN,
            None,
        ),
        ("idor/sigma/weblab_idor_002.yml", "value_count", idor.THRESHOLD, idor.SPAN, "cs-uri-stem"),
    ],
)
def test_correlation_rules_state_the_detectors_numbers(
    path: str, kind: str, threshold: int, span: timedelta, field: str | None
) -> None:
    base, rule = yaml.safe_load_all((REPO / "labs" / path).read_text(encoding="utf-8"))
    correlation = rule["correlation"]
    assert correlation["type"] == kind
    assert correlation["rules"] == [base["id"]]
    assert correlation["group-by"] == ["c-ip"]
    assert correlation["timespan"] == f"{int(span.total_seconds()) // 60}m"
    expected = {"gte": threshold} if field is None else {"gte": threshold, "field": field}
    assert correlation["condition"] == expected

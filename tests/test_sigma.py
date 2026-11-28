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
from sigma.backends.elasticsearch.elasticsearch_lucene import LuceneBackend
from sigma.backends.splunk.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.conversion.base import TextQueryBackend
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


# -- conversion (PLAN.md D10): Splunk and Lucene, no pipeline, in memory, nothing committed --------

BACKENDS: dict[str, type[TextQueryBackend]] = {"splunk": SplunkBackend, "lucene": LuceneBackend}
NO_CORRELATION = (NotImplementedError, "Backend does not support correlation rules")
Refusals = dict[str, tuple[type[Exception], str]]
AUTH = "brute_force/sigma/weblab_auth_001.yml"
CMDI = "cmdi/sigma/weblab_cmdi_001.yml"
IDOR = "idor/sigma/weblab_idor_002.yml"
PATH = "path_traversal/sigma/weblab_path_001.yml"
SQLI = "sqli/sigma/weblab_sqli_001.yml"
XSS = "xss/sigma/weblab_xss_001.yml"
# Every rule document by file and title, with the backends that refuse it and how. A refusal that
# is not listed here fails the test, and so does a listed one that stops happening.
RULES: dict[tuple[str, str], Refusals] = {
    (AUTH, "Failed login at the toy app"): {},
    (AUTH, "Repeated failed logins from one address"): {"lucene": NO_CORRELATION},
    (CMDI, "Command injection indicators in the query string"): {},
    (IDOR, "Invoice requested at the toy app"): {},
    (IDOR, "Invoice id enumeration from one address"): {"lucene": NO_CORRELATION},
    (PATH, "Path traversal indicators in the query string"): {},
    (SQLI, "SQL injection indicators in the search query string"): {},
    (XSS, "Reflected XSS indicators in the query string"): {},
}


def documents(path: str) -> list[dict[str, object]]:
    return list(yaml.safe_load_all((REPO / "labs" / path).read_text(encoding="utf-8")))


@pytest.mark.reads_repository
def test_the_conversion_table_lists_every_rule() -> None:
    found = {
        (path.relative_to(REPO / "labs").as_posix(), str(document["title"]))
        for path in (REPO / "labs").glob("*/sigma/*.yml")
        for document in documents(path.relative_to(REPO / "labs").as_posix())
    }
    assert found == set(RULES)


@pytest.mark.slow  # pySigma conversions of every rule
@pytest.mark.reads_repository
@pytest.mark.parametrize("backend", list(BACKENDS))
@pytest.mark.parametrize(("path", "title"), list(RULES), ids=[title for _, title in RULES])
def test_every_rule_converts_or_is_refused_as_listed(path: str, title: str, backend: str) -> None:
    (document,) = [d for d in documents(path) if d["title"] == title]
    # A correlation needs its base rule beside it; any other rule is converted on its own, because
    # pySigma emits nothing for a base rule that a correlation in the same collection refers to.
    chosen = documents(path) if "correlation" in document else [document]
    collection = SigmaCollection.from_yaml(yaml.safe_dump_all(chosen))
    converter = BACKENDS[backend]()
    refusal = RULES[path, title].get(backend)
    if refusal is not None:
        error, message = refusal
        with pytest.raises(error, match=message):
            converter.convert(collection)
        return
    (query,) = converter.convert(collection)
    assert isinstance(query, str)
    assert "cs-uri-" in query  # every rule here selects by the request target
    assert ("stats" in query) == ("correlation" in document)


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

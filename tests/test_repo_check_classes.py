"""repo_check per-class invariants (CLAUDE.md section 6 items 10 and 11, PLAN.md section 6.1
step 6): folder structure, README section order, id formats, Sigma metadata, the registry
cross-check and drift. Every check has a negative fixture; email-like strings are built from
fragments."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from scripts import repo_check
from scripts.repo_check import (
    CLASS_REQUIRED_FILES,
    CLASS_SECTIONS,
    SigmaMeta,
    check_class_readme,
    check_classes_present,
    check_correlation_references,
    check_drift,
    check_id_formats,
    check_registry,
    check_sigma_file,
    class_dirs,
    level2_headings,
)
from webseclab import artifacts
from webseclab.classes.brute_force.detector import SIGMA_BASE_ID as AUTH_BASE_ID
from webseclab.classes.brute_force.detector import SIGMA_RULE_ID as AUTH_RULE_ID
from webseclab.classes.cmdi.detector import SIGMA_RULE_ID as CMDI_RULE_ID
from webseclab.classes.idor.detector import SIGMA_BASE_ID as IDOR_BASE_ID
from webseclab.classes.idor.detector import SIGMA_RULE_ID as IDOR_RULE_ID
from webseclab.classes.path_traversal.detector import SIGMA_RULE_ID as PATH_RULE_ID
from webseclab.classes.sqli.detector import SIGMA_RULE_ID
from webseclab.classes.xss.detector import SIGMA_RULE_ID as XSS_RULE_ID
from webseclab.metrics.tables import BEGIN, END, OWASP_BEGIN, OWASP_END

REPO = Path(__file__).resolve().parent.parent
TEMPLATE = REPO / "docs" / "class-readme-template.md"

GOOD_README = (
    "# Example class\n\n"
    + "\n".join(f"## {name}\n\ntext\n" for name in CLASS_SECTIONS)
    + "\nPython detector vs Sigma rule: both read the query string.\n"
    "A03:2021 Injection, CWE-89, T1190 and T1059.007.\n"
)
GOOD_RULE = """\
title: t
id: 12de50b6-ea3b-4001-8f23-f972500a833e
status: experimental
description: d
author: web-security-lab
date: 2026-11-28
tags:
  - attack.initial-access
  - attack.t1190
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - "'--"
  keywords:
    - plain keyword
  condition: selection or keywords
fields:
  - c-ip
level: high
"""


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def messages(findings: list[repo_check.Finding]) -> str:
    return "\n".join(str(finding) for finding in findings)


# -- README -------------------------------------------------------------------------------------


def test_good_readme_passes() -> None:
    assert check_class_readme("labs/x/README.md", GOOD_README) == []


def test_template_lists_the_sections_in_order() -> None:
    names = [name for _, name in level2_headings(TEMPLATE.read_text(encoding="utf-8"))]
    assert names == list(CLASS_SECTIONS)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (GOOD_README.replace("## Tests\n", "## Testing\n"), "level-2 sections"),
        (GOOD_README.replace("## Log samples\n\ntext\n", ""), "level-2 sections"),
        (GOOD_README + "\n## Extra\n", "level-2 sections"),
        (GOOD_README.replace("# Example class\n", "Example\n"), "level-1 title"),
        (GOOD_README.replace("Python detector vs Sigma rule:", "Coverage:"), "missing the"),
        ("# x\n", "level-2 sections"),
    ],
)
def test_bad_readmes(text: str, expected: str) -> None:
    assert expected in messages(check_class_readme("labs/x/README.md", text))


def test_headings_inside_code_fences_do_not_count() -> None:
    text = GOOD_README.replace("## Tests\n", "## Tests\n\n```\n## not a heading\n```\n")
    assert check_class_readme("labs/x/README.md", text) == []


@pytest.mark.parametrize(
    "text",
    ["A3:2021", "A11:2021", "A03:2017", "CWE-abc", "CWE-0", "T119", "T1190.1", "T11900"],
)
def test_bad_id_formats(text: str) -> None:
    assert [f.check for f in check_id_formats("labs/x/README.md", text)] == ["id-format"]


@pytest.mark.parametrize(
    "text", ["A01:2021 and A10:2021", "CWE-89, CWE-1336.", "T1190, T1059.007", "AT&T", "Tea"]
)
def test_good_id_formats(text: str) -> None:
    assert check_id_formats("labs/x/README.md", text) == []


# -- Sigma metadata -----------------------------------------------------------------------------


def test_good_rule_passes() -> None:
    findings, metas = check_sigma_file("r.yml", GOOD_RULE)
    assert findings == []
    assert metas == [SigmaMeta("r.yml", SIGMA_RULE_ID, frozenset({"t1190"}))]


EMAIL_AUTHOR = "someone" + "@" + "example" + ".com"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (GOOD_RULE.replace("title: t\n", ""), "missing `title`"),
        (GOOD_RULE.replace("id: 12de50b6", "id: XYZ"), "lowercase UUID"),
        (GOOD_RULE.replace("category: webserver", "category: proxy"), "category: webserver"),
        (
            GOOD_RULE.replace("  category: webserver\n", "  category: webserver\n  product: x\n"),
            "only `category`",
        ),
        (GOOD_RULE.replace("cs-uri-query|contains", "Image|endswith"), "`Image` is not"),
        (GOOD_RULE.replace("  - c-ip\n", "  - Origin\n"), "`fields` entry `Origin`"),
        (GOOD_RULE.replace("author: web-security-lab", f"author: {EMAIL_AUTHOR}"), "author"),
        (GOOD_RULE.replace("level: high", "level: severe"), "`level` must be"),
        (GOOD_RULE.replace("attack.initial-access", "attack.initial_access"), "neither"),
        (GOOD_RULE.replace("  - attack.t1190\n", ""), "technique tag"),
        # Malformed technique ids next to a good one: only the bad tag is reported.
        *(
            (
                GOOD_RULE.replace("  - attack.t1190\n", f"  - attack.t1190\n  - attack.{bad}\n"),
                f"ATT&CK tag `attack.{bad}` is neither a technique id nor a tactic name",
            )
            for bad in ("t119", "t11900", "t1190.1")
        ),
    ],
)
def test_bad_rules(text: str, expected: str) -> None:
    findings, _ = check_sigma_file("r.yml", text)
    assert expected in messages(findings)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a: [", "invalid YAML"),
        ("- a\n", "mapping"),
        ("", "mapping"),
        (GOOD_RULE + "---\n- a\n", "mapping"),
    ],
)
def test_unreadable_rules(text: str, expected: str) -> None:
    findings, metas = check_sigma_file("r.yml", text)
    assert expected in messages(findings)
    assert metas == []


def test_a_non_list_fields_value_is_reported() -> None:
    findings, _ = check_sigma_file("r.yml", GOOD_RULE.replace("fields:\n  - c-ip\n", "fields: x\n"))
    assert "`fields` entry `x`" in messages(findings)


# -- Sigma correlation rules (D8) ---------------------------------------------------------------

CORRELATION_ID = "0b6e41d2-7f93-4a58-9c2d-5e81a3f6b704"
GOOD_CORRELATION = f"""\
title: c
id: {CORRELATION_ID}
status: experimental
description: d
author: web-security-lab
date: 2026-11-28
tags:
  - attack.t1190
correlation:
  type: value_count
  rules:
    - {SIGMA_RULE_ID}
  group-by:
    - c-ip
  timespan: 5m
  condition:
    field: cs-uri-stem
    gte: 20
level: high
"""
TWO_DOCUMENTS = GOOD_RULE + "---\n" + GOOD_CORRELATION


def test_good_correlation_passes() -> None:
    findings, metas = check_sigma_file("r.yml", TWO_DOCUMENTS)
    assert findings == []
    assert metas[1] == SigmaMeta(
        "r.yml", CORRELATION_ID, frozenset({"t1190"}), True, (SIGMA_RULE_ID,)
    )
    assert check_correlation_references(metas) == []
    event_count = GOOD_CORRELATION.replace("value_count", "event_count").replace(
        "    field: cs-uri-stem\n", ""
    )
    assert check_sigma_file("r.yml", event_count)[0] == []


def correlation(old: str, new: str) -> str:
    assert old in GOOD_CORRELATION
    return GOOD_CORRELATION.replace(old, new, 1)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (correlation("title: c\n", ""), "missing `title`"),
        (correlation("level: high\n", ""), "missing `level`"),
        (correlation(f"id: {CORRELATION_ID}", "id: not-a-uuid"), "lowercase UUID"),
        (correlation("author: web-security-lab", f"author: {EMAIL_AUTHOR}"), "author"),
        (correlation("attack.t1190", "attack.initial-access"), "technique tag"),
        (correlation("attack.t1190", "attack.t119"), "neither"),
        (correlation("level: high", "level: severe"), "`level` must be"),
        (GOOD_CORRELATION + "logsource:\n  category: webserver\n", "has no `logsource`"),
        (GOOD_CORRELATION + "detection:\n  condition: a\n", "has no `detection`"),
        (GOOD_CORRELATION + "fields:\n  - Origin\n", "`fields` entry `Origin`"),
        (correlation("type: value_count", "type: temporal"), "`type` must be one of"),
        # Not supported by the pinned Splunk backend (P5), so no rule may use it.
        (correlation("type: value_count", "type: temporal_ordered"), "`type` must be one of"),
        (correlation("type: value_count", "type: [a]"), "`type` must be one of"),
        (correlation("  type: value_count\n", ""), "is missing `type`"),
        (
            correlation("  timespan: 5m\n", "  timespan: 5m\n  generate: true\n"),
            "unexpected key `generate`",
        ),
        (correlation(f"rules:\n    - {SIGMA_RULE_ID}", "rules: []"), "non-empty list of rule"),
        (correlation(f"  rules:\n    - {SIGMA_RULE_ID}\n", ""), "is missing `rules`"),
        (correlation("group-by:\n    - c-ip", "group-by: c-ip"), "`group-by` must be"),
        (correlation("    - c-ip", "    - session_id"), "`group-by` field `session_id`"),
        (correlation("    - c-ip", "    - {a: b}"), "not in the webserver taxonomy"),
        (correlation("timespan: 5m", "timespan: five"), "`timespan` must be"),
        (correlation("timespan: 5m", "timespan: 0m"), "`timespan` must be"),
        (correlation("field: cs-uri-stem", "field: invoice_id"), "`condition.field` `invoice_id`"),
        (correlation("    field: cs-uri-stem\n", ""), "`condition.field` `None`"),
        (correlation("type: value_count", "type: event_count"), "only value_count takes"),
        (correlation("    gte: 20\n", ""), "needs operators"),
        (correlation("gte: 20", "atleast: 20"), "needs operators"),
        (correlation("gte: 20", "gte: many"), "`condition.gte` must be a positive integer"),
        (correlation("gte: 20", "gte: 0"), "`condition.gte` must be a positive integer"),
        (correlation("gte: 20", "gte: true"), "`condition.gte` must be a positive integer"),
        (
            correlation("condition:\n    field: cs-uri-stem\n    gte: 20", "condition: x"),
            "`condition` must be a mapping",
        ),
        (
            GOOD_CORRELATION.split("correlation:\n")[0] + "correlation: x\nlevel: high\n",
            "`correlation` must be a mapping",
        ),
    ],
)
def test_bad_correlations(text: str, expected: str) -> None:
    findings, _ = check_sigma_file("r.yml", text)
    assert expected in messages(findings)


def test_a_correlation_must_refer_to_an_existing_normal_rule() -> None:
    _, alone = check_sigma_file("r.yml", GOOD_CORRELATION)
    assert "unknown rule id" in messages(check_correlation_references(alone))
    # Referring to a correlation (here: itself) is not referring to a rule.
    _, selfish = check_sigma_file("r.yml", correlation(SIGMA_RULE_ID, CORRELATION_ID))
    assert "unknown rule id" in messages(check_correlation_references(selfish))


def test_normal_rules_are_not_loosened_by_the_correlation_checks() -> None:
    # Adding a `correlation` key does not turn off the checks a normal rule has: it is then refused
    # for still having a logsource and a detection.
    text = GOOD_RULE + "correlation:\n  type: event_count\n"
    findings, _ = check_sigma_file("r.yml", text)
    assert "has no `logsource`" in messages(findings)
    assert "has no `detection`" in messages(findings)


def test_dangling_and_duplicate_ids_across_class_folders(tmp_path: Path) -> None:
    make_class(tmp_path, "one", TWO_DOCUMENTS)
    make_class(tmp_path, "two", GOOD_CORRELATION.replace(SIGMA_RULE_ID, XSS_RULE_ID))
    code, text = run_main(tmp_path)
    assert code == 1
    assert "labs/two/sigma/rule.yml:0: sigma-meta: correlation refers to unknown rule id" in text
    assert "sigma-meta: duplicate id, also in labs/one/sigma/rule.yml" in text


def test_references_urls_are_allowed_in_every_document_of_a_rule_file() -> None:
    # Built from parts: tests/ itself holds synthetic data only (D21).
    url = "https://" + "attack.mitre" + ".org/techniques/T1190/"
    link = f"references:\n  - {url}\n"
    text = GOOD_RULE + link + "---\n" + GOOD_CORRELATION + link
    assert repo_check.check_text("labs/x/sigma/r.yml", text) == []
    elsewhere = text.replace("description: d\n", f"description: {url}\n")
    assert [f.check for f in repo_check.check_text("labs/x/sigma/r.yml", elsewhere)] == [
        "domain",
        "domain",
    ]


# -- folders ------------------------------------------------------------------------------------


def make_class(root: Path, name: str = "demo", rule: str = GOOD_RULE) -> None:
    for required in CLASS_REQUIRED_FILES:
        write(root / "labs" / name / required, GOOD_README if required == "README.md" else "x\n")
    write(root / "labs" / name / "sigma" / "rule.yml", rule)


def run_main(root: Path) -> tuple[int, str]:
    out = io.StringIO()
    return repo_check.main(["--root", str(root)], out=out), out.getvalue()


def test_class_dirs() -> None:
    assert class_dirs(["labs/.gitkeep", "labs/a/x", "labs/a/b/c", "src/a/b"]) == ["labs/a"]


def test_clean_class_folder(tmp_path: Path) -> None:
    write(tmp_path / "README.md", repo_check.README_WARNING + "\n")
    write(tmp_path / "pyproject.toml", '[project]\nname = "x"\ndependencies = []\n')
    make_class(tmp_path)
    code, text = run_main(tmp_path)
    assert (code, text.splitlines()[-1]) == (0, "repo_check: 12 files, 0 findings")


@pytest.mark.parametrize("name", ["logs/evasion.access.log", "logs/evasion.app.jsonl"])
def test_a_class_without_its_evasion_set_is_refused(tmp_path: Path, name: str) -> None:
    make_class(tmp_path)
    (tmp_path / "labs/demo" / name).unlink()
    code, text = run_main(tmp_path)
    assert code == 1
    assert f"labs/demo:0: class-structure: missing `{name}`" in text


def test_missing_class_files_and_duplicate_rule_ids(tmp_path: Path) -> None:
    make_class(tmp_path, "one")
    make_class(tmp_path, "two")
    (tmp_path / "labs/one/fix.diff").unlink()
    (tmp_path / "labs/one/sigma/rule.yml").unlink()
    write(tmp_path / "labs/three/README.md", GOOD_README)
    code, text = run_main(tmp_path)
    assert code == 1
    assert "labs/one:0: class-structure: missing `fix.diff`" in text
    assert "labs/one:0: class-structure: missing `sigma/*.yml`" in text
    assert "labs/three:0: class-structure: missing `logs/attack.access.log`" in text
    make_class(tmp_path, "one")
    code, text = run_main(tmp_path)
    assert "sigma-meta: duplicate id, also in labs/one/sigma/rule.yml" in text


# -- checks that need this repository's package -------------------------------------------------


def test_is_this_repository(tmp_path: Path) -> None:
    assert repo_check.is_this_repository(REPO)
    assert not repo_check.is_this_repository(tmp_path)


OTHER_RULES = (
    SigmaMeta("x.yml", XSS_RULE_ID, frozenset({"t1189", "t1059.007"})),
    SigmaMeta("p.yml", PATH_RULE_ID, frozenset({"t1190", "t1083"})),
    SigmaMeta("a.yml", AUTH_RULE_ID, frozenset({"t1110.001", "t1110.003"}), True, (AUTH_BASE_ID,)),
    SigmaMeta("a.yml", AUTH_BASE_ID, frozenset({"t1110.001", "t1110.003"})),
    SigmaMeta("i.yml", IDOR_RULE_ID, frozenset({"t1190"}), True, (IDOR_BASE_ID,)),
    SigmaMeta("i.yml", IDOR_BASE_ID, frozenset({"t1190"})),
    SigmaMeta("c.yml", CMDI_RULE_ID, frozenset({"t1190", "t1059.004"})),
)


def test_registry_cross_check() -> None:
    good = SigmaMeta("r.yml", SIGMA_RULE_ID, frozenset({"t1190"}))
    assert check_registry([good, *OTHER_RULES]) == []
    wrong = check_registry([SigmaMeta("r.yml", SIGMA_RULE_ID, frozenset({"t1059"})), *OTHER_RULES])
    assert "ATT&CK tags ['t1059'] differ from WEBLAB-SQLI-001's ['t1190']" in messages(wrong)
    missing = check_registry(OTHER_RULES)
    assert f"WEBLAB-SQLI-001: Sigma rule {SIGMA_RULE_ID} not found" in messages(missing)


def test_a_correlation_rule_must_carry_the_detectors_tags() -> None:
    good = SigmaMeta("r.yml", SIGMA_RULE_ID, frozenset({"t1190"}))
    others = [meta for meta in OTHER_RULES if meta.rule_id != IDOR_RULE_ID]
    wrong = SigmaMeta("i.yml", IDOR_RULE_ID, frozenset({"t1083"}), True, (IDOR_BASE_ID,))
    assert "differ from WEBLAB-IDOR-002's ['t1190']" in messages(
        check_registry([good, *others, wrong])
    )


def test_every_catalog_class_needs_a_folder() -> None:
    names = ("sqli", "xss", "brute_force", "idor", "path_traversal", "cmdi")
    folders = [f"labs/{name}/README.md" for name in names]
    assert check_classes_present(folders) == []
    assert "catalog class has no folder" in messages(check_classes_present([]))
    (finding,) = check_classes_present(folders[:-1])
    assert finding.path == "labs/cmdi"


@pytest.mark.slow  # regenerates every dataset several times
def test_drift_findings_name_the_command(tmp_path: Path) -> None:
    write(tmp_path / "README.md", f"# x\n{BEGIN}\n{END}\n{OWASP_BEGIN}\n{OWASP_END}\n")
    for relative, text in artifacts.generated_files(tmp_path).items():
        write(tmp_path / relative, text)
    assert check_drift(tmp_path) == []
    document = tmp_path / "docs/owasp-mapping.md"
    generated = document.read_text(encoding="utf-8")
    write(document, generated.replace("CWE-89", "CWE-79"))
    assert messages(check_drift(tmp_path)) == (
        "docs/owasp-mapping.md:0: drift: differs from a fresh regeneration; run "
        "`webseclab eval --write-readme`"
    )
    write(document, generated)
    write(tmp_path / "labs/sqli/fix.diff", "edited\n")
    assert messages(check_drift(tmp_path)) == (
        "labs/sqli/fix.diff:0: drift: differs from a fresh regeneration; run `webseclab diff`"
    )
    write(tmp_path / "README.md", "# no markers\n")
    assert "README.md:0: drift: README.md needs exactly one" in messages(check_drift(tmp_path))

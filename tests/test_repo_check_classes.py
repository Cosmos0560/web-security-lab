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
    check_drift,
    check_id_formats,
    check_registry,
    check_sigma_rule,
    class_dirs,
    level2_headings,
)
from webseclab import artifacts
from webseclab.classes.path_traversal.detector import SIGMA_RULE_ID as PATH_RULE_ID
from webseclab.classes.sqli.detector import SIGMA_RULE_ID
from webseclab.classes.xss.detector import SIGMA_RULE_ID as XSS_RULE_ID
from webseclab.metrics.tables import BEGIN, END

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
    findings, meta = check_sigma_rule("r.yml", GOOD_RULE)
    assert findings == []
    assert meta == SigmaMeta("r.yml", SIGMA_RULE_ID, frozenset({"t1190"}))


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
    findings, _ = check_sigma_rule("r.yml", text)
    assert expected in messages(findings)


@pytest.mark.parametrize(("text", "expected"), [("a: [", "invalid YAML"), ("- a\n", "mapping")])
def test_unreadable_rules(text: str, expected: str) -> None:
    findings, meta = check_sigma_rule("r.yml", text)
    assert expected in messages(findings)
    assert meta is None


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
    assert (code, text.splitlines()[-1]) == (0, "repo_check: 10 files, 0 findings")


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
)


def test_registry_cross_check() -> None:
    good = SigmaMeta("r.yml", SIGMA_RULE_ID, frozenset({"t1190"}))
    assert check_registry([good, *OTHER_RULES]) == []
    wrong = check_registry([SigmaMeta("r.yml", SIGMA_RULE_ID, frozenset({"t1059"})), *OTHER_RULES])
    assert "ATT&CK tags ['t1059'] differ from WEBLAB-SQLI-001's ['t1190']" in messages(wrong)
    missing = check_registry(OTHER_RULES)
    assert f"WEBLAB-SQLI-001: Sigma rule {SIGMA_RULE_ID} not found" in messages(missing)


def test_every_catalog_class_needs_a_folder() -> None:
    folders = [f"labs/{name}/README.md" for name in ("sqli", "xss", "path_traversal")]
    assert check_classes_present(folders) == []
    assert "catalog class has no folder" in messages(check_classes_present([]))
    (finding,) = check_classes_present(folders[:2])
    assert finding.path == "labs/path_traversal"


def test_drift_findings_name_the_command(tmp_path: Path) -> None:
    write(tmp_path / "README.md", f"# x\n{BEGIN}\n{END}\n")
    for relative, text in artifacts.generated_files(tmp_path).items():
        write(tmp_path / relative, text)
    assert check_drift(tmp_path) == []
    write(tmp_path / "labs/sqli/fix.diff", "edited\n")
    assert messages(check_drift(tmp_path)) == (
        "labs/sqli/fix.diff:0: drift: differs from a fresh regeneration; run `webseclab diff`"
    )
    write(tmp_path / "README.md", "# no markers\n")
    assert "README.md:0: drift: README.md needs exactly one" in messages(check_drift(tmp_path))

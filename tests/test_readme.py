"""The documents point at things that exist: every row of the README's claim table names a test
that is really there, and every relative link resolves, anchors included."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
CLAIMS = "## Claims and the tests that prove them"
TEST_REFERENCE = re.compile(r"`(tests/test_[a-z_]+\.py)::(test_[a-z0-9_]+)`")
LINK = re.compile(r"\]\(([^)\s]+)\)")
DOCUMENTS = (
    "README.md",
    "THREAT_MODEL.md",
    "CHANGELOG.md",
    "SECURITY.md",
    "labs/sqli/README.md",
    "labs/xss/README.md",
    "labs/brute_force/README.md",
    "labs/idor/README.md",
    "labs/path_traversal/README.md",
    "labs/cmdi/README.md",
)


def read(relative: str) -> str:
    return (REPO / relative).read_text(encoding="utf-8")


def claim_rows() -> list[str]:
    section = read("README.md").split(f"\n{CLAIMS}\n", 1)[1].split("\n## ", 1)[0]
    rows = [line for line in section.splitlines() if line.startswith("|")]
    return rows[2:]  # without the header and the separator


def anchors(text: str) -> set[str]:
    """The anchors GitHub makes from the headings."""
    headings = re.findall(r"^#{1,6} (.+)$", text, re.MULTILINE)
    return {re.sub(r"[^a-z0-9 -]", "", h.lower()).replace(" ", "-") for h in headings}


@pytest.mark.reads_repository
def test_every_claim_points_to_a_test_that_exists() -> None:
    rows = claim_rows()
    assert len(rows) >= 25
    for row in rows:
        references = TEST_REFERENCE.findall(row)
        assert references, row
        for path, name in references:
            assert re.search(rf"^def {name}\(", read(path), re.MULTILINE), f"{path}::{name}"


@pytest.mark.reads_repository
@pytest.mark.parametrize("document", DOCUMENTS)
def test_every_relative_link_resolves(document: str) -> None:
    for target in LINK.findall(read(document)):
        if "://" in target:
            continue
        path, _, anchor = target.partition("#")
        found = (REPO / document).parent / path if path else REPO / document
        assert found.exists(), target
        if anchor:
            assert anchor in anchors(found.read_text(encoding="utf-8")), target


@pytest.mark.reads_repository
def test_the_readme_summarizes_the_limits_of_every_class() -> None:
    text = read("README.md")
    for document in DOCUMENTS:
        if document.startswith("labs/"):
            assert f"({document}#what-it-cant-do)" in text, document


def test_anchors_follow_github() -> None:
    assert anchors("# A\n## What it can't do\n## (g) X-y") == {"a", "what-it-cant-do", "g-x-y"}

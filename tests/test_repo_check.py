"""repo_check (CLAUDE.md section 6): one negative fixture per invariant, allowed near-misses, and
a run over the real repository. Forbidden strings are assembled from fragments at runtime so that
this file itself stays clean."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from scripts import repo_check
from scripts.repo_check import (
    check_doc_versions,
    check_name,
    check_placeholders,
    check_pyproject,
    check_text,
    list_files,
    parse_gitignore,
)

REPO = Path(__file__).resolve().parent.parent
AT = "@"
DOT = "."
HTTPS = "https:" + "//"


def checks(path: str, text: str) -> set[str]:
    return {finding.check for finding in check_text(path, text)}


# -- per-file checks: negatives -----------------------------------------------------------------

NEGATIVES = [
    ("email", "docs/a.md", "mail me: dev" + AT + "example" + DOT + "com"),
    ("email", "src/m.py", "x = 'a.b+c" + AT + "sub.example" + DOT + "org'"),
    ("secret", "docs/a.md", "-----BEGIN " + "RSA PRIVATE KEY-----"),
    ("secret", "docs/a.md", "-----BEGIN " + "PRIVATE KEY-----"),
    ("secret", "src/m.py", "k = 'AKIA" + "ABCDEFGHIJKLMNOP'"),
    ("secret", "src/m.py", "t = 'ghp_" + "a" * 36 + "'"),
    ("secret", "src/m.py", "t = 'github_pat_" + "b" * 30 + "'"),
    ("secret", "src/m.py", "t = 'xoxb-" + "1234567890ab'"),
    ("secret", "src/m.py", "t = 'AIza" + "c" * 35 + "'"),
    ("secret", "src/m.py", "t = 'sk_live_" + "d" * 24 + "'"),
    ("secret", "src/m.py", "t = 'sk-" + "ant-" + "e" * 30 + "'"),
    ("secret", "src/m.py", "t = 'eyJ" + "f" * 12 + ".eyJ" + "g" * 12 + "." + "h" * 12 + "'"),
    ("secret", "config/app.yml", "password: " + "hunter2hunter2"),
    ("secret", "docs/a.md", "API_KEY=" + "0123456789abcdef"),
    ("profile-path", "docs/a.md", "see C:" + "\\Users\\someone\\x"),
    ("profile-path", "docs/a.md", "see c:" + "/users/someone/x"),
    ("profile-path", "docs/a.md", "see /mnt/c/" + "Users/someone/x"),
    ("profile-path", "docs/a.md", "see /c/" + "Users/someone/x"),
    ("characters", "docs/a.md", "bidi \u202e here"),
    ("characters", "docs/a.md", "zero\u200bwidth"),
    ("characters", "docs/a.md", "\ufeffbom"),
    ("characters", "docs/a.md", "bell \x07"),
    ("characters", "docs/a.md", "c1 \x85"),
    ("line-endings", "docs/a.md", "one\r\ntwo\n"),
    ("ip-range", "src/m.py", "ip = '8.8" + ".8.8'"),
    ("ip-range", "docs/a.md", "from 10.0" + ".0.1 today"),
    ("ip-range", "docs/a.md", "192.0.3" + ".1 is next door"),
    ("ip-range", "docs/a.md", "v6 fe80" + "::1 here"),
    ("ip-range", "docs/a.md", "v6 2001:db9" + "::1 here"),
    ("domain", "src/m.py", "u = '" + HTTPS + "evil" + DOT + "net/'"),
    ("domain", "src/m.py", "u = '" + HTTPS + "localhost/'"),
    ("domain", "tests/t.py", "host = 'webseclab" + DOT + "com'"),
    ("domain", "labs/sqli/logs/a.log", "ref " + HTTPS + "www.owasp" + DOT + "org/x"),
    # D21 owner decision (P2 review): a class README may link to the D21 hosts, only to those;
    # other files under labs/ stay synthetic-only.
    ("domain", "labs/sqli/README.md", "[x](" + HTTPS + "pypi" + DOT + "org/x)"),
    ("domain", "labs/sqli/README.md", "[x](" + HTTPS + "www.owasp" + DOT + "org/x)"),
    ("domain", "labs/sqli/notes.md", "[x](" + HTTPS + "owasp" + DOT + "org/x)"),
    ("domain", "labs/sqli/sigma/r.yml", "ref: " + HTTPS + "owasp" + DOT + "org/x"),
    ("domain", "labs/README.md", "[x](" + HTTPS + "owasp" + DOT + "org/x)"),
    ("domain", "labs/sqli/logs/README.md", "[x](" + HTTPS + "owasp" + DOT + "org/x)"),
    ("domain", "docs/a.md", "[x](" + HTTPS + "pypi" + DOT + "org/project/x)"),
    ("domain", "docs/a.md", "[x](" + HTTPS + "www.owasp" + DOT + "org/)"),
    ("domain", "scripts/x.py", "u = '" + HTTPS + "evil" + DOT + "io/'"),
    ("placeholder", "docs/a.md", "TO" + "DO: write this"),
    ("placeholder", "docs/a.md", "tb" + "d later"),
    ("placeholder", "notes.txt", "FIX" + "ME"),
    ("placeholder", "docs/a.md", "name: <" + "your name>"),
    ("placeholder", "docs/a.md", "<" + "placeholder>"),
    ("placeholder", "docs/a.md", "<" + "Insert date here>"),
    ("placeholder", "docs/a.md", "<" + "fill_me>"),
    ("placeholder", "docs/a.md", "<" + "project name>"),
    ("placeholder", "docs/prompts/p2.yml", "<" + "phase name>"),
    ("platform", "labs/xss/README.md", "from Port" + "Swigger"),
    ("platform", "tests/t.py", "x = 'oast" + "ify'"),
    ("platform", "src/m.py", "# like try" + "hackme"),
    ("platform", "examples/demo/a.log", "dv" + "wa"),
]


@pytest.mark.parametrize(("check", "path", "text"), NEGATIVES)
def test_negative_fixtures_are_caught(check: str, path: str, text: str) -> None:
    assert check in checks(path, text), (path, text)


NEAR_MISSES = [
    ("docs/a.md", "decorators: @pytest.mark.slow and actions/checkout@3d3c42e5"),
    ("docs/a.md", "user" + AT + "localhost-without-tld"),
    ("src/m.py", "password = 'not-checked-in-python-source'"),
    ("docs/a.md", "password reset flows are described below"),
    ("docs/a.md", "C:\\Studies\\Projects\\web-security-lab"),
    ("docs/a.md", "tab\there and a lone \r carriage return"),
    ("src/m.py", "ip = '203.0.113.7'; net = '198.51.100.0/24'; a = '192.0.2.255'"),
    ("docs/a.md", "versions 6.0.12.20261103 and 3.11.15 and 1.2.3"),
    ("docs/a.md", "999.1.1.1 is not an address at all"),
    ("docs/a.md", "v6 2001:db8::7 and 2001:db8::/32"),
    ("docs/a.md", "at 09:00:05 and HH:MM:SS"),
    ("src/m.py", "every_other = items[1::2]"),
    ("src/m.py", "u = 'https://webseclab.test/x'; e = 'https://evil.example.com'"),
    ("src/m.py", "u = 'http://[2001:db8::1]:80/' + f'https://{host}/'"),
    ("tests/t.py", "files: formats.py ci.yml README.md pyproject.toml detector.info"),
    (
        "docs/a.md",
        "[OWASP]("
        + HTTPS
        + "owasp"
        + DOT
        + "org/Top10/), "
        + HTTPS
        + "attack.mitre"
        + DOT
        + "org/x",
    ),
    ("docs/a.md", "bare pypi" + DOT + "org outside synthetic data"),
    (
        "labs/sqli/README.md",
        "[A03]("
        + HTTPS
        + "owasp"
        + DOT
        + "org/Top10/A03_2021-Injection/), [CWE-89]("
        + HTTPS
        + "cwe.mitre"
        + DOT
        + "org/data/definitions/89.html), [T1190]("
        + HTTPS
        + "attack.mitre"
        + DOT
        + "org/techniques/T1190/)",
    ),
    ("docs/a.md", "a to-do list, to-be-decided, fix-me, todos, tbdx"),
    ("docs/a.md", "labs/<class>/, <int:name>, x < y > z, <script>, <img src=x>"),
    ("scripts/x.md", "from Port" + "Swigger docs (outside the synthetic dirs)"),
    ("src/m.py", "# TO" + "DO markers are only checked in docs"),
]


@pytest.mark.parametrize(("path", "text"), NEAR_MISSES)
def test_near_misses_pass(path: str, text: str) -> None:
    assert check_text(path, text) == [], (path, text)


# -- D21 hosts in Sigma `references:` (owner decision, P2 deviation 7) --------------------------

RULE_PATH = "labs/xss/sigma/r.yml"
DOC_URL = HTTPS + "owasp" + DOT + "org/x"
OTHER_URL = HTTPS + "pypi" + DOT + "org/x"


@pytest.mark.parametrize(
    "text",
    [
        f"references:\n  - {DOC_URL}\n  - {HTTPS}attack.mitre{DOT}org/techniques/T1190/\n",
        f'title: t\nreferences:\n  - "{DOC_URL}"\nlevel: high\n',
        f"references: ['{DOC_URL}']\n",
    ],
)
def test_documentation_hosts_pass_inside_sigma_references(text: str) -> None:
    assert check_text(RULE_PATH, text) == []


@pytest.mark.parametrize(
    ("path", "text"),
    [
        (RULE_PATH, f"description: see {DOC_URL}\n"),
        (RULE_PATH, f"falsepositives:\n  - {DOC_URL}\n"),
        (RULE_PATH, f"title: {DOC_URL}\nreferences:\n  - {DOC_URL}\n"),
        (RULE_PATH, f"references:\n  - {DOC_URL}\nfalsepositives:\n  - {DOC_URL}\n"),
        (RULE_PATH, f"references: {DOC_URL}\n"),  # a string, not a list
        (RULE_PATH, f"related:\n  references:\n    - {DOC_URL}\n"),  # not top level
        (RULE_PATH, f"references:\n  - id: {DOC_URL}\n"),  # not a plain item
        (RULE_PATH, f"references:\n  # {DOC_URL}\n  - x\n"),  # a comment
        (RULE_PATH, f"references:\n  - {OTHER_URL}\n"),  # not a D21 host
        (RULE_PATH, f"references:\n  - {DOC_URL}\nbroken: [\n"),  # unparseable YAML
        (RULE_PATH, f"- {DOC_URL}\n"),  # not a mapping
        ("labs/xss/notes.yml", f"references:\n  - {DOC_URL}\n"),  # not a Sigma rule
    ],
)
def test_documentation_hosts_are_refused_elsewhere_in_yaml(path: str, text: str) -> None:
    assert "domain" in checks(path, text), text


def test_finding_line_numbers_and_text() -> None:
    address = "10.1" + ".2.3"
    (finding,) = check_text("docs/a.md", f"ok\nok\nhost {address}\n")
    assert finding.line == 3
    assert str(finding) == f"docs/a.md:3: ip-range: IPv4 {address} is not RFC 5737"


def test_platform_name_is_reported_each_time() -> None:
    word = "hack" + "thebox"
    findings = check_text("labs/a.md", f"{word} and {word.upper()}")
    assert [finding.check for finding in findings] == ["platform", "platform"]


@pytest.mark.parametrize(
    "path",
    [".env", "config/.env.local", "keys/server.pem", "deploy.key", "id_rsa", "a/.pypirc"],
)
def test_key_and_env_files_are_refused(path: str) -> None:
    assert [finding.check for finding in check_name(path)] == ["secret-file"]


@pytest.mark.parametrize("path", ["environment.md", "keyboard.py", "docs/key-ideas.md", ".envrc"])
def test_ordinary_names_pass(path: str) -> None:
    assert check_name(path) == []


def test_placeholder_check_reports_positions() -> None:
    findings = check_placeholders("p.md", "line\n<" + "your value>")
    assert [(finding.line, finding.check) for finding in findings] == [(2, "placeholder")]


# -- repository-level checks --------------------------------------------------------------------

GOOD_PYPROJECT = """
[project]
name = "x"
dependencies = []
[project.optional-dependencies]
dev = ["ruff==0.17.4", "types-PyYAML==6.0.12.20261103"]
"""


def test_pyproject_with_no_dependencies_passes() -> None:
    assert check_pyproject(GOOD_PYPROJECT) == []


@pytest.mark.parametrize(
    ("text", "check"),
    [
        ('[project]\nname = "x"\ndependencies = ["requests"]\n', "dependencies"),
        ('[project]\nname = "x"\n', "dependencies"),
        ("[tool.x]\n", "dependencies"),
        ("not toml [", "pyproject"),
        (GOOD_PYPROJECT.replace("ruff==0.17.4", "ruff>=0.17"), "pins"),
    ],
)
def test_pyproject_violations(text: str, check: str) -> None:
    assert [finding.check for finding in check_pyproject(text)] == [check]


def test_dev_pins_are_normalized() -> None:
    data = {"project": {"optional-dependencies": {"dev": ["types-PyYAML==6.0.12.20261103"]}}}
    assert repo_check.dev_pins(data) == {"types-pyyaml": "6.0.12.20261103"}
    assert repo_check.dev_pins({}) == {}
    assert repo_check.dev_pins({"project": {"optional-dependencies": {"dev": "x"}}}) == {}


def test_doc_versions_must_equal_the_pins() -> None:
    pins = {"ruff": "0.17.4", "types-pyyaml": "6.0.12.20261103"}
    good = "use `ruff==0.17.4` and types_PyYAML==6.0.12.20261103."
    assert check_doc_versions("d.md", good, pins) == []
    bad = "use ruff==0.17.5\nand black==24.1.0"
    messages = [finding.message for finding in check_doc_versions("d.md", bad, pins)]
    assert messages == [
        "`ruff==0.17.5` does not equal the pin (0.17.4)",
        "`black==24.1.0` does not equal the pin (no pin)",
    ]


# -- file listing -------------------------------------------------------------------------------


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def test_gitignore_rules(tmp_path: Path) -> None:
    write(tmp_path / ".gitignore", "# comment\n\n.venv/\n*.py[cod]\n/build/\ndocs/*.tmp\n")
    write(tmp_path / ".venv" / "lib" / "x.py", "")
    write(tmp_path / "pkg" / "m.pyc", "")
    write(tmp_path / "pkg" / "m.py", "")
    write(tmp_path / "build" / "out.txt", "")
    write(tmp_path / "pkg" / "build" / "keep.txt", "")
    write(tmp_path / "docs" / "a.tmp", "")
    write(tmp_path / "docs" / "a.md", "")
    write(tmp_path / ".git" / "config", "")
    write(tmp_path / ".venv.md", "")
    assert list_files(tmp_path) == [
        ".gitignore",
        ".venv.md",
        "docs/a.md",
        "pkg/build/keep.txt",
        "pkg/m.py",
    ]


def test_gitignore_negation_is_refused() -> None:
    with pytest.raises(ValueError, match="negation"):
        parse_gitignore("*.log\n!keep.log\n")


def test_listing_without_gitignore(tmp_path: Path) -> None:
    write(tmp_path / "a.txt", "")
    assert list_files(tmp_path) == ["a.txt"]


def make_repo(root: Path) -> None:
    write(root / ".gitignore", ".venv/\n")
    write(root / "pyproject.toml", GOOD_PYPROJECT)
    write(root / "README.md", f"# x\n\n{repo_check.README_WARNING}\n\nruff==0.17.4\n")
    write(root / "src" / "pkg" / "m.py", "HOST = 'webseclab.test'\n")
    (root / "docs").mkdir()
    (root / "docs" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00")


def test_main_on_a_clean_temporary_repository(tmp_path: Path) -> None:
    make_repo(tmp_path)
    out = io.StringIO()
    assert repo_check.main(["--root", str(tmp_path)], out=out) == 0
    assert out.getvalue() == "repo_check: 5 files, 0 findings\n"


def test_main_reports_every_kind_of_repository_problem(tmp_path: Path) -> None:
    make_repo(tmp_path)
    write(tmp_path / "README.md", "# x\n\nruff==1.0.0\n")
    write(tmp_path / "pyproject.toml", '[project]\nname = "x"\ndependencies = ["flask"]\n')
    write(tmp_path / ".env", "")
    (tmp_path / "data.bin").write_bytes(b"\xff\xfe\x00")
    out = io.StringIO()
    assert repo_check.main(["--root", str(tmp_path)], out=out) == 1
    text = out.getvalue()
    for expected in [
        "README.md:0: readme:",
        "pyproject.toml:0: dependencies:",
        ".env:0: secret-file:",
        "data.bin:0: encoding: not valid UTF-8",
        "README.md:3: versions: `ruff==1.0.0` does not equal the pin (no pin)",
    ]:
        assert expected in text


def test_main_with_missing_pyproject_and_invalid_toml(tmp_path: Path) -> None:
    make_repo(tmp_path)
    (tmp_path / "pyproject.toml").unlink()
    out = io.StringIO()
    assert repo_check.main(["--root", str(tmp_path)], out=out) == 1
    assert "pyproject.toml:0: pyproject: missing" in out.getvalue()
    write(tmp_path / "pyproject.toml", "broken = [")
    out = io.StringIO()
    assert repo_check.main(["--root", str(tmp_path)], out=out) == 1
    assert "invalid TOML" in out.getvalue()


def test_main_usage_errors(tmp_path: Path) -> None:
    out = io.StringIO()
    assert repo_check.main(["--root", str(tmp_path / "missing")], out=out) == 2
    write(tmp_path / ".gitignore", "!x\n")
    assert repo_check.main(["--root", str(tmp_path)], out=out) == 2
    assert repo_check.main(["--bogus"], out=out) == 2
    assert "unsupported .gitignore negation" in out.getvalue()


@pytest.mark.slow  # the gate's repo-check step runs the same check on every commit
@pytest.mark.reads_repository
def test_real_repository_is_clean() -> None:
    out = io.StringIO()
    assert repo_check.main(["--root", str(REPO)], out=out) == 0, out.getvalue()

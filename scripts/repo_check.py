#!/usr/bin/env python
"""Content invariants (CLAUDE.md section 6, PLAN.md D20, D21 and section 6.1 step 6).

Checks: emails, secrets, key and `.env` files, Windows profile paths, forbidden characters and line
endings, IP ranges, domains, placeholders, the training-platform denylist, the README warning, zero
runtime dependencies, exact dev pins, versions in the docs; per class folder under `labs/`: the
required files, the README section order (a-h), OWASP / CWE / ATT&CK id formats, Sigma metadata;
and, when the root is this repository (it has `src/webseclab/`): every catalog class has its folder,
the detector registry matches the Sigma rules, and the generated files do not drift.

Files checked: every file under the root that `.gitignore` does not ignore, which is the set of
tracked plus untracked-but-not-ignored files. The tree is walked directly instead of asking git, so
the check also runs in-process under the pytest guard; `.gitignore` may therefore use only the
simple pattern syntax this module understands (no negation).

Usage: `python scripts/repo_check.py [--root DIR]`. Exit 0 clean, 1 findings, 2 usage error.
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import sys
import tomllib
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import TextIO

import yaml

ROOT = Path(__file__).resolve().parent.parent
EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

README_WARNING = "educational lab, never use against real systems"
BINARY_SUFFIXES = frozenset({".gif", ".png", ".jpg", ".jpeg", ".ico", ".whl", ".zip"})
SYNTHETIC_DIRS = frozenset({"labs", "src", "tests", "examples"})
DOC_LINK_HOSTS = frozenset(
    {"owasp.org", "cwe.mitre.org", "attack.mitre.org", "sigmahq.io", "github.com"}
)
DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
PLATFORM_DENYLIST = (
    "portswigger",
    "web security academy",
    "websecurityacademy",
    "burp collaborator",
    "burpcollaborator",
    "oastify",
    "interactsh",
    "oast.pro",
    "oast.fun",
    "oast.live",
    "oast.site",
    "oast.online",
    "hackthebox",
    "hack the box",
    "tryhackme",
    "pentesterlab",
    "root-me",
    "webgoat",
    "juice shop",
    "juice-shop",
    "dvwa",
    "hacker101",
    "vulnhub",
)
KEY_FILE_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk"})
KEY_FILE_NAMES = frozenset(
    {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".netrc", ".pypirc", "credentials.json"}
)

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
SECRET_PATTERNS = (
    ("private key block", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("Stripe live key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{16,}")),
    ("API secret key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}")),
    ("JSON web token", re.compile(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}")),
)
CREDENTIAL_ASSIGNMENT = re.compile(
    r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token)\b"
    r"\s*[:=]\s*['\"]?[^\s'\"#,;]{8,}"
)
PROFILE_PATH = re.compile(r"(?i)(?:\b[a-z]:[\\/]+|/(?:mnt/)?c/)users[\\/]+[^\\/\s'\"]+")
FORBIDDEN_CHARS = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064"
    "\u2066-\u2069\ufeff]"
)
IPV4 = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!\w|\.[0-9])")
IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
URL_HOST = re.compile(
    r"\b[A-Za-z][A-Za-z0-9+.-]*://(?:[^@/\s\"'<>]*@)?(\[[^\]\s]*\]|[^/\s:\"'<>)\]?#]+)"
)
BARE_DOMAIN = re.compile(
    r"(?<![\w.@/-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
    r"(?:com|net|org|io|dev|ai|xyz|biz|ru|cn|gov|edu))(?![\w-])"
)
HOSTNAME = re.compile(r"[a-z0-9.-]+")
MARKER_WORDS = re.compile(r"(?i)\b(?:todo|tbd|fixme)\b")
ANGLE_TOKEN = re.compile(r"<([^<>\n]{1,80})>")
PLACEHOLDER_START = re.compile(r"(?i)(?:placeholder|insert|your|fill)")
PLAIN_WORDS = re.compile(r"[A-Za-z][A-Za-z0-9 _-]*")
VERSION_PIN = re.compile(r"(?<![\w.-])([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9.]*)")

# -- per-class constants (PLAN.md sections 2.3, 6.1 step 6; D7) ---------------------------------
CLASS_SECTIONS = (
    "Overview and OWASP mapping",
    "Log samples",
    "Detection",
    "Vulnerable and fixed code",
    "Tests",
    "MITRE ATT&CK mapping",
    "What it can't do",
    "SOC triage checklist",
)
CLASS_REQUIRED_FILES = (
    "README.md",
    "fix.diff",
    "alert.example.json",
    "logs/attack.access.log",
    "logs/attack.app.jsonl",
    "logs/benign.access.log",
    "logs/benign.app.jsonl",
    "logs/evasion.access.log",
    "logs/evasion.app.jsonl",
)
COVERAGE_LINE = "Python detector vs Sigma rule:"
WEBSERVER_FIELDS = frozenset(
    {
        "c-ip",
        "cs-method",
        "cs-uri-stem",
        "cs-uri-query",
        "sc-status",
        "cs-user-agent",
        "cs-referer",
        "cs-username",
        "sc-bytes",
    }
)
ATTACK_TACTICS = frozenset(
    {
        "reconnaissance",
        "resource-development",
        "initial-access",
        "execution",
        "persistence",
        "privilege-escalation",
        "defense-evasion",
        "credential-access",
        "discovery",
        "lateral-movement",
        "collection",
        "command-and-control",
        "exfiltration",
        "impact",
    }
)
SIGMA_REQUIRED_KEYS = (
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "tags",
    "logsource",
    "detection",
    "level",
)
# A correlation document (Sigma 2.0, PLAN.md D8) has no logsource and no detection block.
CORRELATION_REQUIRED_KEYS = (
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "tags",
    "correlation",
    "level",
)
CORRELATION_KEYS = frozenset({"type", "rules", "group-by", "timespan", "condition"})
# Only the two types this project ships; another one needs its own checks here first.
CORRELATION_TYPES = frozenset({"event_count", "value_count"})
CORRELATION_OPERATORS = frozenset({"gt", "gte", "lt", "lte", "eq"})
TIMESPAN = re.compile(r"[1-9][0-9]*[smhd]")
SIGMA_LEVELS = frozenset({"informational", "low", "medium", "high", "critical"})
UUID_TEXT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ATTACK_TECHNIQUE_TAG = re.compile(r"attack\.(t[0-9]{4}(?:\.[0-9]{3})?)")
OWASP_ID = re.compile(r"\bA([0-9]{1,3}):([0-9]{2,4})\b")
CWE_ID = re.compile(r"\bCWE-([^\s,.;:)\]|`'\"]*)")
ATTACK_ID = re.compile(r"\bT[0-9]+(?:\.[0-9]+)?\b")
ATTACK_ID_VALID = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
FENCE = re.compile(r"^(```|~~~)")
CLASS_README = re.compile(r"labs/[^/]+/README\.md")
SIGMA_RULE_PATH = re.compile(r"labs/[^/]+/sigma/[^/]+\.yml")


@dataclass(frozen=True, slots=True, order=True)
class Finding:
    path: str
    line: int
    check: str
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.check}: {self.message}"


# -- file listing -------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class IgnoreRule:
    pattern: str
    directory_only: bool
    anchored: bool

    def matches(self, relative: str, *, is_dir: bool) -> bool:
        if self.directory_only and not is_dir:
            return False
        if self.anchored:
            return fnmatchcase(relative, self.pattern)
        return fnmatchcase(PurePosixPath(relative).name, self.pattern)


def parse_gitignore(text: str) -> list[IgnoreRule]:
    """The simple `.gitignore` subset used here. Negation is refused rather than misread."""
    rules: list[IgnoreRule] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("!"):
            raise ValueError(f"unsupported .gitignore negation: {line}")
        directory_only = line.endswith("/")
        pattern = line.rstrip("/")
        anchored = "/" in pattern
        rules.append(IgnoreRule(pattern.lstrip("/"), directory_only, anchored))
    return rules


def list_files(root: Path) -> list[str]:
    """Relative POSIX paths of every file that `.gitignore` does not ignore (`.git/` excluded)."""
    gitignore = root / ".gitignore"
    rules = parse_gitignore(gitignore.read_text(encoding="utf-8")) if gitignore.is_file() else []
    found: list[str] = []

    def walk(directory: Path, prefix: str) -> None:
        for entry in sorted(directory.iterdir(), key=lambda p: p.name):
            relative = f"{prefix}{entry.name}"
            is_dir = entry.is_dir()
            if relative == ".git" or any(rule.matches(relative, is_dir=is_dir) for rule in rules):
                continue
            if is_dir:
                walk(entry, relative + "/")
            elif entry.is_file():
                found.append(relative)

    walk(root, "")
    return found


# -- per-file checks ----------------------------------------------------------------------------


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _in_documentation_range(address: str) -> bool | None:
    """True or False for a valid IP address, None when the text is not one."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    return any(ip.version == net.version and ip in net for net in DOCUMENTATION_NETWORKS)


def _looks_like_ipv6(candidate: str) -> bool:
    groups = [group for group in candidate.split(":") if group]
    return len(groups) >= 3 or any(len(group) >= 3 for group in groups)


def synthetic_host(host: str) -> bool:
    return host == "example.com" or host.endswith((".example.com", ".test"))


def check_name(path: str) -> list[Finding]:
    name = PurePosixPath(path).name
    lowered = name.lower()
    is_env = lowered == ".env" or lowered.startswith(".env.")
    if is_env or PurePosixPath(lowered).suffix in KEY_FILE_SUFFIXES or lowered in KEY_FILE_NAMES:
        return [Finding(path, 0, "secret-file", f"key or .env file `{name}` is not allowed")]
    return []


def check_text(path: str, text: str) -> list[Finding]:
    """All per-file content checks for one decoded text file."""
    findings: list[Finding] = []

    def add(offset: int, check: str, message: str) -> None:
        findings.append(Finding(path, _line_of(text, offset), check, message))

    posix = PurePosixPath(path)
    synthetic = posix.parts[0] in SYNTHETIC_DIRS if posix.parts else False
    markdown = posix.suffix == ".md"

    for match in FORBIDDEN_CHARS.finditer(text):
        add(match.start(), "characters", f"forbidden character U+{ord(match.group()):04X}")
    for match in re.finditer("\r\n", text):
        add(match.start(), "line-endings", "CRLF line ending (LF only)")
    for match in EMAIL.finditer(text):
        add(match.start(), "email", "email address")
    for label, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            add(match.start(), "secret", label)
    if posix.suffix != ".py":
        for match in CREDENTIAL_ASSIGNMENT.finditer(text):
            add(match.start(), "secret", "credential-like assignment")
    for match in PROFILE_PATH.finditer(text):
        add(match.start(), "profile-path", "Windows profile path")
    for match in IPV4.finditer(text):
        if _in_documentation_range(match.group()) is False:
            add(match.start(), "ip-range", f"IPv4 {match.group()} is not RFC 5737")
    for match in IPV6.finditer(text):
        candidate = match.group()
        if _looks_like_ipv6(candidate) and _in_documentation_range(candidate) is False:
            add(match.start(), "ip-range", f"IPv6 {candidate} is not in 2001:db8::/32")
    findings.extend(_domain_findings(path, text, synthetic=synthetic, markdown=markdown))
    if markdown or posix.suffix == ".txt" or path.startswith("docs/prompts/"):
        findings.extend(check_placeholders(path, text))
    if synthetic:
        lowered = text.lower()
        for word in PLATFORM_DENYLIST:
            start = lowered.find(word)
            while start != -1:
                add(start, "platform", f"training-platform name `{word}`")
                start = lowered.find(word, start + 1)
    return findings


def sigma_reference_spans(text: str) -> list[tuple[int, int]]:
    """Character spans of the items of a rule's top-level `references:` list, from the YAML parse
    tree: a comment, another key or a nested `references` gives no span."""
    try:
        # A rule file may hold several documents (a base rule and its correlation).
        documents = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError:
        return []
    return [
        (item.start_mark.index, item.end_mark.index)
        for document in documents
        if isinstance(document, yaml.MappingNode)
        for key, value in document.value
        if key.value == "references" and isinstance(value, yaml.SequenceNode)
        for item in value.value
        if isinstance(item, yaml.ScalarNode)
    ]


def _domain_findings(path: str, text: str, *, synthetic: bool, markdown: bool) -> list[Finding]:
    findings: list[Finding] = []
    references = sigma_reference_spans(text) if SIGMA_RULE_PATH.fullmatch(path) else []
    for match in URL_HOST.finditer(text):
        host = match.group(1).lower().rstrip(".")
        if host.startswith("[") or not HOSTNAME.fullmatch(host):
            continue  # IP literals are the IP checks' business; templates are not hosts
        if _in_documentation_range(host) is not None:
            continue
        # Owner decision (P2 review, D21): a class README under labs/ may link to the D21
        # documentation hosts, and only to those; every other file in labs/ stays synthetic-only,
        # except the items of a Sigma rule's `references:` list (owner decision, P2 deviation 7).
        doc_links_allowed = (
            not synthetic
            or bool(CLASS_README.fullmatch(path))
            or any(start <= match.start() < end for start, end in references)
        )
        allowed = synthetic_host(host) or (doc_links_allowed and host in DOC_LINK_HOSTS)
        if not allowed:
            where = "synthetic data" if synthetic else ("a link" if markdown else "a URL")
            findings.append(
                Finding(path, _line_of(text, match.start()), "domain", f"`{host}` in {where}")
            )
    if synthetic:
        for match in BARE_DOMAIN.finditer(text):
            if not synthetic_host(match.group(1)):
                findings.append(
                    Finding(
                        path,
                        _line_of(text, match.start()),
                        "domain",
                        f"`{match.group(1)}` in synthetic data",
                    )
                )
    return findings


def check_placeholders(path: str, text: str) -> list[Finding]:
    """D20: marker words and angle-bracket placeholders."""
    findings = [
        Finding(path, _line_of(text, m.start()), "placeholder", f"marker `{m.group()}`")
        for m in MARKER_WORDS.finditer(text)
    ]
    for match in ANGLE_TOKEN.finditer(text):
        inner = match.group(1)
        if PLACEHOLDER_START.match(inner) or (PLAIN_WORDS.fullmatch(inner) and " " in inner):
            findings.append(
                Finding(
                    path,
                    _line_of(text, match.start()),
                    "placeholder",
                    f"angle-bracket placeholder `{match.group()}`",
                )
            )
    return findings


# -- repository-level checks --------------------------------------------------------------------


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def dev_pins(pyproject: Mapping[str, object]) -> dict[str, str]:
    project = pyproject.get("project")
    optional = project.get("optional-dependencies", {}) if isinstance(project, dict) else {}
    dev = optional.get("dev", []) if isinstance(optional, dict) else []
    pins: dict[str, str] = {}
    for requirement in dev if isinstance(dev, list) else []:
        name, separator, version = str(requirement).partition("==")
        if separator:
            pins[_normalize(name.strip())] = version.strip()
    return pins


def check_pyproject(text: str) -> list[Finding]:
    path = "pyproject.toml"
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        return [Finding(path, 0, "pyproject", f"invalid TOML: {error}")]
    project = data.get("project")
    if not isinstance(project, dict) or project.get("dependencies") != []:
        return [Finding(path, 0, "dependencies", "runtime dependencies must be `[]` (D2)")]
    findings: list[Finding] = []
    optional = project.get("optional-dependencies", {})
    for extra, requirements in optional.items() if isinstance(optional, dict) else []:
        for requirement in requirements:
            if not re.fullmatch(r"[A-Za-z0-9._-]+==[0-9][A-Za-z0-9.]*", str(requirement)):
                findings.append(
                    Finding(path, 0, "pins", f"`{requirement}` in [{extra}] is not an exact pin")
                )
    return findings


def check_doc_versions(path: str, text: str, pins: dict[str, str]) -> list[Finding]:
    """Every `name==version` in the docs equals the pin in pyproject.toml."""
    findings: list[Finding] = []
    for match in VERSION_PIN.finditer(text):
        name, version = _normalize(match.group(1)), match.group(2).rstrip(".")
        if pins.get(name) != version:
            expected = pins.get(name, "no pin")
            findings.append(
                Finding(
                    path,
                    _line_of(text, match.start()),
                    "versions",
                    f"`{match.group(1)}=={version}` does not equal the pin ({expected})",
                )
            )
    return findings


# -- per-class checks ---------------------------------------------------------------------------


def class_dirs(files: Iterable[str]) -> list[str]:
    """`labs/<class>` folders that contain at least one checked file."""
    found = {
        "/".join(PurePosixPath(f).parts[:2])
        for f in files
        if len(PurePosixPath(f).parts) >= 3 and PurePosixPath(f).parts[0] == "labs"
    }
    return sorted(found)


def level2_headings(text: str) -> list[tuple[int, str]]:
    """(line, heading text) of every `## ` heading outside fenced code blocks."""
    headings: list[tuple[int, str]] = []
    fenced = False
    for number, line in enumerate(text.split("\n"), start=1):
        if FENCE.match(line):
            fenced = not fenced
            continue
        if not fenced and line.startswith("## "):
            headings.append((number, line[3:].strip()))
    return headings


def check_id_formats(path: str, text: str) -> list[Finding]:
    """OWASP 2021 ids (`A01:2021`..`A10:2021`), CWE ids and ATT&CK technique ids."""
    findings: list[Finding] = []
    for match in OWASP_ID.finditer(text):
        number, year = int(match.group(1)), match.group(2)
        if not (1 <= number <= 10 and len(match.group(1)) == 2 and year == "2021"):
            findings.append(
                Finding(
                    path, _line_of(text, match.start()), "id-format", f"OWASP `{match.group()}`"
                )
            )
    for match in CWE_ID.finditer(text):
        if not re.fullmatch(r"[1-9][0-9]{0,4}", match.group(1)):
            findings.append(
                Finding(path, _line_of(text, match.start()), "id-format", f"CWE `{match.group()}`")
            )
    for match in ATTACK_ID.finditer(text):
        if not ATTACK_ID_VALID.fullmatch(match.group()):
            findings.append(
                Finding(
                    path, _line_of(text, match.start()), "id-format", f"ATT&CK `{match.group()}`"
                )
            )
    return findings


def check_class_readme(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    if not text.startswith("# "):
        findings.append(Finding(path, 1, "class-readme", "must start with a level-1 title"))
    headings = level2_headings(text)
    names = tuple(name for _, name in headings)
    if names != CLASS_SECTIONS:
        line = headings[0][0] if headings else 0
        findings.append(
            Finding(
                path,
                line,
                "class-readme",
                f"level-2 sections must be exactly {list(CLASS_SECTIONS)}, found {list(names)}",
            )
        )
    if COVERAGE_LINE not in text:
        findings.append(Finding(path, 0, "class-readme", f"missing the `{COVERAGE_LINE}` line"))
    findings.extend(check_id_formats(path, text))
    return findings


def _detection_fields(node: object) -> Iterator[str]:
    """Field names (modifiers stripped) used in a Sigma detection section."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "condition":
                continue
            yield from _search_identifier_fields(value)


def _search_identifier_fields(node: object) -> Iterator[str]:
    if isinstance(node, dict):
        for key in node:
            yield str(key).split("|", 1)[0]
    elif isinstance(node, list):
        for item in node:
            if isinstance(item, dict):
                yield from _search_identifier_fields(item)


@dataclass(frozen=True, slots=True)
class SigmaMeta:
    path: str
    rule_id: str
    techniques: frozenset[str]
    correlation: bool = False
    references_rules: tuple[str, ...] = ()


def check_sigma_file(path: str, text: str) -> tuple[list[Finding], list[SigmaMeta]]:
    """Metadata invariants of every document in one Sigma file (PLAN.md section 6.1 step 6, D7,
    D8). A document with a `correlation` key is a correlation rule; every other one is a normal
    rule."""
    try:
        documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError as error:
        return [Finding(path, 0, "sigma-meta", f"invalid YAML: {error}")], []
    if not documents or not all(isinstance(document, dict) for document in documents):
        return [Finding(path, 0, "sigma-meta", "a rule is a YAML mapping")], []
    findings: list[Finding] = []
    metas: list[SigmaMeta] = []
    for document in documents:
        problems: list[str] = []
        if "correlation" in document:
            references = _check_correlation(document, problems.append)
        else:
            references = ()
            _check_detection_rule(document, problems.append)
        rule_id, techniques = _check_common(document, problems.append)
        findings.extend(Finding(path, 0, "sigma-meta", message) for message in problems)
        metas.append(SigmaMeta(path, rule_id, techniques, "correlation" in document, references))
    return findings, metas


def _check_detection_rule(rule: Mapping[str, object], add: Callable[[str], None]) -> None:
    """What only a normal rule has: logsource, detection and their fields."""
    for key in SIGMA_REQUIRED_KEYS:
        if key not in rule:
            add(f"missing `{key}`")
    logsource = rule.get("logsource")
    if not isinstance(logsource, dict) or logsource.get("category") != "webserver":
        add("`logsource` must be `category: webserver`")
    elif set(logsource) != {"category"}:
        add("`logsource` has only `category` (no product or service)")
    for field_name in _detection_fields(rule.get("detection")):
        if field_name not in WEBSERVER_FIELDS:
            add(f"field `{field_name}` is not in the webserver taxonomy (D7)")


def _check_correlation(rule: Mapping[str, object], add: Callable[[str], None]) -> tuple[str, ...]:
    """What only a correlation rule has. Returns the rule ids it refers to; whether they exist is
    checked once every file has been read."""
    for key in CORRELATION_REQUIRED_KEYS:
        if key not in rule:
            add(f"missing `{key}`")
    for key in ("logsource", "detection"):
        if key in rule:
            add(f"a correlation rule has no `{key}`")
    block = rule.get("correlation")
    if not isinstance(block, dict):
        add("`correlation` must be a mapping")
        return ()
    for key in sorted(CORRELATION_KEYS - set(block)):
        add(f"`correlation` is missing `{key}`")
    for key in sorted(str(key) for key in set(block) - CORRELATION_KEYS):
        add(f"`correlation` has the unexpected key `{key}`")
    kind = block.get("type")
    if str(kind) not in CORRELATION_TYPES:
        add(f"correlation `type` must be one of {sorted(CORRELATION_TYPES)}, found {kind!r}")
    references = block.get("rules")
    if not isinstance(references, list) or not references:
        add("correlation `rules` must be a non-empty list of rule ids")
        references = []
    group_by = block.get("group-by")
    if not isinstance(group_by, list) or not group_by:
        add("correlation `group-by` must be a non-empty list")
        group_by = []
    for field_name in group_by:
        if str(field_name) not in WEBSERVER_FIELDS:
            add(f"`group-by` field `{field_name}` is not in the webserver taxonomy (D7)")
    timespan = block.get("timespan")
    if not TIMESPAN.fullmatch(str(timespan)):
        add(f"correlation `timespan` must be like 2m or 30s, found {timespan!r}")
    _check_correlation_condition(kind, block.get("condition"), add)
    return tuple(str(reference) for reference in references)


def _check_correlation_condition(
    kind: object, condition: object, add: Callable[[str], None]
) -> None:
    if not isinstance(condition, dict):
        add("correlation `condition` must be a mapping")
        return
    operators = {str(key) for key in condition} - {"field"}
    if not operators or not operators <= CORRELATION_OPERATORS:
        add(f"correlation `condition` needs operators from {sorted(CORRELATION_OPERATORS)}")
    for key in sorted(operators):
        value = condition[key]
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            add(f"correlation `condition.{key}` must be a positive integer, found {value!r}")
    if kind == "value_count":
        if str(condition.get("field")) not in WEBSERVER_FIELDS:
            add(
                f"value_count `condition.field` `{condition.get('field')}` is not in the "
                "webserver taxonomy (D7)"
            )
    elif "field" in condition:
        add("only value_count takes `condition.field`")


def _check_common(
    rule: Mapping[str, object], add: Callable[[str], None]
) -> tuple[str, frozenset[str]]:
    """What every document has: id, fields, author, level and ATT&CK tags."""
    rule_id = str(rule.get("id", ""))
    if not UUID_TEXT.fullmatch(rule_id):
        add(f"`id` must be a lowercase UUID, found {rule_id!r}")
    listed = rule.get("fields") or []
    # A `fields` that is not a list is reported as one unknown field, never skipped.
    for field_name in listed if isinstance(listed, list) else [listed]:
        if str(field_name) not in WEBSERVER_FIELDS:
            add(f"`fields` entry `{field_name}` is not in the webserver taxonomy (D7)")
    author = rule.get("author")
    if not isinstance(author, str) or not author.strip() or EMAIL.search(author):
        add("`author` must be a name without an email address")
    if rule.get("level") not in SIGMA_LEVELS:
        add(f"`level` must be one of {sorted(SIGMA_LEVELS)}")
    techniques: set[str] = set()
    tags = rule.get("tags")
    for tag in tags if isinstance(tags, list) else []:
        tag_text = str(tag)
        technique = ATTACK_TECHNIQUE_TAG.fullmatch(tag_text)
        if technique is not None:
            techniques.add(technique.group(1))
        elif tag_text.startswith("attack.") and tag_text[7:] not in ATTACK_TACTICS:
            add(f"ATT&CK tag `{tag_text}` is neither a technique id nor a tactic name")
    if not techniques:
        add("needs at least one `attack.tNNNN` technique tag")
    return rule_id, frozenset(techniques)


def check_correlation_references(rules: Sequence[SigmaMeta]) -> list[Finding]:
    """Every rule a correlation names is an existing normal rule."""
    base = {meta.rule_id for meta in rules if not meta.correlation}
    return [
        Finding(meta.path, 0, "sigma-meta", f"correlation refers to unknown rule id {reference!r}")
        for meta in rules
        for reference in meta.references_rules
        if reference not in base
    ]


def check_class_folders(root: Path, files: Sequence[str]) -> tuple[list[Finding], list[SigmaMeta]]:
    findings: list[Finding] = []
    rules: list[SigmaMeta] = []
    present = set(files)
    for folder in class_dirs(files):
        for required in CLASS_REQUIRED_FILES:
            if f"{folder}/{required}" not in present:
                findings.append(Finding(folder, 0, "class-structure", f"missing `{required}`"))
        sigma_files = sorted(
            f for f in files if f.startswith(f"{folder}/sigma/") and f.endswith(".yml")
        )
        if not sigma_files:
            findings.append(Finding(folder, 0, "class-structure", "missing `sigma/*.yml`"))
        readme = root / folder / "README.md"
        if f"{folder}/README.md" in present:
            findings.extend(check_class_readme(f"{folder}/README.md", readme.read_text("utf-8")))
        for sigma_file in sigma_files:
            sigma_findings, metas = check_sigma_file(
                sigma_file, (root / sigma_file).read_text("utf-8")
            )
            findings.extend(sigma_findings)
            rules.extend(metas)
    seen: dict[str, str] = {}
    for meta in rules:
        if meta.rule_id in seen:
            findings.append(
                Finding(meta.path, 0, "sigma-meta", f"duplicate id, also in {seen[meta.rule_id]}")
            )
        seen.setdefault(meta.rule_id, meta.path)
    findings.extend(check_correlation_references(rules))
    return findings, rules


# -- checks that need this repository's package -------------------------------------------------


def is_this_repository(root: Path) -> bool:
    return (root / "src" / "webseclab" / "__init__.py").is_file()


def check_registry(rules: Sequence[SigmaMeta]) -> list[Finding]:
    """Each detector's Sigma rule ids exist, with the detector's ATT&CK techniques as tags; each
    catalog class has its folder (section 2.5)."""
    from webseclab.detect.registry import DETECTORS

    by_id = {meta.rule_id: meta for meta in rules}
    findings: list[Finding] = []
    for detector in DETECTORS:
        info = detector.info
        expected = frozenset(attack_id.lower() for attack_id in info.attack_ids)
        for sigma_id in info.sigma_rule_ids:
            meta = by_id.get(sigma_id)
            if meta is None:
                findings.append(
                    Finding(
                        f"labs/{info.class_id}",
                        0,
                        "registry",
                        f"{info.rule_id}: Sigma rule {sigma_id} not found",
                    )
                )
            elif meta.techniques != expected:
                findings.append(
                    Finding(
                        meta.path,
                        0,
                        "registry",
                        f"ATT&CK tags {sorted(meta.techniques)} differ from {info.rule_id}'s "
                        f"{sorted(expected)}",
                    )
                )
    return findings


def check_classes_present(files: Sequence[str]) -> list[Finding]:
    from webseclab.classes.catalog import CLASSES

    folders = set(class_dirs(files))
    return [
        Finding(f"labs/{entry.info.class_id}", 0, "class-structure", "catalog class has no folder")
        for entry in CLASSES
        if f"labs/{entry.info.class_id}" not in folders
    ]


DRIFT_COMMANDS = {
    "gen-logs": "webseclab gen-logs",
    "diff": "webseclab diff",
    "eval": "webseclab eval --write-readme",
}


def check_drift(root: Path) -> list[Finding]:
    """Content invariant 11 (CLAUDE.md section 6): every generated file equals a fresh in-memory
    regeneration."""
    from webseclab import artifacts
    from webseclab.metrics.tables import MarkerError

    findings: list[Finding] = []
    for group in artifacts.Group:
        try:
            drifted = artifacts.drift(root, [group])
        except MarkerError as error:
            findings.append(Finding(artifacts.README, 0, "drift", str(error)))
            continue
        for path in drifted:
            findings.append(
                Finding(
                    path,
                    0,
                    "drift",
                    f"differs from a fresh regeneration; run `{DRIFT_COMMANDS[group.value]}`",
                )
            )
    return findings


# -- driver -------------------------------------------------------------------------------------


def iter_texts(root: Path, files: Iterable[str]) -> Iterator[tuple[str, str | None]]:
    """(path, text) per file; text is None for files that are not valid UTF-8."""
    for relative in files:
        if PurePosixPath(relative).suffix.lower() in BINARY_SUFFIXES:
            continue
        data = (root / relative).read_bytes()
        try:
            yield relative, data.decode("utf-8")
        except UnicodeDecodeError:
            yield relative, None


def check_repository(root: Path) -> tuple[int, list[Finding]]:
    files = list_files(root)
    findings: list[Finding] = []
    for relative in files:
        findings.extend(check_name(relative))
    pins: dict[str, str] = {}
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        pyproject_text = pyproject.read_text(encoding="utf-8")
        findings.extend(check_pyproject(pyproject_text))
        try:
            pins = dev_pins(tomllib.loads(pyproject_text))
        except tomllib.TOMLDecodeError:
            pins = {}
    else:
        findings.append(Finding("pyproject.toml", 0, "pyproject", "missing"))
    readme = root / "README.md"
    if not readme.is_file() or README_WARNING not in readme.read_text(encoding="utf-8"):
        findings.append(Finding("README.md", 0, "readme", f"must contain {README_WARNING!r}"))
    for relative, text in iter_texts(root, files):
        if text is None:
            findings.append(Finding(relative, 0, "encoding", "not valid UTF-8"))
            continue
        findings.extend(check_text(relative, text))
        if relative.endswith(".md"):
            findings.extend(check_doc_versions(relative, text, pins))
    class_findings, rules = check_class_folders(root, files)
    findings.extend(class_findings)
    if is_this_repository(root):
        findings.extend(check_classes_present(files))
        findings.extend(check_registry(rules))
        findings.extend(check_drift(root))
    return len(files), sorted(set(findings))


def main(argv: Sequence[str] | None = None, *, out: TextIO | None = None) -> int:
    stream = out if out is not None else sys.stdout
    parser = argparse.ArgumentParser(prog="repo_check", description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root")
    parser.add_argument(
        "--list-files",
        action="store_true",
        help="only print the files that would be checked, one per line (the gate compares them "
        "with git ls-files in --full)",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as stop:
        return stop.code if isinstance(stop.code, int) else EXIT_USAGE
    root: Path = args.root
    if not root.is_dir():
        print(f"repo_check: not a directory: {root}", file=stream)
        return EXIT_USAGE
    try:
        if args.list_files:
            for relative in list_files(root):
                print(relative, file=stream)
            return EXIT_CLEAN
        count, findings = check_repository(root)
    except ValueError as error:
        print(f"repo_check: {error}", file=stream)
        return EXIT_USAGE
    for finding in findings:
        print(finding, file=stream)
    print(f"repo_check: {count} files, {len(findings)} findings", file=stream)
    return EXIT_FINDINGS if findings else EXIT_CLEAN


if __name__ == "__main__":  # pragma: no cover - the gate runs it as a script; tests call main()
    sys.exit(main())

#!/usr/bin/env python
"""Content invariants (CLAUDE.md section 6, PLAN.md D20, D21 and section 6.1 step 6).

Phase 1 subset: emails, secrets, key and `.env` files, Windows profile paths, forbidden characters
and line endings, IP ranges, domains, placeholders, the training-platform denylist, the README
warning, zero runtime dependencies, exact dev pins, and versions in the docs. The per-class
structure, id formats, Sigma metadata and drift checks arrive with the classes (P2 onwards).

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
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import TextIO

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


def _domain_findings(path: str, text: str, *, synthetic: bool, markdown: bool) -> list[Finding]:
    findings: list[Finding] = []
    for match in URL_HOST.finditer(text):
        host = match.group(1).lower().rstrip(".")
        if host.startswith("[") or not HOSTNAME.fullmatch(host):
            continue  # IP literals are the IP checks' business; templates are not hosts
        if _in_documentation_range(host) is not None:
            continue
        allowed = synthetic_host(host) or (not synthetic and host in DOC_LINK_HOSTS)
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

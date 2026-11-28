#!/usr/bin/env python
"""Claude Code PreToolUse hook for the Bash and PowerShell tools (CLAUDE.md section 5, PLAN.md
section 7). Provenance (D22): copied from soc-home-lab's `scripts/hooks/guard_gate.py`, itself from
the owner's secret-scanner v1.0.0, renamed to `guard.py`, with this project's rules.

Reads the hook payload (JSON) on stdin. A command that breaks a rule exits 2 with the reasons on
stderr (blocked); everything else exits 0. The rules (section 7 numbering):

1.  the gate (`scripts/gate.py`) in a command with a pipe, a redirect, `||`, `; true`, `; exit 0`
    or a filter (tail, head, tee, grep, findstr, Select-String, Out-File, ...), or with
    `--no-sigma`;
2.  a `git commit` that is not exactly `<venv python> scripts/gate.py [--full] && git commit ...`;
    `git commit -a` / `--all` / `--author`; a Co-Authored-By trailer or an email address in a
    commit message (`-m`, `-F` file);
3.  `git push`; `git tag` in every form;
4.  `git add` (or `git stage`) with `-A`, `--all`, `--no-ignore-removal`, `.`, `./`, `:/`, `*`;
5.  git identity: `git config user.*`, `-c user.*`, `--config user.*`, `--config-env user.*`,
    `GIT_AUTHOR_*` / `GIT_COMMITTER_*` assignments;
6.  port 8080 as a token; development servers;
7.  docker, docker-compose, podman;
8.  killing processes by name (taskkill /IM, Stop-Process -Name, a pipe into Stop-Process, pkill,
    killall);
9.  network other than PyPI (download tools, remote shells, git clone/fetch/pull/ls-remote and
    remote URLs that are not local paths, pip index and URL options, other package managers);
10. scanners and attack tools;
11. changes to the WSL installation;
12. file writes outside the Edit tool: heredocs, Set-Content, Add-Content, Out-File,
    New-Item -Value, tee, sed -i, and `>` / `>>` into a path (`/dev/null`, `$null`, `NUL` allowed).

`graphify update|query|path|explain` segments are exempt from rules 9-12; every other rule still
applies to the other segments of the same command. Quoted text is data, not a command
(`echo "git push"` is allowed). Input the hook cannot parse exits 1, a non-blocking error: the
hook must never wedge a session. Standard library only.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

EXIT_ALLOW = 0
EXIT_ERROR = 1  # non-blocking error in Claude Code's hook protocol
EXIT_BLOCK = 2

MAX_STDIN_BYTES = 4_000_000
MAX_NESTING = 4
MAX_FILE_BYTES = 65_536

GUARDED_TOOLS = frozenset({"Bash", "PowerShell"})

FILTER_COMMANDS = frozenset(
    {
        "tail",
        "head",
        "tee",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "findstr",
        "select-string",
        "sls",
        "select-object",
        "select",
        "where-object",
        "where",
        "foreach-object",
        "sort",
        "sort-object",
        "out-file",
        "tee-object",
        "out-null",
        "out-string",
        "more",
        "less",
        "sed",
        "awk",
        "cut",
        "tr",
        "wc",
        "uniq",
        "format-table",
        "format-list",
        "set-content",
        "add-content",
    }
)

_SEPARATORS = frozenset({"|", "||", "&&", "&", ";", "\n", "(", ")", "{", "}", "`"})
_SEQUENCE_SEPARATORS = frozenset({";", "&", "\n"})
_REDIRECTS = frozenset({">", ">>"})
_ESCAPABLE = frozenset(" \t\"'$&|;<>(){}#`\\*?")
_WRAPPERS = frozenset(
    {"env", "command", "builtin", "exec", "nohup", "time", "call", "start", "uv", "run"}
)
_BASH_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "fish"})
_POWERSHELLS = frozenset({"pwsh", "powershell"})
_EXE_SUFFIXES = (".exe", ".cmd", ".bat", ".com")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PYTHON = re.compile(r"^(?:python|pythonw|py|pypy)[0-9.]*$")
_GATE_PATH = re.compile(r"(?:^|/)gate\.py$", re.IGNORECASE)
_TRAILER = re.compile(r"co-authored-by\s*:", re.IGNORECASE)
_BASH_C_OPTION = re.compile(r"^-[A-Za-z]*c[A-Za-z]*$")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")

# Rule 2: the only allowed commit command shape.
_VENV_PYTHON = re.compile(r"^(?:\./)?\.venv/(?:Scripts/python(?:\.exe)?|bin/python3?)$")
_GATE_SCRIPT = re.compile(r"^(?:\./)?scripts/gate\.py$")
_COMMIT_FORM = (
    "a `git commit` must be exactly `.venv/Scripts/python scripts/gate.py [--full] && "
    "git commit ...` (CLAUDE.md section 4)"
)

_GIT_OPTIONS_WITH_ARGUMENT = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
)
_COMMIT_LIKE = frozenset(
    {"commit", "commit-tree", "merge", "rebase", "revert", "cherry-pick", "am", "notes"}
)
_ADD_EVERYTHING_PATHSPECS = frozenset({".", "./", ".\\", ":/", "*", ":/*"})
_COMMIT_SHORT_WITH_VALUE = frozenset("mFCct")
_COMMIT_SHORT_WITH_OPTIONAL_VALUE = frozenset("uS")
_COMMIT_LONG_WITH_VALUE = (
    "message",
    "file",
    "reuse-message",
    "reedit-message",
    "template",
    "author",
    "date",
    "cleanup",
    "fixup",
    "squash",
    "pathspec-from-file",
    "trailer",
)
_COMMIT_ALL = "`git commit -a` / `--all`: stage files by explicit path only"
_COMMIT_AUTHOR = "`git commit --author`: the git identity is never touched"
_IDENTITY_WORD = re.compile(r"^(?:\$?env:)?GIT_(?:AUTHOR|COMMITTER)_[A-Za-z_]+(?:=|$)", re.I)

# Rule 6
_PORT_8080 = re.compile(r"(?:^|[:=])8080(?![0-9])|^-p8080$")
_SERVER_PROGRAMS = frozenset({"uvicorn", "gunicorn", "waitress-serve", "hypercorn", "daphne"})
_SERVER_MODULES = frozenset(
    {"http.server", "wsgiref.simple_server", "flask", "uvicorn", "gunicorn", "waitress"}
)
# Rule 7
_DOCKER = frozenset({"docker", "docker-compose", "podman"})
# Rule 8
_KILL_BY_NAME = frozenset({"pkill", "killall"})
_STOP_PROCESS = frozenset({"stop-process", "spps", "kill"})
# Rule 9
_NETWORK_PROGRAMS = frozenset(
    {
        "curl",
        "wget",
        "invoke-webrequest",
        "iwr",
        "invoke-restmethod",
        "irm",
        "start-bitstransfer",
        "bitsadmin",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "telnet",
        "ssh",
        "scp",
        "sftp",
        "ftp",
        "npm",
        "npx",
        "winget",
        "choco",
        "scoop",
        "apt",
        "apt-get",
        "sudo",
    }
)
_GIT_REMOTE_READS = frozenset({"clone", "fetch", "pull", "ls-remote"})
_GIT_VALUE_OPTIONS = frozenset(
    {
        "--depth",
        "--deepen",
        "--shallow-since",
        "--shallow-exclude",
        "--upload-pack",
        "-u",
        "-j",
        "--jobs",
        "-o",
        "--server-option",
        "--refmap",
        "--negotiation-tip",
        "--filter",
        "--origin",
        "-b",
        "--branch",
        "--reference",
        "--separate-git-dir",
        "--template",
        "-c",
        "--config",
        "-t",
        "--track",
        "-m",
        "--master",
        "-X",
        "-s",
        "--strategy",
        "--strategy-option",
    }
)
_PIP_INDEX_OPTIONS = (
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "--trusted-host",
    "--index",
)
_LOCAL_PATH = re.compile(r"^(?:/|\./|\.\./|~|\.$|\.\.$|[A-Za-z]:[\\/])")
# Rule 10
_ATTACK_TOOLS = frozenset(
    {
        "sqlmap",
        "nikto",
        "nuclei",
        "ffuf",
        "gobuster",
        "dirb",
        "dirbuster",
        "wfuzz",
        "hydra",
        "nmap",
        "masscan",
        "commix",
        "xsstrike",
        "dalfox",
        "wpscan",
        "msfconsole",
        "msfvenom",
        "burpsuite",
        "zaproxy",
        "zap",
        "invoke-atomictest",
        "netexec",
        "nxc",
        "crackmapexec",
        "mimikatz",
        "responder",
        "kerbrute",
    }
)
_ATTACK_PREFIXES = ("impacket-",)
# Rule 11
_WSL_CHANGES = frozenset(
    {
        "--install",
        "--update",
        "--unregister",
        "--uninstall",
        "--set-version",
        "--set-default-version",
        "--set-default",
        "-s",
        "--import",
        "--import-in-place",
        "--export",
        "--manage",
    }
)
# Rule 12
_WRITE_CMDLETS = frozenset({"set-content", "sc", "add-content", "ac", "out-file"})
_NULL_SINKS = frozenset({"/dev/null", "$null", "nul"})
_GRAPHIFY_ALLOWED = frozenset({"update", "query", "path", "explain"})


@dataclass(slots=True)
class _Lexed:
    items: list[tuple[str, str]] = field(default_factory=list)  # ("word" | "op", text)
    nested: list[str] = field(default_factory=list)  # command substitutions inside "..."
    heredocs: int = 0


class _Lexer:
    """A small shell-and-PowerShell tokenizer. It is total (never raises) and linear."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.result = _Lexed()
        self.word: list[str] = []
        self.has_word = False
        self.heredocs: list[tuple[str, bool]] = []

    def _append(self, chunk: str) -> None:
        self.word.append(chunk)
        self.has_word = True

    def _flush(self) -> None:
        if self.has_word:
            self.result.items.append(("word", "".join(self.word)))
        self.word = []
        self.has_word = False

    def _operator(self, op: str) -> None:
        self._flush()
        self.result.items.append(("op", op))

    def _redirect_operator(self, op: str) -> None:
        # `2>`, `*>`: the file-descriptor prefix belongs to the operator, not to the command.
        if self.has_word and ("".join(self.word).isdigit() or "".join(self.word) == "*"):
            self.word = []
            self.has_word = False
        self._operator(op)

    def _peek(self, offset: int = 0) -> str:
        index = self.pos + offset
        return self.text[index] if index < len(self.text) else ""

    def _single_quoted(self) -> None:
        self.has_word = True
        self.pos += 1
        while True:
            end = self.text.find("'", self.pos)
            if end == -1:
                self.word.append(self.text[self.pos :])
                self.pos = len(self.text)
                return
            self.word.append(self.text[self.pos : end])
            self.pos = end + 1
            if self._peek() != "'":
                return
            self.word.append("'")  # PowerShell '' inside single quotes is a literal quote
            self.pos += 1

    def _substitution_end(self, start: int) -> int:
        """Index just past the `)` that closes a `$(` whose content begins at `start`."""
        depth = 1
        index = start
        while index < len(self.text):
            char = self.text[index]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    return index + 1
            index += 1
        return len(self.text)

    def _double_quoted_into(self, close: str | None, end_marker: str | None = None) -> None:
        """Read a double-quoted string (or an expandable here-string) into the current word.
        Command substitutions inside it execute, so their content is queued for analysis."""
        text = self.text
        self.has_word = True
        while self.pos < len(text):
            if end_marker is not None and text.startswith(end_marker, self.pos):
                self.pos += len(end_marker)
                return
            char = text[self.pos]
            if close is not None and char == close:
                self.pos += 1
                return
            if char in "\\`" and self.pos + 1 < len(text):
                follower = text[self.pos + 1]
                if follower in '"\\$`':
                    self.word.append(follower)
                    self.pos += 2
                    continue
            if char == "$" and text.startswith("$(", self.pos):
                end = self._substitution_end(self.pos + 2)
                self.result.nested.append(text[self.pos + 2 : max(end - 1, self.pos + 2)])
                self.word.append(text[self.pos : end])
                self.pos = end
                continue
            if char == "`":
                end = text.find("`", self.pos + 1)
                if end != -1:
                    self.result.nested.append(text[self.pos + 1 : end])
                    self.word.append(text[self.pos : end + 1])
                    self.pos = end + 1
                    continue
            self.word.append(char)
            self.pos += 1

    def _here_string(self) -> bool:
        quote = self._peek(1)
        if quote not in {"'", '"'} or self._peek(2) not in {"\r", "\n"}:
            return False
        marker = "\n" + quote + "@"
        self.has_word = True
        self.pos += 2
        if quote == '"':
            self._double_quoted_into(None, end_marker=marker)
            return True
        end = self.text.find(marker, self.pos)
        if end == -1:
            self.pos = len(self.text)
        else:
            self.word.append(self.text[self.pos : end])
            self.pos = end + len(marker)
        return True

    def _backslash(self) -> None:
        follower = self._peek(1)
        if follower == "\n":
            self.pos += 2
        elif follower == "\r" and self._peek(2) == "\n":
            self.pos += 3
        elif follower and follower in _ESCAPABLE:
            self._append(follower)
            self.pos += 2
        else:
            self._append("\\")
            self.pos += 1

    def _heredoc_start(self) -> None:
        """At `<<`: record the delimiter; the body is skipped at the next newline."""
        self.result.heredocs += 1
        index = self.pos + 2
        strip_tabs = False
        if index < len(self.text) and self.text[index] == "-":
            strip_tabs = True
            index += 1
        while index < len(self.text) and self.text[index] in " \t":
            index += 1
        delimiter: list[str] = []
        quote = self.text[index] if index < len(self.text) else ""
        if quote in {"'", '"'}:
            index += 1
            while index < len(self.text) and self.text[index] != quote:
                delimiter.append(self.text[index])
                index += 1
            index += 1
        else:
            while index < len(self.text) and self.text[index] not in " \t\r\n;|&<>()":
                delimiter.append(self.text[index])
                index += 1
        if delimiter:
            self.heredocs.append(("".join(delimiter), strip_tabs))
        self.pos = index
        self._operator("<")

    def _skip_heredoc_bodies(self) -> None:
        for delimiter, strip_tabs in self.heredocs:
            while self.pos < len(self.text):
                end = self.text.find("\n", self.pos)
                line_end = len(self.text) if end == -1 else end
                line = self.text[self.pos : line_end].rstrip("\r")
                self.pos = len(self.text) if end == -1 else end + 1
                if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                    break
        self.heredocs = []

    def run(self) -> _Lexed:
        text = self.text
        while self.pos < len(text):
            char = text[self.pos]
            if char in " \t\r":
                self._flush()
                self.pos += 1
            elif char == "\n":
                self._operator("\n")
                self.pos += 1
                self._skip_heredoc_bodies()
            elif char == "#" and not self.has_word:
                end = text.find("\n", self.pos)
                self.pos = len(text) if end == -1 else end
            elif char == "'":
                self._single_quoted()
            elif char == '"':
                self.pos += 1
                self._double_quoted_into('"')
            elif char == "@" and not self.has_word and self._here_string():
                continue
            elif char == "$" and self._peek(1) == "(":
                self._operator("(")
                self.pos += 2
            elif char == "\\":
                self._backslash()
            elif char == "`":
                if self._peek(1) == "\n":
                    self.pos += 2
                else:
                    self._operator("`")
                    self.pos += 1
            elif char == "<":
                if text.startswith("<<<", self.pos):
                    self._operator("<")
                    self.pos += 3
                elif text.startswith("<<", self.pos):
                    self._heredoc_start()
                else:
                    self._operator("<")
                    self.pos += 1
            elif char == ">":
                if text.startswith(">>", self.pos):
                    self._redirect_operator(">>")
                    self.pos += 2
                else:
                    self._redirect_operator(">")
                    self.pos += 1
            elif char in "|&":
                double = char + char
                if text.startswith(double, self.pos):
                    self._operator(double)
                    self.pos += 2
                else:
                    self._operator(char)
                    self.pos += 1
            elif char in ";(){}":
                self._operator(char)
                self.pos += 1
            else:
                self._append(char)
                self.pos += 1
        self._flush()
        return self.result


@dataclass(slots=True)
class _Segment:
    words: list[str]
    sep_before: str
    redirects: list[str] = field(default_factory=list)


@dataclass(slots=True)
class _Parsed:
    segments: list[_Segment] = field(default_factory=list)
    ops: set[str] = field(default_factory=set)
    heredocs: int = 0


def _program_name(word: str) -> str:
    name = re.split(r"[\\/]", word)[-1].lower()
    for suffix in _EXE_SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def _program_index(words: Sequence[str]) -> int | None:
    """Index of the word that names the program, skipping assignments and wrappers."""
    index = 0
    while index < len(words):
        word = words[index]
        if _ASSIGNMENT.match(word):
            index += 1
        elif _program_name(word) in _WRAPPERS:
            index += 1
            while index < len(words) and words[index].startswith("-"):
                index += 1
        else:
            return index
    return None


def _split(items: Sequence[tuple[str, str]], parsed: _Parsed) -> list[_Segment]:
    """Cut the token stream into segments; redirect targets go to the segment's `redirects`."""
    segments: list[_Segment] = []
    current = _Segment([], "")
    index = 0
    while index < len(items):
        kind, value = items[index]
        index += 1
        if kind == "word":
            current.words.append(value)
            continue
        parsed.ops.add(value)
        if value in _REDIRECTS:
            if index < len(items) and items[index] == ("op", "&"):
                index += 1  # `>&1`: a file descriptor, not a file
                if index < len(items) and items[index][0] == "word":
                    current.redirects.append("&" + items[index][1])
                    index += 1
            elif index < len(items) and items[index][0] == "word":
                current.redirects.append(items[index][1])
                index += 1
            else:
                current.redirects.append("")
            continue
        if value in _SEPARATORS:
            if current.words or current.redirects:
                segments.append(current)
            current = _Segment([], value)
    if current.words or current.redirects:
        segments.append(current)
    parsed.segments.extend(segments)
    return segments


def _command_string_of(program: str, rest: Sequence[str]) -> str | None:
    """The command text a shell-like program is asked to run, when it is given one."""
    if program in _BASH_SHELLS:
        for index, word in enumerate(rest):
            if _BASH_C_OPTION.match(word) and index + 1 < len(rest):
                return rest[index + 1]
        return None
    lowered = [word.lower() for word in rest]
    if program in _POWERSHELLS:
        for index, word in enumerate(lowered):
            if word in {"-c", "-command"} and index + 1 < len(rest):
                return " ".join(rest[index + 1 :])
        return None
    if program == "cmd":
        for index, word in enumerate(lowered):
            if word in {"/c", "/k", "/r"} and index + 1 < len(rest):
                return " ".join(rest[index + 1 :])
        return None
    if program in {"invoke-expression", "iex"} and rest:
        return " ".join(rest)
    return None


def _wsl_command(rest: Sequence[str]) -> list[str]:
    """The command words that follow wsl's own options."""
    index = 0
    while index < len(rest):
        word = rest[index]
        if word in {"-e", "--exec", "--"}:
            return list(rest[index + 1 :])
        if word in {"-d", "--distribution", "-u", "--user", "--cd"}:
            index += 2
        elif word.startswith("-"):
            index += 1
        else:
            return list(rest[index:])
    return []


def _expand(words: list[str], parsed: _Parsed, depth: int) -> None:
    """Add the commands nested inside a segment (shell -c strings, wsl, iex)."""
    if depth >= MAX_NESTING:
        return
    index = _program_index(words)
    if index is None:
        return
    program = _program_name(words[index])
    rest = words[index + 1 :]
    if program == "wsl":
        inner = _wsl_command(rest)
        if inner:
            parsed.segments.append(_Segment(inner, ";"))
            _expand(inner, parsed, depth + 1)
        return
    command = _command_string_of(program, rest)
    if command is not None:
        _merge(command, parsed, depth + 1)


def _merge(command: str, parsed: _Parsed, depth: int) -> None:
    if depth > MAX_NESTING:
        return
    lexed = _Lexer(command).run()
    parsed.heredocs += lexed.heredocs
    for segment in _split(lexed.items, parsed):
        _expand(segment.words, parsed, depth)
    for nested in lexed.nested:
        _merge(nested, parsed, depth + 1)


def parse_command(command: str) -> _Parsed:
    parsed = _Parsed()
    _merge(command, parsed, 0)
    return parsed


def _segment_program(segment: _Segment) -> tuple[str, list[str]] | None:
    index = _program_index(segment.words)
    if index is None:
        return None
    return _program_name(segment.words[index]), segment.words[index + 1 :]


def _is_gate_token(word: str) -> bool:
    normalized = word.replace("\\", "/")
    return bool(_GATE_PATH.search(normalized)) or normalized.lower() == "scripts.gate"


# -- rule 1: the gate runs alone ----------------------------------------------------------------


def _gate_reasons(parsed: _Parsed) -> list[str]:
    if not any(_is_gate_token(word) for segment in parsed.segments for word in segment.words):
        return []
    reasons: list[str] = []
    if "|" in parsed.ops:
        reasons.append("a pipe")
    if "||" in parsed.ops:
        reasons.append("`||` (it can mask the gate's exit status)")
    if parsed.ops & _REDIRECTS:
        reasons.append("a redirect")
    for segment in parsed.segments:
        if "--no-sigma" in segment.words:
            reasons.append("`--no-sigma` (never in a local command)")
        found = _segment_program(segment)
        if found is None:
            continue
        program, arguments = found
        if program in FILTER_COMMANDS:
            reasons.append(f"the filter `{program}`")
        if segment.sep_before in _SEQUENCE_SEPARATORS:
            if program in {"true", ":", "$true"}:
                reasons.append(f"`; {program}` (it masks the gate's exit status)")
            elif program == "exit" and (not arguments or arguments[0] == "0"):
                reasons.append("`; exit 0` (it masks the gate's exit status)")
    return [f"gate.py must run alone, without {reason}" for reason in reasons]


# -- rules 2-5: git -----------------------------------------------------------------------------


def _git_subcommand(arguments: Sequence[str]) -> tuple[str | None, list[str]]:
    index = 0
    while index < len(arguments):
        word = arguments[index]
        if word in _GIT_OPTIONS_WITH_ARGUMENT:
            index += 2
        elif word.startswith("-"):
            index += 1
        else:
            return word.lower(), list(arguments[index + 1 :])
    return None, []


def _git_segment(segment: _Segment) -> tuple[str | None, list[str]] | None:
    """(subcommand, arguments) when the segment runs git, else None."""
    index = _program_index(segment.words)
    if index is None or _program_name(segment.words[index]) != "git":
        return None
    return _git_subcommand(segment.words[index + 1 :])


def _is_option_prefix(name: str, full: str, minimum: int) -> bool:
    """git accepts any unambiguous prefix of a long option; ambiguous ones are errors there, so
    matching every prefix of at least `minimum` characters can only over-block."""
    return len(name) >= minimum and full.startswith(name)


def _add_everything(arguments: Sequence[str]) -> bool:
    for word in arguments:
        if word in _ADD_EVERYTHING_PATHSPECS:
            return True
        if word.startswith("--"):
            name = word[2:].partition("=")[0]
            if _is_option_prefix(name, "all", 2) or _is_option_prefix(name, "no-ignore-removal", 4):
                return True
        elif word.startswith("-") and "A" in word[1:]:
            return True
    return False


def _commit_option_reasons(arguments: Sequence[str]) -> list[str]:
    """`-a` / `--all` and `--author` among the arguments of `git commit`, reading option values
    as values (so `-m -a` and `--message=--all` are messages, not flags)."""
    reasons: list[str] = []
    index = 0
    while index < len(arguments):
        word = arguments[index]
        index += 1
        if word == "--":
            break
        if word.startswith("--"):
            name, has_value, _ = word[2:].partition("=")
            if name == "all":
                reasons.append(_COMMIT_ALL)
            elif _is_option_prefix(name, "author", 2):
                reasons.append(_COMMIT_AUTHOR)
            if not has_value and any(
                _is_option_prefix(name, option, 2) for option in _COMMIT_LONG_WITH_VALUE
            ):
                index += 1
        elif word.startswith("-") and len(word) > 1:
            for position, char in enumerate(word[1:], start=1):
                if char == "a":
                    reasons.append(_COMMIT_ALL)
                elif char in _COMMIT_SHORT_WITH_VALUE:
                    if position == len(word) - 1:
                        index += 1
                    break
                elif char in _COMMIT_SHORT_WITH_OPTIONAL_VALUE:
                    break
    return reasons


def _sets_user_config(words: Sequence[str]) -> bool:
    for position, word in enumerate(words):
        lowered = word.lower()
        following = words[position + 1].lower() if position + 1 < len(words) else ""
        if lowered.startswith("--"):
            name, has_value, value = lowered[2:].partition("=")
            if not (
                _is_option_prefix(name, "config", 3) or _is_option_prefix(name, "config-env", 7)
            ):
                continue
            if (value if has_value else following).startswith("user."):
                return True
        elif lowered.startswith("-c") and (
            lowered[2:].startswith("user.") or (lowered == "-c" and following.startswith("user."))
        ):
            return True
    return False


def _message_files(arguments: Sequence[str], cwd: Path | None) -> list[str]:
    """Texts of files given with -F/--file (best effort, bounded, never raises)."""
    paths: list[str] = []
    for index, word in enumerate(arguments):
        if word in {"-F", "--file"} and index + 1 < len(arguments):
            paths.append(arguments[index + 1])
        elif word.startswith("--file="):
            paths.append(word[len("--file=") :])
    texts: list[str] = []
    for name in paths:
        if name == "-":
            continue
        candidate = Path(name)
        if cwd is not None and not candidate.is_absolute():
            candidate = cwd / candidate
        try:
            with candidate.open("rb") as handle:
                texts.append(handle.read(MAX_FILE_BYTES).decode("utf-8", errors="replace"))
        except OSError:
            continue
    return texts


def _is_gate_form(words: Sequence[str]) -> bool:
    normalized = [word.replace("\\", "/") for word in words]
    return (
        len(normalized) in {2, 3}
        and bool(_VENV_PYTHON.match(normalized[0]))
        and bool(_GATE_SCRIPT.match(normalized[1]))
        and normalized[2:] in ([], ["--full"])
    )


def _commit_form_ok(command: str, parsed: _Parsed) -> bool:
    """Rule 2: exactly `<venv python> scripts/gate.py [--full] && git commit ...`, nothing else
    (no nested commands, no command substitution in the message)."""
    top = _split(_Lexer(command).run().items, _Parsed())
    if len(top) != 2 or len(parsed.segments) != 2 or parsed.ops != {"&&"}:
        return False
    gate, commit = top
    found = _git_segment(commit)
    return (
        _is_gate_form(gate.words)
        and commit.sep_before == "&&"
        and found is not None
        and found[0] == "commit"
    )


def _identity_reasons(segment: _Segment) -> list[str]:
    """Any word that starts with an identity variable name: `GIT_AUTHOR_NAME=x`, `export ...`,
    `setx GIT_AUTHOR_NAME x`, `$env:GIT_AUTHOR_NAME = 'x'`. Reading it (`$GIT_AUTHOR_NAME`) is
    not matched."""
    if any(_IDENTITY_WORD.match(word) for word in segment.words):
        return ["`GIT_AUTHOR_*` / `GIT_COMMITTER_*`: the git identity is never touched"]
    return []


def _is_local_repository(word: str) -> bool:
    return bool(_LOCAL_PATH.match(word))


def _first_operand(arguments: Sequence[str]) -> str | None:
    index = 0
    while index < len(arguments):
        word = arguments[index]
        if word == "--":
            return arguments[index + 1] if index + 1 < len(arguments) else None
        if word in _GIT_VALUE_OPTIONS:
            index += 2
        elif word.startswith("-"):
            index += 1
        else:
            return word
    return None


def _operands(arguments: Sequence[str]) -> list[str]:
    operands: list[str] = []
    index = 0
    while index < len(arguments):
        word = arguments[index]
        if word in _GIT_VALUE_OPTIONS:
            index += 2
            continue
        if not word.startswith("-"):
            operands.append(word)
        index += 1
    return operands


def _git_network_reasons(subcommand: str | None, arguments: Sequence[str]) -> list[str]:
    if subcommand in _GIT_REMOTE_READS:
        repository = _first_operand(arguments)
        if repository is None or not _is_local_repository(repository):
            return [f"`git {subcommand}` from a remote: only local paths are allowed"]
    if subcommand == "remote" and arguments:
        action = arguments[0].lower()
        if action in {"add", "set-url"}:
            operands = _operands(arguments[1:])
            if len(operands) < 2 or not _is_local_repository(operands[-1]):
                return [f"`git remote {action}` with a URL: only local paths are allowed"]
    return []


def _git_reasons(parsed: _Parsed, raw_command: str, cwd: Path | None) -> list[str]:
    reasons: list[str] = []
    for segment in parsed.segments:
        reasons.extend(_identity_reasons(segment))
        found = _git_segment(segment)
        if found is None:
            continue
        subcommand, arguments = found
        index = _program_index(segment.words)
        global_options = segment.words[(index or 0) + 1 :]
        if _sets_user_config(global_options):
            reasons.append("`-c user.*` / `--config user.*`: the git identity is never touched")
        if subcommand == "commit":
            reasons.extend(_commit_option_reasons(arguments))
            if not _commit_form_ok(raw_command, parsed):
                reasons.append(_COMMIT_FORM)
        if subcommand == "push":
            reasons.append("`git push`: pushing is done by the owner")
        elif subcommand == "tag":
            reasons.append("`git tag`: tagging is done by the owner")
        elif subcommand in {"add", "stage"} and _add_everything(arguments):
            reasons.append("`git add -A` / `--all` / `.`: stage files by explicit path only")
        elif subcommand == "config" and any(
            not word.startswith("-") and word.lower().startswith("user.") for word in arguments
        ):
            reasons.append("`git config user.*`: the git identity is never touched")
        if subcommand in _COMMIT_LIKE:
            texts = [raw_command, *_message_files(arguments, cwd)]
            if any(_TRAILER.search(text) for text in texts):
                reasons.append("a Co-Authored-By trailer in a commit message")
            if any(_EMAIL.search(text) for text in texts):
                reasons.append("an email address in a commit message")
        reasons.extend(_git_network_reasons(subcommand, arguments))
    return reasons


# -- rules 6-12: the rest of the project rules --------------------------------------------------


def _wsl_own_options(rest: Sequence[str]) -> list[str]:
    own: list[str] = []
    index = 0
    while index < len(rest):
        word = rest[index]
        if word in {"-e", "--exec", "--"} or not word.startswith("-"):
            break
        own.append(word.lower())
        index += 2 if word in {"-d", "--distribution", "-u", "--user", "--cd"} else 1
    return own


def _names_a_process(word: str, minimum: int) -> bool:
    """`-Name` / `-ProcessName` of Stop-Process, also abbreviated (PowerShell accepts any
    unambiguous prefix; for Bash's `kill`, whose `-n` is a signal number, the caller asks for at
    least `-na`)."""
    name, _, _ = word.partition(":")
    return (len(name) >= minimum and "-name".startswith(name)) or (
        len(name) >= 4 and "-processname".startswith(name)
    )


def _python_module(program: str, arguments: Sequence[str]) -> str | None:
    """The module of `python -m MODULE ...`."""
    if not _PYTHON.match(program):
        return None
    for index, word in enumerate(arguments):
        if word == "-m" and index + 1 < len(arguments):
            return arguments[index + 1].lower()
        if word.startswith("-m") and len(word) > 2:
            return word[2:].lower()
        if not word.startswith("-"):
            return None
    return None


def _pip_arguments(program: str, arguments: Sequence[str]) -> list[str]:
    """The arguments of a pip invocation (`pip`, `python -m pip`; `uv pip` reaches here as
    `pip` because `uv` is a wrapper), or an empty list."""
    if program in {"pip", "pip3"}:
        return list(arguments)
    if _python_module(program, arguments) == "pip":
        position = next(i for i, w in enumerate(arguments) if w.lower() in {"pip", "-mpip"})
        return list(arguments[position + 1 :])
    return []


def _pip_reasons(arguments: Sequence[str]) -> list[str]:
    for word in arguments:
        lowered = word.lower()
        option = lowered.partition("=")[0]
        if option in _PIP_INDEX_OPTIONS or (
            lowered.startswith(("-i", "-f")) and not lowered.startswith("--") and len(word) > 2
        ):
            return ["pip index and find-links options: packages come from PyPI only"]
        if "git+" in lowered or "://" in lowered:
            return ["pip with a URL or VCS requirement: packages come from PyPI only"]
    return []


def _uv_python_install(words: Sequence[str]) -> bool:
    names = [_program_name(word) for word in words]
    return any(
        names[i] == "uv" and names[i + 1 : i + 3] == ["python", "install"]
        for i in range(len(names) - 2)
    )


def _network_reasons(program: str, arguments: Sequence[str], words: Sequence[str]) -> list[str]:
    lowered = [word.lower() for word in arguments]
    if program in _NETWORK_PROGRAMS:
        return [f"`{program}`: network access is limited to PyPI through pip"]
    if program == "certutil" and any(word.lstrip("-/") == "urlcache" for word in lowered):
        return ["`certutil -urlcache`: network access is limited to PyPI through pip"]
    if any("net.webclient" in word for word in lowered):
        return ["`Net.WebClient`: network access is limited to PyPI through pip"]
    if _uv_python_install(words):
        return ["`uv python install`: interpreters never come from outside PyPI"]
    return _pip_reasons(_pip_arguments(program, arguments))


def _write_reasons(program: str, arguments: Sequence[str], segment: _Segment) -> list[str]:
    reasons: list[str] = []
    lowered = [word.lower() for word in arguments]
    if program in _WRITE_CMDLETS:
        reasons.append(f"`{program}` writes files: use the Edit tool")
    if program == "new-item" and any(
        len(word.partition(":")[0]) >= 3 and "-value".startswith(word.partition(":")[0])
        for word in lowered
    ):
        reasons.append("`New-Item -Value` writes files: use the Edit tool")
    if program in {"tee", "tee-object"} and any(not word.startswith("-") for word in arguments):
        reasons.append(f"`{program}` writes files: use the Edit tool")
    if program == "sed" and any(
        word == "--in-place" or word.startswith("--in-place=") or re.match(r"^-[^-]*i", word)
        for word in arguments
    ):
        reasons.append("`sed -i` writes files: use the Edit tool")
    for target in segment.redirects:
        if not target.startswith("&") and target.lower() not in _NULL_SINKS:
            reasons.append("a redirect into a file: use the Edit tool")
    return reasons


def _is_graphify(program: str, arguments: Sequence[str]) -> bool:
    return program == "graphify" and bool(arguments) and arguments[0].lower() in _GRAPHIFY_ALLOWED


def _segment_reasons(segment: _Segment) -> list[str]:
    found = _segment_program(segment)
    if found is None:
        return _write_reasons("", [], segment)
    program, arguments = found
    lowered = [word.lower() for word in arguments]
    reasons: list[str] = []
    # Rule 6: port 8080 and servers. Words with spaces are quoted text, not tokens.
    if any(_PORT_8080.search(word) for word in segment.words if " " not in word):
        reasons.append("port 8080 is never used on this host")
    module = _python_module(program, arguments)
    if (
        program in _SERVER_PROGRAMS
        or (program == "flask" and "run" in lowered)
        or (module is not None and module in _SERVER_MODULES)
    ):
        reasons.append("development servers are never started (no listener on the host)")
    # Rule 7
    if program in _DOCKER:
        reasons.append("`docker`: Docker on the host is not used by this project")
    # Rule 8
    if program in _KILL_BY_NAME or (program == "taskkill" and bool({"/im", "-im"} & set(lowered))):
        reasons.append(f"`{program}`: never kill processes by image name; use the PID")
    elif program in _STOP_PROCESS and (
        segment.sep_before == "|"
        or any(_names_a_process(word, 3 if program == "kill" else 2) for word in lowered)
    ):
        reasons.append(f"`{program}` by name: never kill processes by name; use the PID")
    if program in _POWERSHELLS and any(
        len(word) >= 2 and ("-encodedcommand".startswith(word) or word == "-ec") for word in lowered
    ):
        reasons.append("an encoded PowerShell command cannot be checked")
    if _is_graphify(program, arguments):
        return reasons  # rules 9-12 never block graphify commands
    reasons.extend(_network_reasons(program, arguments, segment.words))
    # Rule 10
    if program in _ATTACK_TOOLS or program.startswith(_ATTACK_PREFIXES):
        reasons.append(f"`{program}`: scanners and attack tools never run here")
    # Rule 11
    if program == "wsl" and any(
        option.partition("=")[0] in _WSL_CHANGES for option in _wsl_own_options(arguments)
    ):
        reasons.append("`wsl` installation change: the WSL distribution is never modified")
    reasons.extend(_write_reasons(program, arguments, segment))
    return reasons


def _project_reasons(parsed: _Parsed) -> list[str]:
    reasons: list[str] = []
    if parsed.heredocs:
        reasons.append("a heredoc (`<<`): write files with the Edit tool")
    for segment in parsed.segments:
        reasons.extend(_segment_reasons(segment))
    return reasons


def evaluate(command: str, cwd: Path | None = None) -> list[str]:
    """Return the reasons this command must be blocked (empty: allowed)."""
    parsed = parse_command(command)
    reasons = _gate_reasons(parsed)
    reasons.extend(_git_reasons(parsed, command, cwd))
    reasons.extend(_project_reasons(parsed))
    return list(dict.fromkeys(reasons))


def _read_payload(stdin: TextIO | None) -> object:
    if stdin is not None:
        raw = stdin.read()
    else:
        raw = sys.stdin.buffer.read(MAX_STDIN_BYTES).decode("utf-8")
    return json.loads(raw)


def main(stdin: TextIO | None = None, stderr: TextIO | None = None) -> int:
    err = stderr if stderr is not None else sys.stderr
    try:
        payload = _read_payload(stdin)
    except (OSError, ValueError) as error:  # includes JSON and Unicode decoding errors
        print(f"guard: unreadable hook input ({type(error).__name__})", file=err)
        return EXIT_ERROR
    if not isinstance(payload, dict):
        print("guard: hook input is not a JSON object", file=err)
        return EXIT_ERROR
    tool_name = payload.get("tool_name")
    if not isinstance(tool_name, str):
        print("guard: hook input has no tool_name", file=err)
        return EXIT_ERROR
    if tool_name not in GUARDED_TOOLS:
        return EXIT_ALLOW
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        print("guard: hook input has no command string", file=err)
        return EXIT_ERROR
    cwd_value = payload.get("cwd")
    cwd = Path(cwd_value) if isinstance(cwd_value, str) and cwd_value else None
    reasons = evaluate(command, cwd)
    if not reasons:
        return EXIT_ALLOW
    print("guard: BLOCKED. " + "; ".join(reasons) + ".", file=err)
    print("See CLAUDE.md section 5 (gate and hook rules) and section 1 (machine rules).", file=err)
    return EXIT_BLOCK


if __name__ == "__main__":  # pragma: no cover - run by run_guard.sh; tests call main()
    sys.exit(main())

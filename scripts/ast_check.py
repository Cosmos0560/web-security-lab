#!/usr/bin/env python
"""AST check (PLAN.md D14, D15, D32): forbidden code in `src/` and `tests/`, on every path, also
on paths no test reaches. A guardrail, not a sandbox.

Usage: `python scripts/ast_check.py src tests`. Exit 0 clean, 1 findings, 2 usage error.

Everywhere checked:
* process creation, network and native-code modules (imports in every form, attribute access);
* `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `os.posix_spawn*`, `os.fork*`, `os.startfile`;
* `importlib`, `runpy`, `sys.modules`, bare-name calls of the builtins `eval`, `exec`, `compile` and
  `__import__` (attribute calls such as `re.compile(...)` stay allowed, D32), `getattr`, `setattr`,
  `delattr` and `vars` on the `os`, `sys` and `builtins` modules;
* `sqlite3.connect` only with the string literal `":memory:"`.
In `src/` everywhere except `webseclab/cli.py` ("only the CLI writes", D15): no file-writing calls
(`open` in a write, append, create or update mode, or with a mode that is not a literal;
the `Path` methods that change files; the `shutil`, `os` and `tempfile` writers).
Inside the toy app (`webseclab/lab`, `webseclab/wsgi`, `webseclab/classes`): no filesystem access
at all (`open`, `io.open`, `os`, `pathlib`, `shutil`, `tempfile`, `glob` and kin, and the
filesystem functions of `os.path` / `posixpath` / `ntpath`).

`scripts/` is exempt (CLAUDE.md section 2) and is never passed to this check.
"""

from __future__ import annotations

import ast
import sys
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

BANNED_MODULES = frozenset(
    {
        # D14
        "subprocess",
        "socket",
        "urllib.request",
        # D15: process creation
        "pty",
        "multiprocessing",
        "concurrent.futures.process",
        "concurrent.futures.ProcessPoolExecutor",
        "asyncio",
        # D15: network
        "http.client",
        "http.server",
        "socketserver",
        "ssl",
        "ftplib",
        "smtplib",
        "poplib",
        "imaplib",
        "xmlrpc",
        "webbrowser",
        "wsgiref.simple_server",
        "wsgiref.handlers",
        # D15: native code and bypasses
        "ctypes",
        "importlib",
        "runpy",  # owner decision (P3): runs a module by name, like importlib
        # Same spirit (recorded as a deviation): the C modules behind the bans above.
        "_socket",
        "_ssl",
        "_posixsubprocess",
        "_winapi",
        "_multiprocessing",
        "posix",
        "nt",
    }
)
BANNED_NAMES = frozenset({"sys.modules"})
BANNED_BUILTIN_CALLS = frozenset({"eval", "exec", "compile", "__import__"})
REFLECTION_CALLS = frozenset({"getattr", "setattr", "delattr", "vars"})
REFLECTION_GUARDED_MODULES = frozenset({"os", "sys", "builtins"})
OS_PROCESS_EXACT = frozenset({"system", "popen", "startfile"})
OS_PROCESS_PREFIXES = ("exec", "spawn", "posix_spawn", "fork")
SQLITE_CONNECT = "sqlite3.connect"
MEMORY_DATABASE = ":memory:"

TOY_APP_PACKAGES = frozenset({"lab", "wsgi", "classes"})
TOY_APP_BANNED_MODULES = frozenset(
    {
        "os",
        "pathlib",
        "shutil",
        "tempfile",
        "glob",
        "fileinput",
        "filecmp",
        "linecache",
        "mmap",
        "shelve",
        "dbm",
        "zipfile",
        "tarfile",
        "io.open",
        "io.open_code",
        "io.FileIO",
        "_io",
        "codecs.open",
    }
)
TOY_APP_BANNED_BUILTIN_CALLS = frozenset({"open"})
# P2 sqlite hardening (owner-accepted, PLAN.md changelog 2026-11-28): an injected payload must not
# gain stacked statements through executescript.
TOY_APP_BANNED_ATTRIBUTES = frozenset({"executescript"})
# "Only the CLI writes" (D15, enforced from P3).
WRITING_CLI = ("webseclab", "cli.py")
# Path methods that change the filesystem. `replace` is not listed: it cannot be told apart from
# `str.replace` without knowing the receiver's type.
WRITING_METHODS = frozenset(
    {
        "chmod",
        "hardlink_to",
        "mkdir",
        "rename",
        "rmdir",
        "symlink_to",
        "touch",
        "unlink",
        "write_bytes",
        "write_text",
    }
)
WRITING_FUNCTIONS = frozenset(
    {
        *(
            f"shutil.{name}"
            for name in (
                "chown",
                "copy",
                "copy2",
                "copyfile",
                "copyfileobj",
                "copymode",
                "copystat",
                "copytree",
                "make_archive",
                "move",
                "rmtree",
                "unpack_archive",
            )
        ),
        *(
            f"os.{name}"
            for name in (
                "link",
                "makedirs",
                "mkdir",
                "open",
                "remove",
                "removedirs",
                "rename",
                "renames",
                "replace",
                "rmdir",
                "symlink",
                "truncate",
                "unlink",
            )
        ),
        "tempfile.NamedTemporaryFile",
        "tempfile.TemporaryFile",
        "tempfile.SpooledTemporaryFile",
        "tempfile.TemporaryDirectory",
        "tempfile.mkdtemp",
        "tempfile.mkstemp",
    }
)
# Module-level `open` functions: the mode is their second argument. Any other `.open(...)` is a
# path-like object's method, whose mode is the first argument.
OPEN_FUNCTIONS = frozenset({"io.open", "codecs.open", "gzip.open", "bz2.open", "lzma.open"})
WRITE_MODE_CHARS = frozenset("wax+")
PATH_MODULES = ("posixpath", "ntpath", "os.path")
PATH_FILESYSTEM_FUNCTIONS = frozenset(
    {
        "exists",
        "lexists",
        "isfile",
        "isdir",
        "islink",
        "ismount",
        "isjunction",
        "getsize",
        "getmtime",
        "getatime",
        "getctime",
        "realpath",
        "abspath",
        "samefile",
        "sameopenfile",
        "samestat",
        "expanduser",
        "expandvars",
    }
)


@dataclass(frozen=True, slots=True, order=True)
class Finding:
    path: str
    line: int
    column: int
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}:{self.column}: {self.message}"


def _within(name: str, modules: Iterable[str]) -> str | None:
    for module in modules:
        if name == module or name.startswith(module + "."):
            return module
    return None


def _os_process_function(name: str) -> bool:
    if not name.startswith("os."):
        return False
    attribute = name.split(".")[1]
    return attribute in OS_PROCESS_EXACT or attribute.startswith(OS_PROCESS_PREFIXES)


class _Checker(ast.NodeVisitor):
    def __init__(self, path: str, *, toy_app: bool, read_only: bool) -> None:
        self.path = path
        self.toy_app = toy_app
        self.read_only = read_only
        self.aliases: dict[str, str] = {}
        self.findings: set[Finding] = set()

    # -- reporting -----------------------------------------------------------------------------
    def _report(self, node: ast.AST, message: str) -> None:
        line = getattr(node, "lineno", 0)
        column = getattr(node, "col_offset", 0) + 1
        self.findings.add(Finding(self.path, line, column, message))

    def _dotted_problem(self, name: str) -> str | None:
        """Why the fully qualified name `name` is forbidden, or None."""
        module = _within(name, BANNED_MODULES)
        if module is not None:
            return f"forbidden module `{module}` (`{name}`)"
        if _within(name, BANNED_NAMES):
            return f"forbidden `{name}`"
        if _os_process_function(name):
            return f"forbidden process call `{name}`"
        if self.read_only and name in WRITING_FUNCTIONS:
            return f"file writing outside the CLI (`{name}`)"
        if name.startswith("builtins.") and name.split(".")[1] in BANNED_BUILTIN_CALLS:
            return f"forbidden builtin `{name}`"
        if self.toy_app:
            module = _within(name, TOY_APP_BANNED_MODULES)
            if module is not None:
                return f"filesystem access in the toy app (`{name}`)"
            for path_module in PATH_MODULES:
                prefix = path_module + "."
                if name.startswith(prefix) and name[len(prefix) :] in PATH_FILESYSTEM_FUNCTIONS:
                    return f"filesystem access in the toy app (`{name}`)"
        return None

    def _check_name(self, node: ast.AST, name: str) -> None:
        problem = self._dotted_problem(name)
        if problem is not None:
            self._report(node, problem)

    # -- name resolution -----------------------------------------------------------------------
    def resolve(self, node: ast.expr) -> str | None:
        """The fully qualified name an expression refers to, through import aliases."""
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id)
        if isinstance(node, ast.Attribute):
            base = self.resolve(node.value)
            return None if base is None else f"{base}.{node.attr}"
        return None

    def collect_aliases(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname is not None:
                        self.aliases[alias.asname] = alias.name
                    else:
                        top = alias.name.split(".")[0]
                        self.aliases[top] = top
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                for alias in node.names:
                    if alias.name != "*":
                        self.aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    # -- visitors ------------------------------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._check_name(node, alias.name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module is None or node.level != 0:
            return
        self._check_name(node, node.module)
        for alias in node.names:
            if alias.name == "*":
                if node.module in REFLECTION_GUARDED_MODULES or (
                    self.toy_app and node.module in PATH_MODULES
                ):
                    self._report(node, f"star import from `{node.module}`")
            else:
                self._check_name(node, f"{node.module}.{alias.name}")

    def visit_Attribute(self, node: ast.Attribute) -> None:
        name = self.resolve(node)
        if name is not None:
            self._check_name(node, name)
        if self.read_only and node.attr in WRITING_METHODS:
            # Any receiver, for the same reason as below.
            self._report(node, f"file writing outside the CLI (`.{node.attr}`)")
        if self.toy_app and node.attr in TOY_APP_BANNED_ATTRIBUTES:
            # Any receiver: the connection's type is not known statically.
            self._report(node, f"`.{node.attr}` in the toy app (runs several statements at once)")
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        name = self.aliases.get(node.id)
        if name is not None and isinstance(node.ctx, ast.Load):
            self._check_name(node, name)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Name) and func.id not in self.aliases:
            if func.id in BANNED_BUILTIN_CALLS:
                self._report(node, f"forbidden builtin call `{func.id}(...)`")
            elif self.toy_app and func.id in TOY_APP_BANNED_BUILTIN_CALLS:
                self._report(node, f"filesystem access in the toy app (`{func.id}(...)`)")
            elif func.id in REFLECTION_CALLS and node.args:
                target = self.resolve(node.args[0])
                if target in REFLECTION_GUARDED_MODULES:
                    self._report(node, f"`{func.id}` on the `{target}` module")
                else:
                    for arg in node.args[1:2]:
                        if (
                            self.toy_app
                            and isinstance(arg, ast.Constant)
                            and arg.value in TOY_APP_BANNED_ATTRIBUTES
                        ):
                            self._report(
                                node, f"`{func.id}` reaching `.{arg.value}` in the toy app"
                            )
        if self.resolve(func) == SQLITE_CONNECT and not _memory_connect(node):
            self._report(node, 'sqlite3.connect only with the literal ":memory:"')
        if self.read_only:
            self._check_open_mode(node)
        self.generic_visit(node)

    def _check_open_mode(self, node: ast.Call) -> None:
        """Refuse an `open` call that writes, or whose mode cannot be read from the source."""
        func = node.func
        name = self.resolve(func)
        bare = isinstance(func, ast.Name) and func.id == "open" and func.id not in self.aliases
        if bare or name in OPEN_FUNCTIONS:
            position = 1
        elif isinstance(func, ast.Attribute) and func.attr == "open" and name != "os.open":
            position = 0
        else:
            return
        mode: ast.expr | None = node.args[position] if len(node.args) > position else None
        for keyword in node.keywords:
            if keyword.arg == "mode":
                mode = keyword.value
        if mode is None:
            return  # the default mode reads
        if not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)):
            self._report(node, "file writing outside the CLI (`open` with a non-literal mode)")
        elif WRITE_MODE_CHARS & set(mode.value):
            self._report(node, f"file writing outside the CLI (`open` mode {mode.value!r})")

    def check_sqlite_references(self, tree: ast.AST) -> None:
        """`sqlite3.connect` used other than as a direct call (aliasing it hides the database)."""
        called = {id(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)}
        for node in ast.walk(tree):
            if (
                isinstance(node, (ast.Attribute, ast.Name))
                and isinstance(node.ctx, ast.Load)
                and id(node) not in called
                and self.resolve(node) == SQLITE_CONNECT
            ):
                self._report(node, "sqlite3.connect may only be called directly")


def _memory_connect(node: ast.Call) -> bool:
    if any(keyword.arg == "uri" or keyword.arg is None for keyword in node.keywords):
        return False
    database: ast.expr | None = node.args[0] if node.args else None
    for keyword in node.keywords:
        if keyword.arg == "database":
            database = keyword.value
    return isinstance(database, ast.Constant) and database.value == MEMORY_DATABASE


def is_toy_app(path: Path) -> bool:
    parts = path.parts
    return any(
        part == "webseclab" and index + 1 < len(parts) and parts[index + 1] in TOY_APP_PACKAGES
        for index, part in enumerate(parts)
    )


def is_read_only(path: Path) -> bool:
    """True for every module under `src/` except the CLI, the one module allowed to write."""
    parts = path.parts
    for index, part in enumerate(parts[:-1]):
        if part == "src" and parts[index + 1] == "webseclab":
            return parts[index + 1 :] != WRITING_CLI
    return False


def check_source(
    source: str, path: str, *, toy_app: bool = False, read_only: bool = False
) -> list[Finding]:
    """Findings for one module's source text."""
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as error:
        return [Finding(path, error.lineno or 0, error.offset or 0, "syntax error")]
    checker = _Checker(path, toy_app=toy_app, read_only=read_only)
    checker.collect_aliases(tree)
    checker.visit(tree)
    checker.check_sqlite_references(tree)
    return sorted(checker.findings)


def iter_python_files(paths: Iterable[Path]) -> Iterator[Path]:
    for path in paths:
        if path.is_dir():
            yield from sorted(p for p in path.rglob("*.py") if "__pycache__" not in p.parts)
        elif path.suffix == ".py":
            yield path


def check_paths(paths: Iterable[Path]) -> list[Finding]:
    findings: list[Finding] = []
    for path in iter_python_files(paths):
        source = path.read_text(encoding="utf-8")
        findings.extend(
            check_source(
                source, path.as_posix(), toy_app=is_toy_app(path), read_only=is_read_only(path)
            )
        )
    return findings


def main(argv: Sequence[str] | None = None, *, out: TextIO | None = None) -> int:
    stream = out if out is not None else sys.stdout
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments:
        print("usage: ast_check.py PATH [PATH ...]", file=stream)
        return EXIT_USAGE
    paths = [Path(argument) for argument in arguments]
    missing = [str(path) for path in paths if not path.exists()]
    if missing:
        print(f"ast_check: no such path: {', '.join(missing)}", file=stream)
        return EXIT_USAGE
    findings = check_paths(paths)
    for finding in findings:
        print(finding, file=stream)
    count = len(list(iter_python_files(paths)))
    print(f"ast_check: {count} files, {len(findings)} findings", file=stream)
    return EXIT_FINDINGS if findings else EXIT_CLEAN


if __name__ == "__main__":  # pragma: no cover - the gate runs it as a script; tests call main()
    sys.exit(main())

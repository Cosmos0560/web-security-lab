"""AST check (D14, D15, D32): one fixture per banned form, the allowed forms, and the real tree.

Fixture sources are plain strings: the check parses them, nothing here imports a banned module.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from scripts import ast_check
from scripts.ast_check import check_source, is_read_only, is_toy_app

REPO = Path(__file__).resolve().parent.parent


def problems(source: str, *, toy_app: bool = False) -> list[str]:
    return [finding.message for finding in check_source(source, "fixture.py", toy_app=toy_app)]


BANNED_EVERYWHERE = [
    # D14, every form
    "import subprocess",
    "import subprocess as sp",
    "from subprocess import run",
    "from subprocess import Popen as P",
    "import socket",
    "from socket import create_connection",
    "import urllib.request",
    "from urllib import request",
    "from urllib.request import urlopen",
    "import urllib\nurllib.request.urlopen('x')",
    "import os\nos.system('x')",
    "import os\nrun = os.system",
    "from os import system",
    "import os as o\no.system('x')",
    # D15 process creation
    "import os\nos.popen('x')",
    "import os\nos.execv('x', [])",
    "import os\nos.execlpe('x')",
    "import os\nos.spawnl(0, 'x')",
    "import os\nos.posix_spawn('x', [], {})",
    "import os\nos.posix_spawnp('x', [], {})",
    "import os\nos.fork()",
    "import os\nos.forkpty()",
    "import os\nos.startfile('x')",
    "import pty",
    "import multiprocessing",
    "from multiprocessing import Process",
    "from concurrent.futures import ProcessPoolExecutor",
    "import concurrent.futures.process",
    "import asyncio",
    # D15 network
    "import http.client",
    "from http import client",
    "from http.server import HTTPServer",
    "import socketserver",
    "import ssl",
    "import ftplib",
    "import smtplib",
    "import poplib",
    "import imaplib",
    "import xmlrpc.client",
    "import webbrowser",
    "import wsgiref.simple_server",
    "from wsgiref import handlers",
    # D15 native code and bypasses
    "import ctypes",
    "import importlib",
    "import importlib.metadata",
    "from importlib import metadata",
    "from importlib.metadata import version",
    "import runpy",
    "from runpy import run_path",
    "import runpy as r\nr.run_module('x')",
    "eval('1')",
    "exec('x = 1')",
    "compile('1', 'f', 'eval')",
    "__import__('os')",
    "import builtins\nbuiltins.eval('1')",
    "import sys\nsys.modules['x'] = None",
    "from sys import modules",
    "import os\ngetattr(os, 'system')",
    "import os\nsetattr(os, 'environ', {})",
    "import os as o\ngetattr(o, 'sys' + 'tem')",
    "import sys\ngetattr(sys, 'modules')",
    "import os\nvars(os)",
    "from os import *",
    # same-spirit additions: the C modules behind the bans
    "import _socket",
    "import _posixsubprocess",
    "import _winapi",
    "import posix",
    "import nt",
    # sqlite only in memory
    "import sqlite3\nsqlite3.connect('lab.db')",
    "import sqlite3\nsqlite3.connect(path)",
    "import sqlite3\nsqlite3.connect(database='lab.db')",
    "import sqlite3\nsqlite3.connect(':memory:', uri=True)",
    "import sqlite3\nsqlite3.connect(**options)",
    "import sqlite3\nsqlite3.connect()",
    "from sqlite3 import connect\nconnect('lab.db')",
    "import sqlite3\nopen_db = sqlite3.connect",
]


@pytest.mark.parametrize("source", BANNED_EVERYWHERE)
def test_banned_forms_are_refused(source: str) -> None:
    assert problems(source), source


ALLOWED_EVERYWHERE = [
    "import http.cookies",
    "from http import cookies, HTTPStatus",
    "from http import HTTPStatus",
    "import urllib.parse",
    "from urllib.parse import quote",
    "import re\nre.compile('x')",
    "import re\npattern = re.compile",
    "def evaluate(x):\n    return x\nevaluate(1)",
    "retrieval = 1\nprint(retrieval)",
    "obj.eval()",
    "obj.exec()",
    "x.compile('y')",
    "import sqlite3\nsqlite3.connect(':memory:')",
    "import sqlite3\nsqlite3.connect(database=':memory:')",
    "from sqlite3 import connect\nconnect(':memory:')",
    "import sqlite3\nconn: sqlite3.Connection",
    "import os\nos.environ.get('X')",
    "import os\nos.sep",
    "import os\ngetattr(obj, 'system')",
    "getattr(thing, 'name')",
    "import sys\nsys.platform == 'win32'",
    "import wsgiref.util\nimport wsgiref.validate",
    "from wsgiref.headers import Headers",
    "import io\nio.StringIO()",
    "from pathlib import Path\nPath('x').read_text()",
    "with open('report.txt', encoding='utf-8') as handle:\n    handle.read()",
    "from . import sibling",
    "from .module import *",
    "import shlex, posixpath\nposixpath.normpath('a/../b')",
]


@pytest.mark.parametrize("source", ALLOWED_EVERYWHERE)
def test_allowed_forms_pass(source: str) -> None:
    assert problems(source) == [], source


TOY_APP_BANNED = [
    "open('x')",
    "import io\nio.open('x')",
    "from io import open",
    "import io\nio.FileIO('x')",
    "import os",
    "from os import path",
    "import os.path",
    "import pathlib",
    "from pathlib import Path",
    "import shutil",
    "import tempfile",
    "import glob",
    "import zipfile",
    "import codecs\ncodecs.open('x')",
    "import posixpath\nposixpath.exists('x')",
    "import posixpath\nposixpath.realpath('x')",
    "import posixpath as pp\npp.isfile('x')",
    "from posixpath import abspath",
    "import ntpath\nntpath.getsize('x')",
    "from posixpath import *",
]


@pytest.mark.parametrize("source", TOY_APP_BANNED)
def test_toy_app_has_no_filesystem_access(source: str) -> None:
    assert problems(source, toy_app=True), source


TOY_APP_ALLOWED = [
    "import posixpath\nposixpath.normpath('/srv/../etc')",
    "import posixpath\nposixpath.join('a', 'b')",
    "from posixpath import commonpath",
    "import io\nio.BytesIO(b'')",
    "import html, hashlib, shlex",
    "import http.cookies",
    "import sqlite3\nsqlite3.connect(':memory:')",
    "conn.execute('SELECT 1')",
    "conn.executemany('INSERT INTO t VALUES (?)', rows)",
    "execute_script = 1",
]


EXECUTESCRIPT_FORMS = [
    "conn.executescript('SELECT 1; SELECT 2')",
    "state.db.conn.executescript(sql)",
    "run = conn.executescript",
    "getattr(conn, 'executescript')('SELECT 1')",
]


@pytest.mark.parametrize("source", EXECUTESCRIPT_FORMS)
def test_executescript_is_banned_in_the_toy_app(source: str) -> None:
    assert any("executescript" in message for message in problems(source, toy_app=True)), source


@pytest.mark.parametrize("source", EXECUTESCRIPT_FORMS)
def test_executescript_is_allowed_outside_the_toy_app(source: str) -> None:
    assert problems(source) == [], source


@pytest.mark.parametrize("source", TOY_APP_ALLOWED)
def test_toy_app_allowed_forms(source: str) -> None:
    assert problems(source, toy_app=True) == [], source


def test_file_reading_outside_the_toy_app_is_allowed() -> None:
    source = "from pathlib import Path\nimport os\nos.path.exists('x')\nopen('x')"
    assert problems(source) == []
    assert problems(source, toy_app=True)


# -- only the CLI writes (D15) -------------------------------------------------------------------

WRITING_FORMS = [
    "open('x', 'w')",
    "open('x', 'a')",
    "open('x', 'xb')",
    "open('x', 'r+')",
    "open('x', mode='wt')",
    "open('x', mode)",
    "import io\nio.open('x', 'w')",
    "from io import open as opener\nopener('x', 'a')",
    "import gzip\ngzip.open('x', 'wb')",
    "path.open('w')",
    "path.open(mode='a')",
    "from pathlib import Path\nPath('x').write_text('y')",
    "path.write_bytes(b'y')",
    "path.mkdir(parents=True)",
    "path.touch()",
    "path.unlink()",
    "path.rmdir()",
    "path.rename('b')",
    "path.chmod(0o600)",
    "path.symlink_to('b')",
    "path.hardlink_to('b')",
    "writer = path.write_text",
    "import shutil\nshutil.copy('a', 'b')",
    "import shutil\nshutil.copyfile('a', 'b')",
    "import shutil\nshutil.move('a', 'b')",
    "import shutil\nshutil.rmtree('a')",
    "from shutil import copytree",
    "import os\nos.makedirs('a')",
    "import os\nos.remove('a')",
    "import os\nos.replace('a', 'b')",
    "import os\nos.open('a', 0)",
    "import tempfile\ntempfile.NamedTemporaryFile()",
]


@pytest.mark.parametrize("source", WRITING_FORMS)
def test_writing_is_refused_in_src_outside_the_cli(source: str) -> None:
    messages = [f.message for f in check_source(source, "m.py", read_only=True)]
    assert any(m.startswith("file writing outside the CLI") for m in messages), source
    assert problems(source) == [], "the same source is allowed where writing is"


@pytest.mark.parametrize(
    "source",
    [
        "open('x')",
        "open('x', 'r')",
        "open('x', 'rb')",
        "open('x', encoding='utf-8')",
        "import io\nio.open('x', 'r')",
        "path.open()",
        "path.open('rb')",
        "path.read_text()",
        "path.read_bytes()",
        "text.replace('a', 'b')",
        "import shutil\nshutil.which('x')",
        "import os\nos.environ.get('X')",
        "vfs.read('/x')",
    ],
)
def test_reading_is_allowed_in_src(source: str) -> None:
    assert check_source(source, "m.py", read_only=True) == [], source


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("src/webseclab/cli.py", False),
        ("src/webseclab/artifacts.py", True),
        ("src/webseclab/detect/base.py", True),
        ("src/webseclab/classes/xss/cli.py", True),
        ("src/webseclab/lab/vfs.py", True),
        ("tests/test_cli.py", False),
        ("scripts/gate.py", False),
    ],
)
def test_read_only_paths(path: str, expected: bool) -> None:
    assert is_read_only(Path(path)) is expected


def test_main_refuses_writing_in_a_temporary_src_tree(tmp_path: Path) -> None:
    package = tmp_path / "src" / "webseclab"
    package.mkdir(parents=True)
    for name in ("cli.py", "artifacts.py"):
        (package / name).write_text("p.write_text('y')\n", encoding="utf-8", newline="\n")
    out = io.StringIO()
    assert ast_check.main([str(tmp_path / "src")], out=out) == 1
    assert "artifacts.py:1:1: file writing outside the CLI (`.write_text`)" in out.getvalue()
    assert "cli.py" not in out.getvalue()


def test_finding_has_position_and_text() -> None:
    (finding,) = check_source("x = 1\nimport socket\n", "src/m.py")
    assert (finding.path, finding.line, finding.column) == ("src/m.py", 2, 1)
    assert str(finding) == "src/m.py:2:1: forbidden module `socket` (`socket`)"


def test_syntax_error_is_a_finding() -> None:
    (finding,) = check_source("def (:\n", "bad.py")
    assert finding.message == "syntax error"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("src/webseclab/lab/vfs.py", True),
        ("src/webseclab/wsgi/app.py", True),
        ("src/webseclab/classes/sqli/vulnerable.py", True),
        ("src/webseclab/cli.py", False),
        ("src/webseclab/detect/base.py", False),
        ("src/webseclab/logs/formats.py", False),
        ("tests/lab/test_x.py", False),
        ("webseclab", False),
    ],
)
def test_toy_app_paths(path: str, expected: bool) -> None:
    assert is_toy_app(Path(path)) is expected


def test_main_on_a_temporary_tree(tmp_path: Path) -> None:
    lab = tmp_path / "src" / "webseclab" / "lab"
    lab.mkdir(parents=True)
    (lab / "state.py").write_text("open('x')\n", encoding="utf-8", newline="\n")
    (tmp_path / "src" / "webseclab" / "cli.py").write_text(
        "open('x')\n", encoding="utf-8", newline="\n"
    )
    cache = lab / "__pycache__"
    cache.mkdir()
    (cache / "junk.py").write_text("import socket\n", encoding="utf-8", newline="\n")
    (tmp_path / "notes.txt").write_text("import socket\n", encoding="utf-8", newline="\n")
    out = io.StringIO()
    code = ast_check.main([str(tmp_path / "src"), str(tmp_path / "notes.txt")], out=out)
    assert code == 1
    text = out.getvalue()
    assert "state.py:1:1: filesystem access in the toy app" in text
    assert "cli.py" not in text
    assert "junk.py" not in text
    assert text.rstrip().endswith("ast_check: 2 files, 1 findings")


def test_main_clean_file(tmp_path: Path) -> None:
    module = tmp_path / "ok.py"
    module.write_text("import re\nre.compile('x')\n", encoding="utf-8", newline="\n")
    out = io.StringIO()
    assert ast_check.main([str(module)], out=out) == 0
    assert out.getvalue() == "ast_check: 1 files, 0 findings\n"


def test_main_usage_errors(tmp_path: Path) -> None:
    out = io.StringIO()
    assert ast_check.main([], out=out) == 2
    assert ast_check.main([str(tmp_path / "missing")], out=out) == 2
    assert "no such path" in out.getvalue()


@pytest.mark.slow  # the gate's ast-check step runs the same check on every commit
@pytest.mark.reads_repository
def test_real_src_and_tests_are_clean() -> None:
    out = io.StringIO()
    assert ast_check.main([str(REPO / "src"), str(REPO / "tests")], out=out) == 0, out.getvalue()

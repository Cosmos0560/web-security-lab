"""Run `python -m webseclab` in this process, for the entry-point test.

`runpy` loads and runs a module by name, so the AST check bans it in `src/` and `tests/`, like
`importlib`. This module is in the exempt `scripts/` folder and takes no module name, so a test
gets this one run and nothing else.
"""

from __future__ import annotations

import runpy


def run_webseclab_main() -> None:
    """Execute `webseclab/__main__.py` as `__main__`. It ends in SystemExit with the exit code."""
    runpy.run_module("webseclab", run_name="__main__", alter_sys=False)

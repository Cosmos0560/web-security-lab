"""The `webseclab` command line (PLAN.md section 2.9). Entry point `main(argv) -> int`.

Commands: `detect`, `demo`, `gen-logs`, `diff`, `eval` (the export arrives in P7).
Exit codes: 0 success (with or without alerts); 1 alerts found with `--fail-on-alert`, or drift
found with `--check`; 2 usage or input error. Only the writers write, and only below `--root`.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from webseclab import __version__, artifacts
from webseclab.classes.catalog import CLASSES
from webseclab.demo import demo_report
from webseclab.detect.registry import class_ids, detectors_for
from webseclab.detect.report import json_report, text_report
from webseclab.detect.runner import run_detectors
from webseclab.metrics.tables import MarkerError, metrics_table

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


class InputError(Exception):
    """A file could not be read or parsed; reported with exit code 2."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webseclab",
        description="Blue-team web security lab (educational, in-process only).",
    )
    parser.add_argument("--version", action="store_true", help="print the version and exit")
    commands = parser.add_subparsers(dest="command")

    detect = commands.add_parser("detect", help="run the detectors on an access log")
    detect.add_argument("log", type=Path, help="access log (combined format plus Origin)")
    detect.add_argument("--app-log", type=Path, help="the matching app log (JSONL)")
    detect.add_argument(
        "--class",
        dest="classes",
        action="append",
        choices=class_ids(),
        help="only this class (repeatable)",
    )
    detect.add_argument("--format", choices=("text", "json"), default="text")
    detect.add_argument(
        "--fail-on-alert", action="store_true", help="exit 1 when there is at least one alert"
    )

    demo = commands.add_parser(
        "demo", help="run one class against both variants of the toy app, in-process"
    )
    demo.add_argument("class_id", metavar="CLASS", choices=class_ids())

    for name, help_text in (
        ("gen-logs", "regenerate labs/*/logs, labs/*/alert.example.json and examples/demo"),
        ("diff", "regenerate labs/*/fix.diff"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--check", action="store_true", help="only report drift (exit 1)")
        command.add_argument("--root", type=Path, default=Path("."), help="repository root")

    evaluate = commands.add_parser("eval", help="print or regenerate the metrics table")
    mode = evaluate.add_mutually_exclusive_group()
    mode.add_argument(
        "--write-readme",
        action="store_true",
        help="write the tables into README.md and docs/owasp-mapping.md",
    )
    mode.add_argument("--check", action="store_true", help="only report table drift (exit 1)")
    evaluate.add_argument("--root", type=Path, default=Path("."), help="repository root")
    return parser


def _read_text(path: Path) -> str:
    try:
        return path.read_bytes().decode("utf-8", "replace")
    except OSError as error:
        raise InputError(f"cannot read {path}: {error.strerror or error}") from error


def run_detect(args: argparse.Namespace, out: TextIO) -> int:
    access_text = _read_text(args.log)
    app_text = _read_text(args.app_log) if args.app_log is not None else None
    result = run_detectors(
        detectors_for(args.classes),
        access_text,
        app_text,
        source_file=args.log.as_posix(),
    )
    out.write(json_report(result) if args.format == "json" else text_report(result))
    if args.fail_on_alert and result.alerts:
        return EXIT_FINDINGS
    return EXIT_OK


def _write(root: Path, files: dict[str, str]) -> None:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)


def run_generator(args: argparse.Namespace, out: TextIO, group: artifacts.Group) -> int:
    root: Path = args.root
    if not root.is_dir():
        raise InputError(f"not a directory: {root}")
    if args.check:
        drifted = artifacts.drift(root, [group])
        for path in drifted:
            print(f"drift: {path}", file=out)
        print(f"{group.value} --check: {len(drifted)} file(s) differ", file=out)
        return EXIT_FINDINGS if drifted else EXIT_OK
    files = artifacts.generated_files(root, [group])
    _write(root, files)
    print(f"{group.value}: wrote {len(files)} file(s)", file=out)
    return EXIT_OK


def run_eval(args: argparse.Namespace, out: TextIO) -> int:
    if args.write_readme or args.check:
        return run_generator(args, out, artifacts.Group.README)
    rows = [artifacts.class_metrics(entry) for entry in CLASSES]
    out.write(metrics_table(rows))
    return EXIT_OK


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """Run the CLI in-process and return the exit code."""
    out = stdout if stdout is not None else sys.stdout
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as stop:  # argparse exits on --help (0) and on usage errors (2)
        return stop.code if isinstance(stop.code, int) else EXIT_USAGE
    if args.version:
        print(__version__, file=out)
        return EXIT_OK
    try:
        if args.command == "detect":
            return run_detect(args, out)
        if args.command == "demo":
            out.write(demo_report(args.class_id))
            return EXIT_OK
        if args.command == "gen-logs":
            return run_generator(args, out, artifacts.Group.LOGS)
        if args.command == "diff":
            return run_generator(args, out, artifacts.Group.DIFF)
        if args.command == "eval":
            return run_eval(args, out)
    except (InputError, MarkerError) as error:
        print(f"webseclab: {error}", file=out)
        return EXIT_USAGE
    parser.print_usage(out)
    return EXIT_USAGE

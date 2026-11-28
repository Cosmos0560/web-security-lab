"""Generated, committed, drift-checked files (PLAN.md D18, D19, D28, section 2.6).

Per class: `labs/<class>/logs/{attack,benign,evasion}.{access.log,app.jsonl}` (driven through the
VULNERABLE app with the injected clock), `labs/<class>/alert.example.json` (the first alert on the
attack log) and `labs/<class>/fix.diff` (difflib over the two variant sources). Plus the metrics
and OWASP blocks in README.md, `docs/owasp-mapping.md`, and `examples/demo/` (the mixed log and the
expected `detect` output, written by `gen-logs`). Everything is computed in memory;
`generated_files` is the single source for the CLI writers (`gen-logs`, `diff`,
`eval --write-readme`) and for repo_check's drift check.
"""

from __future__ import annotations

import difflib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from types import ModuleType

from webseclab.classes.catalog import CLASSES, ClassEntry
from webseclab.classes.scenarios import Scenario, run
from webseclab.demo_log import DEMO_START, demo_scenarios
from webseclab.detect.model import Alert, alert_json
from webseclab.detect.registry import detectors_for
from webseclab.detect.report import text_report
from webseclab.detect.runner import run_detectors
from webseclab.logs.formats import pairing_mismatches
from webseclab.metrics.rates import ClassMetrics, EvasionSample, measure
from webseclab.metrics.tables import (
    OWASP_BEGIN,
    OWASP_END,
    metrics_block,
    owasp_block,
    owasp_document,
    replace_block,
)
from webseclab.wsgi.app import Variant

README = "README.md"
OWASP_DOC = "docs/owasp-mapping.md"
DEMO_ACCESS = "examples/demo/access.log"
DEMO_APP = "examples/demo/app.jsonl"
DEMO_EXPECTED = "examples/demo/expected-detect.txt"


class Kind(StrEnum):
    ATTACK = "attack"
    BENIGN = "benign"
    EVASION = "evasion"


@dataclass(frozen=True, slots=True)
class Dataset:
    class_id: str
    kind: Kind
    scenarios: tuple[Scenario, ...]
    access_text: str
    app_text: str

    @property
    def access_path(self) -> str:
        return f"labs/{self.class_id}/logs/{self.kind.value}.access.log"

    @property
    def app_path(self) -> str:
        return f"labs/{self.class_id}/logs/{self.kind.value}.app.jsonl"

    def alerts(self) -> list[Alert]:
        result = run_detectors(
            detectors_for([self.class_id]),
            self.access_text,
            self.app_text,
            source_file=self.access_path,
        )
        return list(result.alerts)


class GenerationError(RuntimeError):
    """A generated dataset broke an invariant (for example the D17 line pairing)."""


def evasion_requests(entry: ClassEntry) -> tuple[Scenario, ...]:
    """The requests of every evasion sample, in the order they are sent."""
    return tuple(request for sample in entry.evasions for request in sample.requests)


def evasion_lines(entry: ClassEntry) -> dict[str, tuple[int, ...]]:
    """Per sample, the 1-based evasion-log lines that its limitation is about."""
    lines: dict[str, tuple[int, ...]] = {}
    before = 0
    for sample in entry.evasions:
        lines[sample.name] = tuple(before + position + 1 for position in sample.targets)
        before += len(sample.requests)
    return lines


def dataset(entry: ClassEntry, kind: Kind) -> Dataset:
    """Drive the class's scenarios of one kind through a fresh VULNERABLE app (D18)."""
    scenarios, start = {
        Kind.ATTACK: (entry.attacks, entry.attack_start),
        Kind.BENIGN: (entry.benign, entry.benign_start),
        Kind.EVASION: (evasion_requests(entry), entry.evasion_start),
    }[kind]
    _, sink = run(scenarios, Variant.VULNERABLE, start=start)
    mismatches = pairing_mismatches(sink.access, sink.app)
    if mismatches or len(sink.access) != len(scenarios):
        raise GenerationError(f"{entry.info.class_id} {kind.value}: pairing broken at {mismatches}")
    return Dataset(entry.info.class_id, kind, tuple(scenarios), sink.access_text(), sink.app_text())


def source_path(module: ModuleType) -> str:
    """The repository-relative path of a module under src/."""
    return "src/" + module.__name__.replace(".", "/") + ".py"


def fix_diff(entry: ClassEntry) -> str:
    """The unified diff from `vulnerable.py` to `fixed.py`, exactly as the sources are."""
    texts = []
    for module in (entry.vulnerable, entry.fixed):
        if module.__file__ is None:  # pragma: no cover - class modules are always files
            raise GenerationError(f"{module.__name__} has no source file")
        texts.append(Path(module.__file__).read_text(encoding="utf-8").splitlines(keepends=True))
    lines = difflib.unified_diff(
        texts[0],
        texts[1],
        fromfile="a/" + source_path(entry.vulnerable),
        tofile="b/" + source_path(entry.fixed),
    )
    return "".join(lines)


def hard_negative_lines(scenarios: Sequence[Scenario]) -> list[int]:
    """1-based log lines of the hard-negative scenarios (one request, one line per scenario)."""
    return [number for number, s in enumerate(scenarios, start=1) if s.hard_negative]


def class_metrics(entry: ClassEntry) -> ClassMetrics:
    attack = dataset(entry, Kind.ATTACK)
    benign = dataset(entry, Kind.BENIGN)
    return measure(
        entry.info.class_id,
        attack_lines=len(attack.scenarios),
        attack_alerts=attack.alerts(),
        benign_lines=len(benign.scenarios),
        benign_alerts=benign.alerts(),
        hard_negative_lines=hard_negative_lines(benign.scenarios),
        evasion_alerts=dataset(entry, Kind.EVASION).alerts(),
        evasion_samples=evasion_samples(entry),
    )


def evasion_samples(entry: ClassEntry) -> list[EvasionSample]:
    lines = evasion_lines(entry)
    return [EvasionSample(lines[s.name], s.reaches_vulnerability) for s in entry.evasions]


def class_files(entry: ClassEntry) -> dict[str, str]:
    """Generated logs and the alert example of one class (what `gen-logs` writes)."""
    files: dict[str, str] = {}
    attack = dataset(entry, Kind.ATTACK)
    for data in (attack, dataset(entry, Kind.BENIGN), dataset(entry, Kind.EVASION)):
        files[data.access_path] = data.access_text
        files[data.app_path] = data.app_text
    alerts = attack.alerts()
    if not alerts:
        raise GenerationError(f"{entry.info.class_id}: no alert on the attack log")
    files[f"labs/{entry.info.class_id}/alert.example.json"] = alert_json(alerts[0])
    return files


def demo_files() -> dict[str, str]:
    """`examples/demo/`: the mixed log and what `detect` prints for it."""
    scenarios = demo_scenarios()
    _, sink = run(scenarios, Variant.VULNERABLE, start=DEMO_START)
    mismatches = pairing_mismatches(sink.access, sink.app)
    if mismatches or len(sink.access) != len(scenarios):
        raise GenerationError(f"demo log: pairing broken at {mismatches}")
    access, app = sink.access_text(), sink.app_text()
    result = run_detectors(detectors_for(None), access, app, source_file=DEMO_ACCESS)
    return {DEMO_ACCESS: access, DEMO_APP: app, DEMO_EXPECTED: text_report(result)}


def log_files() -> dict[str, str]:
    files: dict[str, str] = {}
    for entry in CLASSES:
        files.update(class_files(entry))
    files.update(demo_files())
    return files


def diff_files() -> dict[str, str]:
    return {f"labs/{entry.info.class_id}/fix.diff": fix_diff(entry) for entry in CLASSES}


def readme_text(current: str) -> str:
    """README.md with both tables regenerated (raises MarkerError without their markers)."""
    text = replace_block(current, metrics_block([class_metrics(entry) for entry in CLASSES]))
    block = owasp_block([entry.info for entry in CLASSES])
    return replace_block(text, block, begin=OWASP_BEGIN, end=OWASP_END)


def table_files(readme: str) -> dict[str, str]:
    """The files that hold generated tables (what `eval --write-readme` writes)."""
    return {
        README: readme_text(readme),
        OWASP_DOC: owasp_document([entry.info for entry in CLASSES]),
    }


class Group(StrEnum):
    LOGS = "gen-logs"
    DIFF = "diff"
    README = "eval"


def generated_files(root: Path, groups: Sequence[Group] = tuple(Group)) -> dict[str, str]:
    """Every generated file of the given groups, as it must be. README needs the current file."""
    makers: dict[Group, Callable[[], dict[str, str]]] = {
        Group.LOGS: log_files,
        Group.DIFF: diff_files,
        Group.README: lambda: table_files(_read(root / README) or ""),
    }
    files: dict[str, str] = {}
    for group in groups:
        files.update(makers[group]())
    return files


def _read(path: Path) -> str | None:
    try:
        return path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def drift(root: Path, groups: Sequence[Group] = tuple(Group)) -> list[str]:
    """Repository-relative paths whose content differs from a fresh regeneration (or is missing)."""
    return sorted(
        path
        for path, expected in generated_files(root, groups).items()
        if _read(root / path) != expected
    )

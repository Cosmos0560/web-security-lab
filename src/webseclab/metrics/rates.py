"""Per-class rates (PLAN.md D19). A line is one access-log line; it counts as flagged when any
alert references it or its paired app-log line (line i of the app log belongs to line i of the
access log)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from webseclab.detect.model import Alert


def flagged_lines(alerts: Iterable[Alert]) -> frozenset[int]:
    lines: set[int] = set()
    for alert in alerts:
        lines.update(alert.access_lines)
        lines.update(alert.app_lines)
    return frozenset(lines)


@dataclass(frozen=True, slots=True)
class ClassMetrics:
    class_id: str
    attack_lines: int
    attack_flagged: int
    benign_lines: int
    benign_flagged: int
    hard_negatives: int
    hard_negatives_flagged: int
    # Counted in samples, not lines; their lines are in none of the counts above. "Working"
    # samples get what they are after on the vulnerable app, so each one not flagged is a real
    # blind spot; "failing" samples get nowhere there.
    working_samples: int
    working_flagged: int
    failing_samples: int
    failing_flagged: int


@dataclass(frozen=True, slots=True)
class EvasionSample:
    """The evasion-log lines one sample is about, and whether it works on the toy app."""

    lines: tuple[int, ...]
    reaches_vulnerability: bool


def measure(
    class_id: str,
    *,
    attack_lines: int,
    attack_alerts: Iterable[Alert],
    benign_lines: int,
    benign_alerts: Iterable[Alert],
    hard_negative_lines: Iterable[int],
    evasion_alerts: Iterable[Alert],
    evasion_samples: Iterable[EvasionSample],
) -> ClassMetrics:
    """A sample is flagged when any alert references one of the lines it is about."""
    evasion_flags = flagged_lines(evasion_alerts)
    samples = list(evasion_samples)
    working = [s for s in samples if s.reaches_vulnerability]
    failing = [s for s in samples if not s.reaches_vulnerability]
    attack_flags = {n for n in flagged_lines(attack_alerts) if 1 <= n <= attack_lines}
    benign_flags = {n for n in flagged_lines(benign_alerts) if 1 <= n <= benign_lines}
    hard = set(hard_negative_lines)
    return ClassMetrics(
        class_id=class_id,
        attack_lines=attack_lines,
        attack_flagged=len(attack_flags),
        benign_lines=benign_lines,
        benign_flagged=len(benign_flags),
        hard_negatives=len(hard),
        hard_negatives_flagged=len(hard & benign_flags),
        working_samples=len(working),
        working_flagged=sum(bool(evasion_flags.intersection(s.lines)) for s in working),
        failing_samples=len(failing),
        failing_flagged=sum(bool(evasion_flags.intersection(s.lines)) for s in failing),
    )


def rate(part: int, whole: int) -> str:
    """A percentage with one decimal, or `n/a` for an empty denominator."""
    return "n/a" if whole == 0 else f"{100 * part / whole:.1f}%"

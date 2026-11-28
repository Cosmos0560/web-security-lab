"""Run detectors over log text: parse both logs, run every selected detector, sort the alerts."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from webseclab.detect.base import Detector
from webseclab.detect.model import Alert
from webseclab.logs.formats import parse_access_log, parse_app_log


@dataclass(frozen=True, slots=True)
class DetectionResult:
    alerts: tuple[Alert, ...]
    access_lines: int
    access_skipped: tuple[int, ...]
    app_lines: int
    app_skipped: tuple[int, ...]


def run_detectors(
    detectors: Sequence[Detector],
    access_text: str,
    app_text: str | None = None,
    *,
    source_file: str,
) -> DetectionResult:
    access = parse_access_log(access_text)
    app = parse_app_log(app_text) if app_text is not None else None
    app_records = app.records if app is not None else ()
    alerts: list[Alert] = []
    for detector in detectors:
        alerts.extend(detector.detect(access.records, app_records, source_file=source_file))
    alerts.sort(key=lambda alert: (alert.access_lines, alert.rule_id))
    return DetectionResult(
        alerts=tuple(alerts),
        access_lines=len(access.records) + len(access.skipped),
        access_skipped=access.skipped,
        app_lines=len(app.records) + len(app.skipped) if app is not None else 0,
        app_skipped=app.skipped if app is not None else (),
    )

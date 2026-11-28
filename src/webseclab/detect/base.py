"""The Detector protocol (PLAN.md section 2.5) and shared helpers.

Detectors receive numbered records, `(line number, record)`, because alerts reference the 1-based
line numbers of the files they came from and a parsed log may have skipped unparseable lines.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from webseclab.detect.model import Alert, DetectorInfo
from webseclab.logs.formats import AccessRecord, AppRecord

NumberedAccess = tuple[int, AccessRecord]
NumberedApp = tuple[int, AppRecord]
JoinKey = tuple[object, str, str, str]


class Detector(Protocol):
    info: DetectorInfo

    def detect(
        self,
        access: Sequence[NumberedAccess],
        app: Sequence[NumberedApp],
        *,
        source_file: str,
    ) -> list[Alert]: ...


def access_key(record: AccessRecord) -> JoinKey:
    return (record.timestamp, record.client_ip, record.method, record.target)


def app_key(record: AppRecord) -> JoinKey:
    return (record.ts, record.client_ip, record.method, record.target)


class AppIndex:
    """Joins access lines to app-log lines on (`ts`, `client_ip`, `method`, `target`) (D17).
    Equal keys are paired in order, so repeated identical requests still pair one to one."""

    def __init__(self, app: Sequence[NumberedApp]) -> None:
        self._by_key: dict[JoinKey, list[NumberedApp]] = {}
        for item in app:
            self._by_key.setdefault(app_key(item[1]), []).append(item)
        self._used: dict[JoinKey, int] = {}

    def pair(self, record: AccessRecord) -> NumberedApp | None:
        key = access_key(record)
        candidates = self._by_key.get(key, [])
        used = self._used.get(key, 0)
        if used >= len(candidates):
            return None
        self._used[key] = used + 1
        return candidates[used]


class AccessIndex:
    """The reverse join, for detectors that start from the app log. Same key, same order."""

    def __init__(self, access: Sequence[NumberedAccess]) -> None:
        self._by_key: dict[JoinKey, list[NumberedAccess]] = {}
        for item in access:
            self._by_key.setdefault(access_key(item[1]), []).append(item)
        self._used: dict[JoinKey, int] = {}

    def pair(self, record: AppRecord) -> NumberedAccess | None:
        key = app_key(record)
        candidates = self._by_key.get(key, [])
        used = self._used.get(key, 0)
        if used >= len(candidates):
            return None
        self._used[key] = used + 1
        return candidates[used]


def truncate_evidence(text: str, limit: int = 200) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."

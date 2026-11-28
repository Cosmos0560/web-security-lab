"""WEBLAB-AUTH-001: ten or more failed logins from one client address within two minutes.
WEBLAB-AUTH-002: a successful login within ten minutes after the last failure of such a burst,
from the same address or for an account the burst tried. For this rule a burst stays active, once
it has crossed the threshold, while each next failure from its address arrives within the AUTH-001
window of the one before.

A failed login is a 401 answer to `POST /login` in the access log, which is what the Sigma rule of
AUTH-001 counts too; a throttled attempt on the fixed app is one of them. The app log adds the user
names, which is how guessing one account and spraying many differ, and it is the only place that
says whose login succeeded, so AUTH-002 needs it.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import unquote

from webseclab.classes.brute_force import INFO
from webseclab.detect.base import AppIndex, NumberedAccess, NumberedApp, truncate_evidence
from webseclab.detect.decode import split_target
from webseclab.detect.model import Alert, DetectorInfo, Severity
from webseclab.detect.window import bursts
from webseclab.logs.formats import AccessRecord, Event

SIGMA_BASE_ID = "1f6c9a52-3b84-4d17-9e65-2a8c4f0b7d31"
SIGMA_RULE_ID = "8d2e5b17-6a49-4c03-b1f8-95d7e3a2c640"
THRESHOLD = 10
SPAN = timedelta(minutes=2)
# How long after a burst's last failure a successful login is still tied to it (AUTH-002).
SUCCESS_WINDOW = timedelta(minutes=10)
_LOGIN_EVENTS = frozenset({Event.AUTH_LOGIN_FAILED, Event.AUTH_THROTTLED})

Attempt = tuple[int, AccessRecord, NumberedApp | None]


@dataclass(frozen=True, slots=True)
class Burst:
    """The failed logins of one address that belong together, oldest first."""

    attempts: tuple[Attempt, ...]

    @property
    def client_ip(self) -> str:
        return self.attempts[0][1].client_ip

    @property
    def crossed_at(self) -> datetime:
        """When the failure that made the count reach the threshold arrived."""
        # A burst starts with the first window that is full, which holds exactly THRESHOLD events.
        return self.attempts[THRESHOLD - 1][1].timestamp

    def up_to(self, moment: datetime) -> tuple[Attempt, ...]:
        """The failures of this burst that had arrived by `moment`."""
        return tuple(a for a in self.attempts if a[1].timestamp <= moment)

    def names(self, until: datetime | None = None) -> list[str]:
        """The user names tried (up to `until`), first seen first. Empty without the app log."""
        return list(
            dict.fromkeys(
                str(paired[1].detail["username"])
                for _, record, paired in self.attempts
                if paired is not None
                and paired[1].event in _LOGIN_EVENTS
                and (until is None or record.timestamp <= until)
            )
        )


def is_failed_login(record: AccessRecord) -> bool:
    # The server decodes the path once before routing, so `/%6cogin` is a login too.
    path = unquote(split_target(record.target)[0])
    return record.method == "POST" and record.status == 401 and path == "/login"


def paired_lines(access: Sequence[NumberedAccess], app: Sequence[NumberedApp]) -> list[Attempt]:
    """Every access line with its app-log line, if any."""
    index = AppIndex(app)
    return [(line, record, index.pair(record)) for line, record in access]


def failures_by_address(requests: Iterable[Attempt]) -> list[list[Attempt]]:
    """The failed logins of each client address, oldest first."""
    by_address: dict[str, list[Attempt]] = {}
    for line, record, paired in requests:
        if is_failed_login(record):
            by_address.setdefault(record.client_ip, []).append((line, record, paired))
    for attempts in by_address.values():
        attempts.sort(key=lambda attempt: (attempt[1].timestamp, attempt[0]))
    return list(by_address.values())


def _full_windows(attempts: Sequence[Attempt]) -> list[range]:
    times = [record.timestamp for _, record, _ in attempts]
    lines = [line for line, _, _ in attempts]
    return bursts(times, lines, span=SPAN, threshold=THRESHOLD)


def failed_bursts(requests: Iterable[Attempt]) -> list[Burst]:
    """The AUTH-001 bursts, per client address."""
    return [
        Burst(tuple(attempts[i] for i in window))
        for attempts in failures_by_address(requests)
        for window in _full_windows(attempts)
    ]


def active_bursts(requests: Iterable[Attempt]) -> list[Burst]:
    """The bursts as AUTH-002 sees them: from the first full window of AUTH-001 on, a burst goes
    on while each next failure arrives within SPAN of the one before, however slow that has
    become. A longer pause ends it."""
    found: list[Burst] = []
    for attempts in failures_by_address(requests):
        runs: list[list[Attempt]] = [[attempts[0]]]
        for attempt in attempts[1:]:
            if attempt[1].timestamp - runs[-1][-1][1].timestamp > SPAN:
                runs.append([])
            runs[-1].append(attempt)
        for run in runs:
            windows = _full_windows(run)
            if windows:
                found.append(Burst(tuple(run[windows[0].start :])))
    return found


class BruteForceDetector:
    info = DetectorInfo(
        rule_id="WEBLAB-AUTH-001",
        class_id=INFO.class_id,
        title="Repeated failed logins from one address",
        severity=INFO.severity,
        attack_ids=INFO.attack_ids,
        sigma_rule_ids=(SIGMA_RULE_ID, SIGMA_BASE_ID),
    )

    def detect(
        self,
        access: Sequence[NumberedAccess],
        app: Sequence[NumberedApp],
        *,
        source_file: str,
    ) -> list[Alert]:
        return [
            self._alert(burst, source_file) for burst in failed_bursts(paired_lines(access, app))
        ]

    def _alert(self, burst: Burst, source_file: str) -> Alert:
        first, last = burst.attempts[0][1], burst.attempts[-1][1]
        seconds = int((last.timestamp - first.timestamp).total_seconds())
        count = len(burst.attempts)
        names = burst.names()
        listed = ", ".join(names) if names else "unknown without the app log"
        return Alert(
            rule_id=self.info.rule_id,
            rule_name=self.info.title,
            class_id=self.info.class_id,
            severity=self.info.severity,
            timestamp=first.timestamp,
            src_ip=first.client_ip,
            # One targeted account is worth naming; a spray has no single user.
            user=names[0] if len(names) == 1 else None,
            session_id=None,
            method=first.method,
            target=first.target,
            user_agent=first.user_agent,
            http_status=first.status,
            source_file=source_file,
            access_lines=tuple(line for line, _, _ in burst.attempts),
            app_lines=tuple(paired[0] for _, _, paired in burst.attempts if paired is not None),
            evidence=truncate_evidence(
                f"{count} failed logins over {seconds} s; user names: {listed}"
            ),
            message=f"{count} failed logins from {first.client_ip} over {seconds} s",
        )


class LoginAfterBurstDetector:
    info = DetectorInfo(
        rule_id="WEBLAB-AUTH-002",
        class_id=INFO.class_id,
        title="Successful login after a brute-force burst",
        severity=Severity.HIGH,
        attack_ids=INFO.attack_ids,
        # Python only: the pinned Splunk backend refuses a `temporal_ordered` correlation.
        sigma_rule_ids=(),
    )

    def detect(
        self,
        access: Sequence[NumberedAccess],
        app: Sequence[NumberedApp],
        *,
        source_file: str,
    ) -> list[Alert]:
        requests = paired_lines(access, app)
        found = active_bursts(requests)
        alerts: list[Alert] = []
        for line, record, paired in requests:
            if paired is None or paired[1].event is not Event.AUTH_LOGIN_SUCCEEDED:
                continue
            username = str(paired[1].detail["username"])
            matched = _burst_before(found, record, username)
            if matched is None:
                continue
            burst, how = matched
            failures = burst.up_to(record.timestamp)
            seconds = int((record.timestamp - failures[-1][1].timestamp).total_seconds())
            alerts.append(
                Alert(
                    rule_id=self.info.rule_id,
                    rule_name=self.info.title,
                    class_id=self.info.class_id,
                    severity=self.info.severity,
                    timestamp=record.timestamp,
                    src_ip=record.client_ip,
                    user=username,
                    session_id=paired[1].session_id,
                    method=record.method,
                    target=record.target,
                    user_agent=record.user_agent,
                    http_status=record.status,
                    source_file=source_file,
                    access_lines=(line,),
                    app_lines=(paired[0],),
                    # The user name stays out of `message`: only `evidence` is escaped on output.
                    evidence=truncate_evidence(
                        f"login of {username} succeeded {seconds} s after the last of "
                        f"{len(failures)} failed logins from {burst.client_ip}; matched by {how}"
                    ),
                    message=(
                        f"Successful login from {record.client_ip} after a brute-force burst "
                        f"from {burst.client_ip}"
                    ),
                )
            )
        return alerts


def _burst_before(
    found: Sequence[Burst], success: AccessRecord, username: str
) -> tuple[Burst, str] | None:
    """The burst this success belongs to and why: one from the same address if there is one,
    otherwise one that had tried this account; the one with the latest failure of those."""
    best: tuple[Burst, str] | None = None
    best_rank: tuple[bool, datetime] | None = None
    for burst in found:
        if success.timestamp < burst.crossed_at:
            continue
        # The last failure seen so far: a failure after the success cannot move the window.
        last_failure = burst.up_to(success.timestamp)[-1][1].timestamp
        if success.timestamp - last_failure > SUCCESS_WINDOW:
            continue
        same_address = burst.client_ip == success.client_ip
        same_account = username in burst.names(until=success.timestamp)
        if not (same_address or same_account):
            continue
        rank = (same_address, last_failure)
        if best_rank is None or rank > best_rank:
            how = " and ".join(
                label
                for label, matches in (("address", same_address), ("account", same_account))
                if matches
            )
            best, best_rank = (burst, how), rank
    return best

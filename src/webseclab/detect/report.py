"""What `detect` prints: text with one line per alert group, or JSON with every alert and its
group id (PLAN.md sections 2.9 and 2.10). The CLI and `examples/demo/expected-detect.txt` share it.
"""

from __future__ import annotations

from webseclab.detect.grouping import Actor, AlertGroup, group_alerts, group_ids
from webseclab.detect.model import alerts_json
from webseclab.detect.runner import DetectionResult
from webseclab.logs.formats import escape_field


def _lines(group: AlertGroup) -> str:
    """The first and last log lines the group references, in the access log when it has any."""
    numbers = [n for alert in group.alerts for n in alert.access_lines]
    word = "line"
    if not numbers:
        numbers = [n for alert in group.alerts for n in alert.app_lines]
        word = "app line"
    first, last = min(numbers), max(numbers)
    return f"{word} {first}" if first == last else f"{word}s {first}-{last}"


def group_line(group: AlertGroup) -> str:
    """One group on one line. Times are the first and last alert's; the rest describes the first
    alert. Everything that came from a log is escaped like the access log escapes it, so that no
    control character reaches the terminal."""
    first, last = group.alerts[0], group.alerts[-1]
    actor = escape_field(first.src_ip)
    if group.actor is Actor.SESSION:
        actor += f" session {escape_field(group.name)}"
    users = list(dict.fromkeys(a.user for a in group.alerts if a.user is not None))
    if users:
        actor += f" user {', '.join(escape_field(user) for user in users)}"
    when = first.timestamp.isoformat()
    if last.timestamp != first.timestamp:
        when += f" to {last.timestamp.isoformat()}"
    count = len(group.alerts)
    what = "1 alert" if count == 1 else f"{count} alerts"
    lead = "" if count == 1 else "first: "
    return (
        f"{group.group_id} {first.rule_id} {first.severity.value} {actor} {when}: "
        f"{what}, {_lines(group)}; {lead}{escape_field(first.message)}; "
        f'{escape_field(first.method)} "{escape_field(first.target)}"; '
        f'evidence "{escape_field(first.evidence)}"'
    )


def summary(result: DetectionResult, groups: int) -> str:
    counts: dict[str, int] = {}
    for alert in result.alerts:
        counts[alert.class_id] = counts.get(alert.class_id, 0) + 1
    per_class = ", ".join(f"{key}: {value}" for key, value in sorted(counts.items()))
    text = f"{len(result.alerts)} alert(s)"
    if per_class:
        text += f" in {groups} group(s) ({per_class})"
    text += f"; access log: {result.access_lines} line(s), {len(result.access_skipped)} skipped"
    if result.app_lines or result.app_skipped:
        text += f"; app log: {result.app_lines} line(s), {len(result.app_skipped)} skipped"
    return text


def text_report(result: DetectionResult) -> str:
    """One line per group, then the summary; ends with LF."""
    groups = group_alerts(result.alerts)
    lines = [group_line(group) for group in groups]
    lines.append(summary(result, len(groups)))
    return "".join(line + "\n" for line in lines)


def json_report(result: DetectionResult) -> str:
    return alerts_json(result.alerts, group_ids(result.alerts))

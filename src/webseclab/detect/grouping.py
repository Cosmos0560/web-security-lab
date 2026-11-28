"""Alert grouping for `detect` output (PLAN.md section 2.10).

A group is one rule, one actor and one stretch of time. The actor is the session for the rules that
are about what a signed-in user did, and the client address for every other rule. An alert joins
the group while it follows the one before it by no more than `GROUP_GAP`; a longer pause starts a
new group. Grouping only folds the output: every alert is still there, unchanged, in the JSON.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum

from webseclab.detect.model import Alert

# The same five minutes as the IDOR enumeration window; the boundary counts, as in `window.py`.
GROUP_GAP = timedelta(minutes=5)


class Actor(StrEnum):
    CLIENT = "client"
    SESSION = "session"


# One entry per rule, so that a new rule has to say what it groups by (a test checks this).
GROUPED_BY: dict[str, Actor] = {
    "WEBLAB-SQLI-001": Actor.CLIENT,
    "WEBLAB-XSS-001": Actor.CLIENT,
    "WEBLAB-XSS-002": Actor.CLIENT,
    "WEBLAB-AUTH-001": Actor.CLIENT,
    "WEBLAB-AUTH-002": Actor.CLIENT,
    "WEBLAB-IDOR-001": Actor.SESSION,
    "WEBLAB-IDOR-002": Actor.SESSION,
    "WEBLAB-PATH-001": Actor.CLIENT,
    "WEBLAB-CMDI-001": Actor.CLIENT,
}


@dataclass(frozen=True, slots=True)
class AlertGroup:
    group_id: str  # g001, g002, ... in output order
    actor: Actor
    name: str  # the session id or the client address
    # Positions in the list that was grouped, oldest alert first.
    members: tuple[int, ...]
    alerts: tuple[Alert, ...]


def actor_of(alert: Alert) -> tuple[Actor, str]:
    """What this alert is grouped by. A rule grouped by session falls back to the client address
    when the alert has no session (no app log, or an anonymous request)."""
    if GROUPED_BY[alert.rule_id] is Actor.SESSION and alert.session_id is not None:
        return Actor.SESSION, alert.session_id
    return Actor.CLIENT, alert.src_ip


def group_alerts(alerts: Sequence[Alert]) -> list[AlertGroup]:
    """The groups, ordered like the alerts themselves: by first referenced line, then rule."""
    buckets: dict[tuple[str, Actor, str], list[int]] = {}
    for position, alert in enumerate(alerts):
        buckets.setdefault((alert.rule_id, *actor_of(alert)), []).append(position)
    found: list[tuple[Actor, str, list[int]]] = []
    for (_, actor, name), positions in buckets.items():
        positions.sort(key=lambda i: (alerts[i].timestamp, i))
        run = [positions[0]]
        for position in positions[1:]:
            if alerts[position].timestamp - alerts[run[-1]].timestamp > GROUP_GAP:
                found.append((actor, name, run))
                run = []
            run.append(position)
        found.append((actor, name, run))
    found.sort(key=lambda group: min((alerts[i].access_lines, alerts[i].rule_id) for i in group[2]))
    return [
        AlertGroup(
            group_id=f"g{number:03d}",
            actor=actor,
            name=name,
            members=tuple(members),
            alerts=tuple(alerts[i] for i in members),
        )
        for number, (actor, name, members) in enumerate(found, start=1)
    ]


def group_ids(alerts: Sequence[Alert]) -> list[str]:
    """The group id of each alert, in the order of `alerts`."""
    ids = [""] * len(alerts)
    for group in group_alerts(alerts):
        for position in group.members:
            ids[position] = group.group_id
    return ids

"""The sliding window of the aggregation detectors (PLAN.md section 2.5).

A window ends at one event and holds every event of the same group that is no older than `span`
(the boundary counts: an event exactly `span` earlier is inside). When the number of distinct keys
in a window reaches the threshold, every event in that window is flagged. Flagged windows that
share events are one burst, so one episode raises one alert.

This window slides with the events. A SIEM that cuts time into fixed buckets can split a burst
that this one keeps together (see the class writeups).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Hashable, Sequence
from datetime import datetime, timedelta


def bursts(
    times: Sequence[datetime],
    keys: Sequence[Hashable],
    *,
    span: timedelta,
    threshold: int,
) -> list[range]:
    """Index ranges of the bursts in one group's events, which must be sorted by time. For a plain
    event count give every event its own key; for a value count give it the counted value."""
    if len(times) != len(keys):
        raise ValueError("one key per event")
    found: list[range] = []
    inside: Counter[Hashable] = Counter()
    start = 0
    for end, moment in enumerate(times):
        inside[keys[end]] += 1
        while moment - times[start] > span:
            inside[keys[start]] -= 1
            if not inside[keys[start]]:
                del inside[keys[start]]
            start += 1
        if len(inside) < threshold:
            continue
        if found and start < found[-1].stop:
            found[-1] = range(found[-1].start, end + 1)
        else:
            found.append(range(start, end + 1))
    return found

"""The sliding window shared by the aggregation detectors (PLAN.md section 2.5)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from webseclab.detect.window import bursts

START = datetime(2026, 11, 1, 12, 0, 0, tzinfo=UTC)
SPAN = timedelta(seconds=10)


def at(*seconds: int) -> list[datetime]:
    return [START + timedelta(seconds=s) for s in seconds]


@pytest.mark.parametrize(
    ("seconds", "threshold", "expected"),
    [
        ((), 1, []),
        ((0, 1), 3, []),
        ((0, 1, 2), 3, [range(0, 3)]),
        # Exactly `span` apart is inside; one second more is not.
        ((0, 5, 10), 3, [range(0, 3)]),
        ((0, 5, 11), 3, []),
        # Windows that share events are one burst.
        ((0, 4, 8, 12, 16), 3, [range(0, 5)]),
        # Two bursts with nothing in common stay two.
        ((0, 1, 2, 30, 31, 32), 3, [range(0, 3), range(3, 6)]),
        # A quiet event before the burst is not part of it.
        ((0, 20, 21, 22), 3, [range(1, 4)]),
    ],
)
def test_event_count(seconds: tuple[int, ...], threshold: int, expected: list[range]) -> None:
    times = at(*seconds)
    assert bursts(times, list(range(len(times))), span=SPAN, threshold=threshold) == expected


def test_value_count_counts_distinct_keys_only() -> None:
    times = at(0, 1, 2, 3)
    assert bursts(times, ["a", "a", "b", "b"], span=SPAN, threshold=3) == []
    assert bursts(times, ["a", "a", "b", "c"], span=SPAN, threshold=3) == [range(0, 4)]


def test_value_count_forgets_keys_that_leave_the_window() -> None:
    # "a" is gone by the time "c" arrives, so no window holds three distinct values.
    assert bursts(at(0, 8, 16), ["a", "b", "c"], span=SPAN, threshold=3) == []
    # A repeated key survives while one of its events is still inside.
    assert bursts(at(0, 9, 12, 13), ["a", "a", "b", "c"], span=SPAN, threshold=3) == [range(1, 4)]


def test_needs_one_key_per_event() -> None:
    with pytest.raises(ValueError, match="one key per event"):
        bursts(at(0), [], span=SPAN, threshold=1)

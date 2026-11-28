"""Decode helpers for line detectors (PLAN.md section 2.5).

Percent-decoding runs up to two rounds, so a double-encoded payload (`%2527`) is seen as `'`; a
third layer is deliberately not unwrapped (see each class's "What it can't do"). Every result is
capped in length so one huge line cannot make a detector slow.
"""

from __future__ import annotations

import html
from urllib.parse import unquote, unquote_plus

MAX_DECODED = 4096
PERCENT_ROUNDS = 2


def cap(text: str, limit: int = MAX_DECODED) -> str:
    return text[:limit]


def percent_decode(text: str, *, rounds: int = PERCENT_ROUNDS, plus_is_space: bool = False) -> str:
    """Percent-decode up to `rounds` times, stopping early when nothing changes. `+` becomes a
    space in the first round only when `plus_is_space` (query strings)."""
    current = cap(text)
    for round_number in range(rounds):
        decoded = (
            unquote_plus(current, errors="replace")
            if plus_is_space and round_number == 0
            else unquote(current, errors="replace")
        )
        if decoded == current:
            break
        current = cap(decoded)
    return current


def split_target(target: str) -> tuple[str, str]:
    """(path, query) of a raw request target; the query is empty when there is none."""
    path, _, query = target.partition("?")
    return path, query


def decode_query(target: str) -> str:
    """The query string of a raw request target, decoded the way a query parser sees it."""
    return percent_decode(split_target(target)[1], plus_is_space=True)


def decode_html(text: str, *, rounds: int = PERCENT_ROUNDS) -> str:
    """HTML entity decoding (for XSS), up to `rounds` times."""
    current = cap(text)
    for _ in range(rounds):
        decoded = html.unescape(current)
        if decoded == current:
            break
        current = cap(decoded)
    return current

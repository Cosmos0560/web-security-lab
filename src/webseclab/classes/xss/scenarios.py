"""XSS scenarios. Textbook payloads only, against this toy app only, in-process (CLAUDE.md
section 2). Each attack is a different textbook technique; the oracle is the payload arriving in
the page unescaped. Benign traffic includes the named hard negatives of PLAN.md section 5."""

from __future__ import annotations

import html
from collections.abc import Callable
from datetime import UTC, datetime
from urllib.parse import quote, quote_plus, urlencode

from webseclab.classes.scenarios import Evasion, Scenario
from webseclab.wsgi.testclient import TestResponse

BENIGN_START = datetime(2026, 11, 1, 10, 0, 0, tzinfo=UTC)
ATTACK_START = datetime(2026, 11, 1, 10, 30, 0, tzinfo=UTC)

ATTACKER_IP = "203.0.113.23"
ATTACKER_AGENT = "Mozilla/5.0 (synthetic; attacker)"
VISITOR_IPS = ("198.51.100.30", "198.51.100.31", "192.0.2.55")
REFERER = "https://webseclab.test/"
FORM_TYPE = "application/x-www-form-urlencoded"

Check = Callable[[TestResponse], bool]


def _unescaped(payload: str) -> Check:
    return lambda response: payload in response.text


def _escaped(payload: str) -> Check:
    """The payload is there as text: escaped, and not as markup."""

    def check(response: TestResponse) -> bool:
        return html.escape(payload) in response.text and payload not in response.text

    return check


def _shows(status: int, text: str) -> Check:
    """The user's text is visible, escaped (FIXED) or not (VULNERABLE)."""

    def check(response: TestResponse) -> bool:
        return response.status == status and text in html.unescape(response.text)

    return check


def _status(code: int) -> Check:
    return lambda response: response.status == code


def greet_target(name: str) -> str:
    return "/greet?name=" + quote_plus(name)


def comment_body(text: str) -> bytes:
    return urlencode({"body": text}).encode("ascii")


def reflected(name: str, payload: str, note: str) -> Scenario:
    return Scenario(
        name=name,
        target=greet_target(payload),
        client_ip=ATTACKER_IP,
        user_agent=ATTACKER_AGENT,
        vulnerable_check=_unescaped(payload),
        fixed_check=_escaped(payload),
        note=note,
    )


def stored(name: str, payload: str, note: str) -> Scenario:
    return Scenario(
        name=name,
        target="/comments",
        method="POST",
        body=comment_body(payload),
        content_type=FORM_TYPE,
        client_ip=ATTACKER_IP,
        user_agent=ATTACKER_AGENT,
        vulnerable_check=_unescaped(payload),
        fixed_check=_escaped(payload),
        note=note,
    )


REFLECTED_ATTACKS: tuple[Scenario, ...] = (
    reflected("script-element", "<script>alert(1)</script>", "a script element"),
    reflected("mixed-case", "<ScRiPt>alert(1)</sCrIpT>", "tag names are case-insensitive"),
    reflected("img-onerror", "<img src=x onerror=alert(1)>", "an event handler on a broken image"),
    reflected("svg-onload", "<svg onload=alert(1)>", "an SVG element that runs on load"),
    reflected("details-ontoggle", "<details open ontoggle=alert(1)>", "a handler without a click"),
    reflected("body-onload", "<body onload=alert(1)>", "a handler on a structural element"),
    reflected(
        "attribute-breakout-tag",
        '"><script>alert(1)</script>',
        "close the quoted attribute and the tag, then add an element",
    ),
    reflected(
        "attribute-breakout-handler",
        '" autofocus onfocus="alert(1)',
        "stay inside the tag and add a handler: no angle brackets needed",
    ),
    reflected("javascript-link", '<a href="javascript:alert(1)">more</a>', "a script URL"),
    reflected(
        "iframe-script-url",
        '<iframe src="javascript:alert(1)"></iframe>',
        "a frame whose source is a script URL",
    ),
)

STORED_ATTACKS: tuple[Scenario, ...] = (
    stored("stored-script", "Nice shop <script>alert(1)</script>", "a script element in a comment"),
    stored("stored-img", "<img src=x onerror=alert(1)>", "runs for every reader of the page"),
    stored("stored-link", '<a href="javascript:alert(1)">my site</a>', "waits for a click"),
    stored("stored-svg-slash", "<svg/onload=alert(1)>", "a slash separates tag and attribute"),
)

ATTACKS: tuple[Scenario, ...] = REFLECTED_ATTACKS + STORED_ATTACKS


def _greet(name: str, ip_index: int, *, hard_negative: bool = False, label: str = "") -> Scenario:
    return Scenario(
        name=label or name,
        target=greet_target(name),
        client_ip=VISITOR_IPS[ip_index],
        referer=REFERER,
        hard_negative=hard_negative,
        vulnerable_check=_shows(200, name),
        fixed_check=_shows(200, name),
    )


def _comment(label: str, text: str, ip_index: int, *, hard_negative: bool = False) -> Scenario:
    return Scenario(
        name=label,
        target="/comments",
        method="POST",
        body=comment_body(text),
        content_type=FORM_TYPE,
        client_ip=VISITOR_IPS[ip_index],
        referer=REFERER,
        hard_negative=hard_negative,
        vulnerable_check=_shows(201, text),
        fixed_check=_shows(201, text),
    )


def _page(label: str, target: str, ip_index: int, status: int = 200) -> Scenario:
    return Scenario(
        name=label,
        target=target,
        client_ip=VISITOR_IPS[ip_index],
        referer=REFERER,
        vulnerable_check=_status(status),
        fixed_check=_status(status),
    )


BENIGN: tuple[Scenario, ...] = (
    _page("index", "/", 0),
    _greet("alice", 0),
    _greet("bob", 1),
    _greet("<3", 2, hard_negative=True),
    _greet("x < y > z", 0, hard_negative=True),
    _greet("Tom & Jerry", 1, hard_negative=True),
    _greet("javascript tutorial", 2, hard_negative=True),
    _greet("online=yes", 0, hard_negative=True),
    _greet("O'Brien", 1),
    _greet('the "best" lamp', 2),
    _greet("Ann Marie", 0),
    _greet("on error, load again", 1),
    _greet("1 < 2", 2),
    _page("comments empty", "/comments", 0),
    _comment("first comment", "Great lamp, thank you.", 0),
    _comment("heart", "I <3 this chair", 1, hard_negative=True),
    _comment("comparison", "size x < y > z works", 2, hard_negative=True),
    _comment("ampersand", "Tom & Jerry poster arrived", 0, hard_negative=True),
    _comment(
        "tutorial", "JavaScript: the good parts is a javascript tutorial", 1, hard_negative=True
    ),
    _comment("setting", "the shop shows online=yes", 2, hard_negative=True),
    _comment("harmless formatting", "<b>bold</b> and <i>fine</i>", 0),
    _comment("quotes", 'She said "it is on", then left', 1),
    _comment("script word", "the script of the play was on sale", 2),
    _comment("plain link", "see https://example.com/lamps", 0),
    _comment("arrow", "desk -> chair <- lamp", 1),
    _page("comments list", "/comments", 2),
    _greet("carol", 0, label="third visitor"),
    Scenario(
        name="empty comment",
        target="/comments",
        method="POST",
        body=comment_body(""),
        content_type=FORM_TYPE,
        client_ip=VISITOR_IPS[1],
        referer=REFERER,
        vulnerable_check=_status(400),
        fixed_check=_status(400),
    ),
    _page("greet without a name", "/greet", 2),
    _page("missing page", "/favicon.ico", 0, status=404),
)


# -- known evasions (README, "What it can't do") ------------------------------------------------

# Ordinary text longer than the 200 characters of a comment that the app log keeps.
_FILLER = "Lovely lamp. " * 16
_LATE_PAYLOAD = _FILLER + "<script>alert(1)</script>"
_UNLISTED_HANDLER = "<b onmouseleave=alert(1)>menu</b>"
# `<script>alert(1)</script>` encoded twice here, and a third time on the request line.
_TWICE_ENCODED = quote(quote("<script>alert(1)</script>", safe=""), safe="")

EVASION_START = datetime(2026, 11, 1, 17, 0, 0, tzinfo=UTC)
EVASIONS: tuple[Evasion, ...] = (
    Evasion(
        "late-in-a-comment",
        (stored("late-in-a-comment", _LATE_PAYLOAD, "the payload starts after 200 characters"),),
        reaches_vulnerability=True,
    ),
    Evasion(
        "unlisted-handler",
        (reflected("unlisted-handler", _UNLISTED_HANDLER, "a handler the detector does not list"),),
        reaches_vulnerability=True,
    ),
    Evasion(
        "triple-encoded",
        (
            Scenario(
                name="triple-encoded",
                target=greet_target(_TWICE_ENCODED),
                client_ip=ATTACKER_IP,
                user_agent=ATTACKER_AGENT,
                # The toy app decodes once, so the page shows the still-encoded text as text.
                vulnerable_check=_shows(200, _TWICE_ENCODED),
                fixed_check=_shows(200, _TWICE_ENCODED),
                note="three rounds of percent-encoding",
            ),
        ),
        reaches_vulnerability=False,
    ),
)

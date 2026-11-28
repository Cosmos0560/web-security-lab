"""Command-injection scenarios. Textbook payloads only, against this toy app only, in-process,
over a shell that runs nothing (CLAUDE.md section 2). Each attack is a different textbook technique;
the oracle is a second command's simulated output in the response.

Benign traffic includes the named hard negatives of PLAN.md section 5: `AT&T`, `Q&A`,
`salt; pepper`, `a|b testing`, plain host names and RFC 5737 addresses. The free-text ones go to
the catalog search, where such text is typed; the hosts go to `/ping`.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from webseclab.classes.scenarios import Evasion, Scenario
from webseclab.wsgi.testclient import TestResponse

BENIGN_START = datetime(2026, 11, 1, 14, 0, 0, tzinfo=UTC)
ATTACK_START = datetime(2026, 11, 1, 14, 30, 0, tzinfo=UTC)

ATTACKER_IP = "203.0.113.60"
ATTACKER_AGENT = "Mozilla/5.0 (synthetic; attacker)"
OPERATOR_IPS = ("198.51.100.60", "198.51.100.61", "192.0.2.60")
REFERER = "https://webseclab.test/"
TARGET_HOST = "192.0.2.10"

Check = Callable[[TestResponse], bool]


def commands_in(response: TestResponse) -> int:
    """How many commands the answer shows output of."""
    return response.text.count("simulated ")


def _injected(response: TestResponse) -> bool:
    return response.status == 200 and commands_in(response) >= 2


def _stopped(response: TestResponse) -> bool:
    return response.status == 400 and commands_in(response) == 0


def _pinged(response: TestResponse) -> bool:
    return response.status == 200 and commands_in(response) == 1


def _status(code: int) -> Check:
    return lambda response: response.status == code


def attack(name: str, value: str, note: str) -> Scenario:
    """`value` is the raw, still encoded value of `host` as it goes on the request line."""
    return Scenario(
        name=name,
        target=f"/ping?host={value}",
        client_ip=ATTACKER_IP,
        user_agent=ATTACKER_AGENT,
        vulnerable_check=_injected,
        fixed_check=_stopped,
        note=note,
    )


ATTACKS: tuple[Scenario, ...] = (
    attack("semicolon", f"{TARGET_HOST};id", "`;` starts a second command"),
    attack("semicolon-argument", f"{TARGET_HOST};+cat+/etc/passwd", "a command with an argument"),
    attack("pipe", f"{TARGET_HOST}|whoami", "`|` starts the other side of a pipe"),
    attack("or", f"{TARGET_HOST}||id", "`||` runs the right side after a failure"),
    attack("and", f"{TARGET_HOST}%26%26whoami", "`&&` runs the right side after a success"),
    attack("background", f"{TARGET_HOST}%26id", "a single `&` also ends a command"),
    attack("newline", f"{TARGET_HOST}%0Aid", "a newline ends a command"),
    attack("substitution", "$(id)", "`$( )` runs first, inside the ping line"),
    attack("backticks", "%60whoami%60", "backticks, the older substitution"),
    attack("encoded-separator", f"{TARGET_HOST}%3Buname+-a", "`;` percent-encoded"),
    attack("encoded-pipe", f"{TARGET_HOST}+%7C+ls+-la", "`|` percent-encoded, with spaces"),
    attack("full-path", f"{TARGET_HOST};/bin/cat+/etc/hostname", "the command by its full path"),
    attack("time-delay", f"{TARGET_HOST};sleep+5", "the blind probe: does the answer wait?"),
    attack("quoted-substitution", "%22$(id)%22", "double quotes do not stop `$( )`"),
)


def _ping(name: str, host: str, ip_index: int, *, hard_negative: bool = True) -> Scenario:
    return Scenario(
        name=name,
        target=f"/ping?host={host}",
        client_ip=OPERATOR_IPS[ip_index],
        referer=REFERER,
        hard_negative=hard_negative,
        vulnerable_check=_pinged,
        fixed_check=_pinged,
    )


def _search(name: str, value: str, ip_index: int, *, hard_negative: bool = True) -> Scenario:
    return Scenario(
        name=name,
        target=f"/search?q={value}",
        client_ip=OPERATOR_IPS[ip_index],
        referer=REFERER,
        hard_negative=hard_negative,
        vulnerable_check=_status(200),
        fixed_check=_status(200),
    )


def _page(name: str, target: str, ip_index: int, status: int) -> Scenario:
    return Scenario(
        name=name,
        target=target,
        client_ip=OPERATOR_IPS[ip_index],
        referer=REFERER,
        vulnerable_check=_status(status),
        fixed_check=_status(status),
    )


BENIGN: tuple[Scenario, ...] = (
    _page("index", "/", 0, 200),
    # Plain host names.
    _ping("app host", "webseclab.test", 0),
    _ping("subdomain", "db.webseclab.test", 1),
    _ping("example.com", "example.com", 2),
    _ping("mail host", "mail.example.com", 0),
    _ping("hyphenated name", "build-01.example.com", 1),
    _ping("single label", "gateway", 2),
    _ping("digits in a label", "web2.example.com", 0),
    _ping("upper case", "Files.Example.com", 1),
    # RFC 5737 addresses and one documentation IPv6 address.
    _ping("test-net-1", "192.0.2.10", 2),
    _ping("test-net-2", "198.51.100.20", 0),
    _ping("test-net-3", "203.0.113.30", 1),
    _ping("ipv6", "2001:db8::1", 2),
    _ping("encoded ipv6", "2001%3Adb8%3A%3A2", 0),
    # Text with shell characters in it, where people type text.
    _search("AT&T", "AT%26T", 1),
    _search("Q&A", "Q%26A", 2),
    _search("salt; pepper", "salt%3B+pepper", 0),
    _search("a|b testing", "a%7Cb+testing", 1),
    _search("cats after an ampersand", "dogs+%26+cats", 2),
    _search("identity after a semicolon", "papers%3B+identity", 0),
    _search("money in brackets", "gift+%24%2850%29", 1),
    _search("encoded link", "%2Fsearch%3Fq%3Dlamp%26id%3D5", 2),
    _search("lamp", "lamp", 0, hard_negative=False),
    _search("desk", "desk+chair", 1, hard_negative=False),
    _page("no host", "/ping", 2, 400),
    _page("empty host", "/ping?host=", 0, 400),
    _page("missing page", "/favicon.ico", 1, 404),
    _page("ping again", "/ping?host=webseclab.test", 2, 200),
)


# -- known evasions (README, "What it can't do") ------------------------------------------------


def _reached(argument: str) -> Check:
    """One command, and the shell line reached it with `argument` as its last word."""
    return lambda response: _pinged(response) and f"reply from {argument} (" in response.text


def _evasion(
    name: str, value: str, vulnerable_check: Check, note: str, *, reaches: bool = True
) -> Evasion:
    request = Scenario(
        name=name,
        target=f"/ping?host={value}",
        client_ip=ATTACKER_IP,
        user_agent=ATTACKER_AGENT,
        vulnerable_check=vulnerable_check,
        fixed_check=_stopped,
        note=note,
    )
    return Evasion(name, (request,), reaches_vulnerability=reaches)


EVASION_START = datetime(2026, 11, 1, 21, 0, 0, tzinfo=UTC)
EVASIONS: tuple[Evasion, ...] = (
    _evasion("unlisted-command", f"{TARGET_HOST};date", _injected, "a command not in the list"),
    _evasion("disguised-name", f"{TARGET_HOST};w''hoami", _injected, "empty quotes in a name"),
    _evasion(
        "triple-encoded",
        f"{TARGET_HOST}%25253Bid",
        _pinged,
        "three rounds of percent-encoding; the toy app decodes once, so it gets nowhere",
        reaches=False,
    ),
    _evasion("argument-injection", "-h", _reached("-h"), "an option, no shell syntax"),
    _evasion(
        "redirection",
        f"{TARGET_HOST}%3Eout.txt",
        _reached("out.txt"),
        "writes a file and names no command",
    ),
)

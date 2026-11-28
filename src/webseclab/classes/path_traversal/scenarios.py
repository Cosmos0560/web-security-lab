"""Path traversal scenarios. Textbook payloads only, against this toy app only, in-process, over
the virtual filesystem (CLAUDE.md section 2). Each attack is a different textbook technique; the
oracle is the outside-root marker in the response. Benign traffic includes the named dotted-name
hard negatives of PLAN.md section 5.

The served folder is three levels deep, so three `../` reach the virtual `/`."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from webseclab.classes.scenarios import Evasion, Scenario
from webseclab.lab.seed import OUTSIDE_ROOT_MARKER
from webseclab.wsgi.testclient import TestResponse

BENIGN_START = datetime(2026, 11, 1, 11, 0, 0, tzinfo=UTC)
ATTACK_START = datetime(2026, 11, 1, 11, 30, 0, tzinfo=UTC)

ATTACKER_IP = "203.0.113.41"
ATTACKER_AGENT = "Mozilla/5.0 (synthetic; attacker)"
READER_IPS = ("198.51.100.40", "198.51.100.41", "192.0.2.66")
REFERER = "https://webseclab.test/"

Check = Callable[[TestResponse], bool]


def _escaped_the_root(response: TestResponse) -> bool:
    return response.status == 200 and OUTSIDE_ROOT_MARKER in response.text


def _stopped(response: TestResponse) -> bool:
    return response.status in (400, 404) and OUTSIDE_ROOT_MARKER not in response.text


def _file(text: str) -> Check:
    return lambda response: response.status == 200 and text in response.text


def _status(code: int) -> Check:
    return lambda response: response.status == code


def attack(name: str, value: str, note: str) -> Scenario:
    """`value` is the raw, still encoded value of `file` as it goes on the request line."""
    return Scenario(
        name=name,
        target=f"/download?file={value}",
        client_ip=ATTACKER_IP,
        user_agent=ATTACKER_AGENT,
        vulnerable_check=_escaped_the_root,
        fixed_check=_stopped,
        note=note,
    )


ATTACKS: tuple[Scenario, ...] = (
    attack("dot-dot-slash", "../../../etc/passwd", "plain `../`"),
    attack(
        "encoded-all",
        "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "`%2e%2e%2f`: dots and slashes percent-encoded",
    ),
    attack("encoded-slash", "..%2f..%2f..%2fetc%2fpasswd", "only the slashes encoded"),
    attack("encoded-dots", "%2e%2e/%2e%2e/%2e%2e/etc/passwd", "only the dots encoded"),
    attack(
        "double-encoded-slash",
        "..%252f..%252f..%252fetc%252fpasswd",
        "`..%252f`: survives one decode, becomes `../` on the second",
    ),
    attack(
        "double-encoded-all",
        "%252e%252e%252f%252e%252e%252f%252e%252e%252fetc%252fpasswd",
        "dots and slashes double-encoded",
    ),
    attack("absolute", "/etc/passwd", "an absolute path replaces the download folder"),
    attack("absolute-encoded", "%2fetc%2fhostname", "the same, with the slashes encoded"),
    attack(
        "nul-truncation",
        "../../../etc/passwd%00.pdf",
        "a NUL ends the path early; the suffix only looks like a document",
    ),
    attack(
        "from-a-subfolder",
        "a/b/../../../../../etc/passwd",
        "starts inside the root and climbs out",
    ),
    attack(
        "extra-levels",
        "../../../../../../../../etc/passwd",
        "more `../` than needed: the parent of `/` is `/`",
    ),
    attack("one-level-up", "../config/app.ini", "an application file next to the folder"),
    attack("dot-segments", "./.././.././../etc/passwd", "`./` mixed in between"),
    attack("log-file", "../../../var/log/webseclab/app.log", "the application's own log"),
)


def _download(
    name: str,
    value: str,
    ip_index: int,
    check: Check,
    *,
    hard_negative: bool = False,
) -> Scenario:
    return Scenario(
        name=name,
        target=f"/download?file={value}",
        client_ip=READER_IPS[ip_index],
        referer=REFERER,
        hard_negative=hard_negative,
        vulnerable_check=check,
        fixed_check=check,
    )


BENIGN: tuple[Scenario, ...] = (
    Scenario(
        name="index",
        target="/",
        client_ip=READER_IPS[0],
        referer=REFERER,
        vulnerable_check=_status(200),
        fixed_check=_status(200),
    ),
    _download("readme", "readme.txt", 0, _file("download folder")),
    _download("catalog", "catalog.csv", 1, _file("Desk lamp")),
    _download(
        "report.final.v2.pdf",
        "report.final.v2.pdf",
        2,
        _file("second version"),
        hard_negative=True,
    ),
    _download(
        "archive.tar.gz", "archive.tar.gz", 0, _file("Synthetic archive"), hard_negative=True
    ),
    _download("notes..txt", "notes..txt", 1, _file("two dots"), hard_negative=True),
    _download("a/b/c.txt", "a/b/c.txt", 2, _file("two folders down"), hard_negative=True),
    _download(
        "v1..v2-changes.txt",
        "v1..v2-changes.txt",
        0,
        _file("two versions"),
        hard_negative=True,
    ),
    _download("...and-more.txt", "...and-more.txt", 1, _file("three dots"), hard_negative=True),
    _download("etc/notes.txt", "etc/notes.txt", 2, _file("called etc"), hard_negative=True),
    _download("encoded folder", "a%2Fb%2Fc.txt", 0, _file("two folders down")),
    _download("space", "price+list.txt", 1, _file("with a space")),
    _download("encoded space", "price%20list.txt", 2, _file("with a space")),
    _download("desk manual", "manuals/desk.txt", 0, _file("Desk manual")),
    _download("lamp manual", "manuals/lamp.txt", 1, _file("Lamp manual")),
    _download("dot file", ".hidden-settings", 2, _file("dot file")),
    _download("current folder", "./readme.txt", 0, _file("download folder")),
    _download("encoded dot", "readme%2Etxt", 1, _file("download folder")),
    _download("readme again", "readme.txt", 2, _file("download folder")),
    _download("catalog again", "catalog.csv", 0, _file("Desk lamp")),
    _download("missing file", "missing.txt", 1, _status(404)),
    _download("missing manual", "manuals/chair.txt", 2, _status(404)),
    _download("missing dotted", "report.final.v3.pdf", 0, _status(404)),
    _download("a folder", "manuals", 1, _status(404)),
    _download("percent in a name", "100%25.txt", 2, _status(404)),
    _download("trailing dots", "to-be-continued...", 0, _status(404)),
    _download("question", "what+now%3F.txt", 1, _status(404)),
    Scenario(
        name="missing page",
        target="/favicon.ico",
        client_ip=READER_IPS[2],
        referer=REFERER,
        vulnerable_check=_status(404),
        fixed_check=_status(404),
    ),
)


# -- known evasions (README, "What it can't do") ------------------------------------------------


def _evasion(name: str, value: str, fixed_status: int, note: str) -> Evasion:
    """None of these gets anywhere on the toy app: they are attempts the detector does not see."""
    request = Scenario(
        name=name,
        target=f"/download?file={value}",
        client_ip=ATTACKER_IP,
        user_agent=ATTACKER_AGENT,
        vulnerable_check=_status(404),
        fixed_check=_status(fixed_status),
        note=note,
    )
    return Evasion(name, (request,), reaches_vulnerability=False)


EVASION_START = datetime(2026, 11, 1, 20, 0, 0, tzinfo=UTC)
EVASIONS: tuple[Evasion, ...] = (
    _evasion(
        "triple-encoded",
        "..%25252f..%25252f..%25252fetc%25252fpasswd",
        404,
        "three rounds of percent-encoding; the toy app decodes twice",
    ),
    _evasion(
        "four-dots",
        "....//....//....//etc/passwd",
        404,
        "`....//`, which a filter that strips `../` once would turn into `../`",
    ),
    _evasion("windows-path", "C:%5CWindows%5Cwin.ini", 400, "an absolute Windows path"),
)

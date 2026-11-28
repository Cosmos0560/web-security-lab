"""Brute-force scenarios. Textbook guessing against this toy app only, in-process, with made-up
words (CLAUDE.md section 2).

An attack here is a campaign of many requests, not one payload. Five campaigns: guessing one
account, spraying one password over many names, trying default credentials, guessing from one
address with the sign-in coming from another, and a long campaign that gets in more than ten
minutes after it crossed the threshold. Each campaign has its own address and ten minutes lie
between campaigns. Four of them end in a successful login on the vulnerable app.

Benign traffic includes the named hard negatives of PLAN.md section 5: two typos then a success,
threshold minus one failures, two users behind one address; and a client that signs in often. Two
more end in a success below the threshold: four typos, and nine failures followed later by the
right password.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlencode

from webseclab.classes.brute_force.fixed import GENERIC_MESSAGE
from webseclab.classes.scenarios import Evasion, Scenario
from webseclab.wsgi.testclient import DEFAULT_USER_AGENT, TestResponse

BENIGN_START = datetime(2026, 11, 1, 12, 0, 0, tzinfo=UTC)
ATTACK_START = datetime(2026, 11, 1, 12, 30, 0, tzinfo=UTC)

FORM_TYPE = "application/x-www-form-urlencoded"
ATTACKER_AGENT = "Mozilla/5.0 (synthetic; attacker)"
GUESSER_IP = "203.0.113.50"
SPRAYER_IP = "203.0.113.51"
DEFAULTS_IP = "203.0.113.52"
HANDOVER_GUESSER_IP = "203.0.113.53"
HANDOVER_SIGN_IN_IP = "203.0.113.54"
LONG_IP = "203.0.113.55"
BETWEEN_STORIES = 600
# A guess every twelve seconds (the fixed step plus this) keeps eleven inside any two minutes.
LONG_PAUSE = 7
LONG_GUESSES = 64
# Seconds between the last guess and the sign-in from the other address.
HANDOVER_PAUSE = 120
REFERER = "https://webseclab.test/"

Check = Callable[[TestResponse], bool]


def login_body(username: str, password: str) -> bytes:
    return urlencode({"username": username, "password": password}).encode("ascii")


def accepted(response: TestResponse) -> bool:
    return response.status == 200 and "Signed in." in response.text


def _refused(message: str) -> Check:
    return lambda response: response.status == 401 and message in response.text


def _status(code: int) -> Check:
    return lambda response: response.status == code


# How each variant answers a login that must fail, by what is really wrong.
WRONG_PASSWORD = (_refused("Wrong password."), _refused(GENERIC_MESSAGE))
UNKNOWN_USER = (_refused("No such user."), _refused(GENERIC_MESSAGE))


def login(
    name: str,
    username: str,
    password: str,
    client_ip: str,
    checks: tuple[Check, Check],
    *,
    agent: str = ATTACKER_AGENT,
    session: str = "",
    wait: int = 0,
    hard_negative: bool = False,
) -> Scenario:
    """One `POST /login`; `checks` is (expected on VULNERABLE, expected on FIXED)."""
    return Scenario(
        name=name,
        target="/login",
        client_ip=client_ip,
        method="POST",
        body=login_body(username, password),
        content_type=FORM_TYPE,
        user_agent=agent,
        session=session,
        wait=wait,
        hard_negative=hard_negative,
        vulnerable_check=checks[0],
        fixed_check=checks[1],
    )


@dataclass(frozen=True, slots=True)
class Campaign:
    name: str
    requests: tuple[Scenario, ...]
    # Whether the last request is a correct password the guesser should never get to try.
    ends_in_success: bool


# -- attacks ------------------------------------------------------------------------------------

_GUESSES = (
    "password",
    "123456",
    "qwerty",
    "letmein",
    "welcome",
    "monkey",
    "dragon",
    "alice123",
    "alice2026",
    "sunshine",
    "iloveyou",
)
_SPRAYED = "Autumn-2026"
_NAMES = (
    "alice",
    "bob",
    "admin",
    "guest",
    "test",
    "support",
    "root",
    "backup",
    "operator",
    "service",
    "demo",
    "info",
)
_REAL_NAMES = frozenset({"alice", "bob", "admin"})
_DEFAULTS = (
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "123456"),
    ("admin", "admin123"),
    ("administrator", "administrator"),
    ("root", "root"),
    ("root", "toor"),
    ("guest", "guest"),
    ("test", "test"),
    ("user", "user"),
)


def _single_account() -> Campaign:
    wrong = tuple(
        login(f"guess-{n:02d}", "alice", word, GUESSER_IP, WRONG_PASSWORD)
        for n, word in enumerate(_GUESSES, start=1)
    )
    found = login(
        "guess-found",
        "alice",
        "alice-placeholder-pass",
        GUESSER_IP,
        (accepted, _refused(GENERIC_MESSAGE)),
    )
    return Campaign("single-account guessing", (*wrong, found), True)


def _spray() -> Campaign:
    sprayed = tuple(
        login(
            f"spray-{name}",
            name,
            _SPRAYED,
            SPRAYER_IP,
            WRONG_PASSWORD if name in _REAL_NAMES else UNKNOWN_USER,
            wait=BETWEEN_STORIES if name == _NAMES[0] else 0,
        )
        for name in _NAMES
    )
    found = login(
        "spray-found",
        "bob",
        "bob-placeholder-pass",
        SPRAYER_IP,
        (accepted, _refused(GENERIC_MESSAGE)),
    )
    return Campaign("password spraying from one address", (*sprayed, found), True)


def _default_credentials() -> Campaign:
    # Exactly the threshold: the smallest campaign the detector must still see.
    tries = tuple(
        login(
            f"default-{n:02d}",
            name,
            word,
            DEFAULTS_IP,
            WRONG_PASSWORD if name in _REAL_NAMES else UNKNOWN_USER,
            wait=BETWEEN_STORIES if n == 1 else 0,
        )
        for n, (name, word) in enumerate(_DEFAULTS, start=1)
    )
    return Campaign("default credentials", tries, False)


def _handover() -> Campaign:
    """The guessing comes from one address and the sign-in, two minutes later, from another: only
    the account ties the two together."""
    wrong = tuple(
        login(
            f"handover-{n:02d}",
            "bob",
            f"bob-{word}",
            HANDOVER_GUESSER_IP,
            WRONG_PASSWORD,
            wait=BETWEEN_STORIES if n == 1 else 0,
        )
        for n, word in enumerate(_GUESSES[:10], start=1)
    )
    found = login(
        "handover-found",
        "bob",
        "bob-placeholder-pass",
        HANDOVER_SIGN_IN_IP,
        (accepted, _refused(GENERIC_MESSAGE)),
        wait=HANDOVER_PAUSE,
    )
    return Campaign("sign-in from a second address", (*wrong, found), True)


def _long_campaign() -> Campaign:
    """Twelve minutes of steady guessing: the way in comes eleven minutes after the tenth failure,
    seconds after the last one."""
    wrong = tuple(
        login(
            f"long-{n:02d}",
            "alice",
            f"alice-long-guess-{n:02d}",
            LONG_IP,
            WRONG_PASSWORD,
            wait=BETWEEN_STORIES if n == 1 else LONG_PAUSE,
        )
        for n in range(1, LONG_GUESSES + 1)
    )
    found = login(
        "long-found",
        "alice",
        "alice-placeholder-pass",
        LONG_IP,
        (accepted, _refused(GENERIC_MESSAGE)),
        wait=LONG_PAUSE,
    )
    return Campaign("long campaign with a late success", (*wrong, found), True)


CAMPAIGNS: tuple[Campaign, ...] = (
    _single_account(),
    _spray(),
    _default_credentials(),
    _handover(),
    _long_campaign(),
)
ATTACKS: tuple[Scenario, ...] = tuple(s for campaign in CAMPAIGNS for s in campaign.requests)


# -- benign -------------------------------------------------------------------------------------

SIGNED_IN = (accepted, accepted)


def _user(
    name: str,
    username: str,
    password: str,
    client_ip: str,
    checks: tuple[Check, Check],
    *,
    session: str = "",
    wait: int = 0,
    hard_negative: bool = True,
) -> Scenario:
    return login(
        name,
        username,
        password,
        client_ip,
        checks,
        agent=DEFAULT_USER_AGENT,
        session=session,
        wait=wait,
        hard_negative=hard_negative,
    )


def _two_typos() -> tuple[Scenario, ...]:
    ip = "198.51.100.50"
    return (
        _user("typo-1", "alice", "alice-placeholder-pas", ip, WRONG_PASSWORD),
        _user("typo-2", "alice", "Alice-placeholder-pass", ip, WRONG_PASSWORD),
        _user("after-two-typos", "alice", "alice-placeholder-pass", ip, SIGNED_IN),
    )


def _threshold_minus_one() -> tuple[Scenario, ...]:
    """Nine failures in under a minute: someone who forgot which password it was, and who gets it
    right once the fixed app's five-minute block is over."""
    ip = "198.51.100.51"
    wrong = tuple(
        _user(
            f"forgot-{n}",
            "bob",
            f"bob-old-password-{n}",
            ip,
            WRONG_PASSWORD,
            wait=BETWEEN_STORIES if n == 1 else 0,
        )
        for n in range(1, 10)
    )
    right = _user("remembered", "bob", "bob-placeholder-pass", ip, SIGNED_IN, wait=300)
    return (*wrong, right)


def _four_typos() -> tuple[Scenario, ...]:
    """The most typos a user can make and still get in on the fixed app."""
    ip = "198.51.100.52"
    wrong = tuple(
        _user(
            f"four-typos-{n}",
            "alice",
            f"alice-placeholder-pass{n}",
            ip,
            WRONG_PASSWORD,
            wait=BETWEEN_STORIES if n == 1 else 0,
        )
        for n in range(1, 5)
    )
    right = _user("after-four-typos", "alice", "alice-placeholder-pass", ip, SIGNED_IN)
    return (*wrong, right)


def _two_users_one_address() -> tuple[Scenario, ...]:
    ip = "192.0.2.50"
    return (
        _user(
            "shared-alice-typo",
            "alice",
            "alice-placeholder",
            ip,
            WRONG_PASSWORD,
            session="desk-1",
            wait=BETWEEN_STORIES,
        ),
        _user("shared-bob-typo", "bob", "bob-placeholder", ip, WRONG_PASSWORD, session="desk-2"),
        _user("shared-alice", "alice", "alice-placeholder-pass", ip, SIGNED_IN, session="desk-1"),
        _user("shared-bob-typo-2", "bob", "bob-pass", ip, WRONG_PASSWORD, session="desk-2"),
        _user("shared-bob", "bob", "bob-placeholder-pass", ip, SIGNED_IN, session="desk-2"),
    )


def _frequent_sign_ins() -> tuple[Scenario, ...]:
    """A monitoring client that signs in again for every check: many logins, none of them failed."""
    return tuple(
        _user(
            f"monitor-{n:02d}",
            "admin",
            "admin-placeholder-pass",
            "198.51.100.53",
            SIGNED_IN,
            wait=BETWEEN_STORIES if n == 1 else 0,
        )
        for n in range(1, 13)
    )


def _page(name: str, target: str, client_ip: str, status: int, *, wait: int = 0) -> Scenario:
    return Scenario(
        name=name,
        target=target,
        client_ip=client_ip,
        referer=REFERER,
        wait=wait,
        vulnerable_check=_status(status),
        fixed_check=_status(status),
    )


BENIGN: tuple[Scenario, ...] = (
    _page("index", "/", "198.51.100.50", 200),
    *_two_typos(),
    *_threshold_minus_one(),
    *_four_typos(),
    *_two_users_one_address(),
    *_frequent_sign_ins(),
    _page("index-again", "/", "192.0.2.51", 200, wait=BETWEEN_STORIES),
    _user(
        "plain-alice",
        "alice",
        "alice-placeholder-pass",
        "192.0.2.51",
        SIGNED_IN,
        hard_negative=False,
    ),
    _user("plain-bob", "bob", "bob-placeholder-pass", "192.0.2.52", SIGNED_IN, hard_negative=False),
    _page("login-by-get", "/login", "192.0.2.52", 405),
    Scenario(
        name="no-password",
        target="/login",
        client_ip="192.0.2.53",
        method="POST",
        body=login_body("alice", ""),
        content_type=FORM_TYPE,
        vulnerable_check=_status(400),
        fixed_check=_status(400),
    ),
    _page("missing-page", "/favicon.ico", "192.0.2.53", 404),
)


# -- known evasions (README, "What it can't do") ------------------------------------------------

# More than the ten minutes AUTH-002 waits after the last failure of a burst.
LATE_SIGN_IN_PAUSE = 660


def _guesses(
    slug: str,
    client_ip: str,
    count: int,
    *,
    first_wait: int = BETWEEN_STORIES,
    wait: int = 0,
) -> tuple[Scenario, ...]:
    """`count` wrong passwords for alice from one address."""
    return tuple(
        login(
            f"{slug}-{n:02d}",
            "alice",
            f"alice-{slug}-{n:02d}",
            client_ip,
            WRONG_PASSWORD,
            wait=first_wait if n == 1 else wait,
        )
        for n in range(1, count + 1)
    )


def _many_addresses() -> Evasion:
    """Three addresses, nine guesses each at one account: 27 failures and no burst."""
    requests = (
        *_guesses("many-a", "203.0.113.70", 9),
        *_guesses("many-b", "203.0.113.71", 9, first_wait=0),
        *_guesses("many-c", "203.0.113.72", 9, first_wait=0),
    )
    return Evasion("many-addresses", requests, reaches_vulnerability=True)


def _bursts_below_threshold() -> Evasion:
    """Nine guesses, a pause of more than two minutes, nine more."""
    ip = "203.0.113.74"
    requests = (
        *_guesses("under-a", ip, 9),
        *_guesses("under-b", ip, 9, first_wait=130),
    )
    return Evasion("bursts-below-threshold", requests, reaches_vulnerability=True)


def _spray_from_many_addresses() -> Evasion:
    """One password over twelve names, each name from its own address."""
    requests = tuple(
        login(
            f"wide-{name}",
            name,
            _SPRAYED,
            f"203.0.113.{80 + n}",
            WRONG_PASSWORD if name in _REAL_NAMES else UNKNOWN_USER,
            wait=BETWEEN_STORIES if n == 0 else 0,
        )
        for n, name in enumerate(_NAMES)
    )
    return Evasion(
        "spray-from-many-addresses", requests, reaches_vulnerability=True, works_on_fixed=True
    )


def _right_first_time() -> Evasion:
    request = login(
        "stuffed",
        "alice",
        "alice-placeholder-pass",
        "203.0.113.75",
        (accepted, accepted),
        wait=BETWEEN_STORIES,
    )
    return Evasion("right-first-time", (request,), reaches_vulnerability=True, works_on_fixed=True)


def _late_sign_in() -> Evasion:
    """A burst, then the right password more than ten minutes after its last failure. The fixed
    app's five-minute block is over by then, so it lets the password in as well."""
    ip = "203.0.113.76"
    found = login(
        "late-found",
        "alice",
        "alice-placeholder-pass",
        ip,
        (accepted, accepted),
        wait=LATE_SIGN_IN_PAUSE,
    )
    requests = (*_guesses("late", ip, 10), found)
    return Evasion(
        "late-sign-in", requests, reaches_vulnerability=True, works_on_fixed=True, about=(10,)
    )


def _untried_account() -> Evasion:
    """A burst at alice, then a sign-in as bob from an address that did no guessing."""
    found = login(
        "untried-found",
        "bob",
        "bob-placeholder-pass",
        "203.0.113.78",
        (accepted, accepted),
    )
    guesses = _guesses("untried", "203.0.113.77", 10)
    return Evasion(
        "untried-account",
        (*guesses, found),
        reaches_vulnerability=True,
        works_on_fixed=True,
        about=(10,),
    )


EVASION_START = datetime(2026, 11, 1, 18, 0, 0, tzinfo=UTC)
EVASIONS: tuple[Evasion, ...] = (
    _many_addresses(),
    # One guess every 14 seconds (the fixed step plus nine).
    Evasion(
        "low-and-slow",
        _guesses("slow", "203.0.113.73", 12, wait=9),
        reaches_vulnerability=True,
    ),
    _bursts_below_threshold(),
    _spray_from_many_addresses(),
    _right_first_time(),
    _late_sign_in(),
    _untried_account(),
)

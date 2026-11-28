"""IDOR scenarios, against this toy app only, in-process (CLAUDE.md section 2). Invoice ids are
sequential: odd ones are alice's, even ones bob's, from 1001 to 1060.

An attack here is a signed-in visit of many requests. Three campaigns: walking the ids upwards,
reading a few chosen foreign invoices, and probing downwards across a range that mostly does not
exist. Benign traffic includes the named hard negatives of PLAN.md section 5: a user reading their
own invoices in sequence (one short of the threshold), administrator reads, pagination; plus
reloading one invoice and two users behind one address.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from webseclab.classes.brute_force.scenarios import FORM_TYPE, accepted, login_body
from webseclab.classes.scenarios import Evasion, Scenario
from webseclab.lab.seed import INVOICES
from webseclab.wsgi.testclient import DEFAULT_USER_AGENT, TestResponse

BENIGN_START = datetime(2026, 11, 1, 13, 0, 0, tzinfo=UTC)
ATTACK_START = datetime(2026, 11, 1, 13, 30, 0, tzinfo=UTC)

ATTACKER_AGENT = "Mozilla/5.0 (synthetic; attacker)"
WALKER_IP = "203.0.113.60"
PICKER_IP = "203.0.113.61"
PROBER_IP = "203.0.113.62"
BETWEEN_STORIES = 600
REFERER = "https://webseclab.test/"

Check = Callable[[TestResponse], bool]


def _status(code: int) -> Check:
    return lambda response: response.status == code


def served(owner: str) -> Check:
    """The oracle: the body holds an invoice of `owner`."""
    return lambda response: response.status == 200 and f'"owner": "{owner}"' in response.text


def refused_as_missing(response: TestResponse) -> bool:
    return response.status == 404 and "No such invoice." in response.text


def sign_in(
    username: str, client_ip: str, *, agent: str, session: str, wait: int = 0, name: str = ""
) -> Scenario:
    return Scenario(
        name=name or f"{session}-sign-in",
        target="/login",
        client_ip=client_ip,
        method="POST",
        body=login_body(username, f"{username}-placeholder-pass"),
        content_type=FORM_TYPE,
        user_agent=agent,
        session=session,
        wait=wait,
        vulnerable_check=accepted,
        fixed_check=accepted,
    )


def read(
    name: str,
    invoice_id: int,
    username: str,
    client_ip: str,
    *,
    agent: str,
    session: str,
    wait: int = 0,
    hard_negative: bool = False,
) -> Scenario:
    """`GET /api/invoices/<id>` by `username`; the checks follow from who owns the invoice."""
    invoice = INVOICES.get(invoice_id)
    vulnerable: Check
    fixed: Check
    if invoice is None:
        vulnerable = fixed = refused_as_missing
    elif invoice.owner == username or username == "admin":
        vulnerable = fixed = served(invoice.owner)
    else:
        vulnerable, fixed = served(invoice.owner), refused_as_missing
    return Scenario(
        name=name,
        target=f"/api/invoices/{invoice_id}",
        client_ip=client_ip,
        user_agent=agent,
        session=session,
        wait=wait,
        hard_negative=hard_negative,
        vulnerable_check=vulnerable,
        fixed_check=fixed,
    )


@dataclass(frozen=True, slots=True)
class Campaign:
    name: str
    username: str
    requests: tuple[Scenario, ...]  # the sign-in first, then the reads


# -- attacks ------------------------------------------------------------------------------------


def _campaign(
    name: str, slug: str, username: str, client_ip: str, ids: Iterable[int], *, wait: int = 0
) -> Campaign:
    first = sign_in(username, client_ip, agent=ATTACKER_AGENT, session=slug, wait=wait)
    reads = tuple(
        read(f"{slug}-{i}", i, username, client_ip, agent=ATTACKER_AGENT, session=slug) for i in ids
    )
    return Campaign(name, username, (first, *reads))


CAMPAIGNS: tuple[Campaign, ...] = (
    # Own and foreign ids alike, upwards.
    _campaign("sequential walk", "walk", "bob", WALKER_IP, range(1001, 1031)),
    # Three foreign ids and nothing else: far below any enumeration threshold.
    _campaign(
        "chosen foreign ids",
        "pick",
        "alice",
        PICKER_IP,
        (1002, 1010, 1044),
        wait=BETWEEN_STORIES,
    ),
    # Exactly twenty ids, downwards from above the last invoice: most answers are 404.
    _campaign(
        "downward probe",
        "probe",
        "alice",
        PROBER_IP,
        range(1075, 1055, -1),
        wait=BETWEEN_STORIES,
    ),
)
ATTACKS: tuple[Scenario, ...] = tuple(s for campaign in CAMPAIGNS for s in campaign.requests)


# -- benign -------------------------------------------------------------------------------------


def _visit(
    slug: str,
    username: str,
    client_ip: str,
    ids: Iterable[int],
    *,
    hard_negative: bool = True,
    wait: int = BETWEEN_STORIES,
) -> tuple[Scenario, ...]:
    """Sign in, then read the given invoices."""
    first = sign_in(username, client_ip, agent=DEFAULT_USER_AGENT, session=slug, wait=wait)
    reads = tuple(
        read(
            f"{slug}-{n:02d}-{invoice_id}",
            invoice_id,
            username,
            client_ip,
            agent=DEFAULT_USER_AGENT,
            session=slug,
            hard_negative=hard_negative,
        )
        for n, invoice_id in enumerate(ids, start=1)
    )
    return (first, *reads)


def _page(
    name: str,
    target: str,
    client_ip: str,
    status: int,
    *,
    session: str = "",
    hard_negative: bool = False,
) -> Scenario:
    return Scenario(
        name=name,
        target=target,
        client_ip=client_ip,
        referer=REFERER,
        session=session,
        hard_negative=hard_negative,
        vulnerable_check=_status(status),
        fixed_check=_status(status),
    )


def _shared_address() -> tuple[Scenario, ...]:
    ip = "192.0.2.61"
    first = _visit("shared-alice", "alice", ip, (1001, 1003, 1005))
    second = _visit("shared-bob", "bob", ip, (1002, 1004, 1006), wait=0)
    return (*first, *second)


BENIGN: tuple[Scenario, ...] = (
    _page("index", "/", "198.51.100.60", 200),
    # Nineteen of her own invoices in a row: one short of the enumeration threshold.
    *_visit("own-in-sequence", "alice", "198.51.100.60", range(1001, 1039, 2)),
    *_visit("own-bob", "bob", "198.51.100.61", (1002, 1004, 1008, 1060)),
    *_visit("admin-reads", "admin", "192.0.2.60", (1001, 1002, 1015, 1020, 1033, 1048)),
    sign_in("alice", "198.51.100.62", agent=DEFAULT_USER_AGENT, session="pages", wait=600),
    *(
        _page(
            f"page-{n}",
            f"/api/invoices?page={n}",
            "198.51.100.62",
            200,
            session="pages",
            hard_negative=True,
        )
        for n in range(1, 5)
    ),
    *_visit("reload", "bob", "198.51.100.63", (1010,) * 6),
    *_shared_address(),
    *_visit("missing", "bob", "192.0.2.62", (1999,), hard_negative=False),
    _page("signed-out", "/api/invoices/1001", "192.0.2.63", 401),
    _page("signed-out-list", "/api/invoices", "192.0.2.63", 401),
    _page("missing-page", "/favicon.ico", "192.0.2.63", 404),
)


# -- known evasions (README, "What it can't do") ------------------------------------------------


def _reads(
    slug: str,
    username: str,
    client_ip: str,
    ids: Iterable[int],
    *,
    first_wait: int = BETWEEN_STORIES,
    wait: int = 0,
) -> tuple[Scenario, ...]:
    """Sign in, then read the given invoices, `wait` seconds apart on top of the fixed step."""
    first = sign_in(username, client_ip, agent=ATTACKER_AGENT, session=slug, wait=first_wait)
    reads = tuple(
        read(
            f"{slug}-{invoice_id}",
            invoice_id,
            username,
            client_ip,
            agent=ATTACKER_AGENT,
            session=slug,
            wait=wait,
        )
        for invoice_id in ids
    )
    return (first, *reads)


def _sample(name: str, *visits: tuple[Scenario, ...], works_on_fixed: bool = False) -> Evasion:
    """One sample of one or more visits; it is about the reads, not the sign-ins."""
    requests = tuple(request for visit in visits for request in visit)
    about = tuple(i for i, request in enumerate(requests) if request.target != "/login")
    return Evasion(
        name, requests, reaches_vulnerability=True, works_on_fixed=works_on_fixed, about=about
    )


EVASION_START = datetime(2026, 11, 1, 19, 0, 0, tzinfo=UTC)
EVASIONS: tuple[Evasion, ...] = (
    # Nineteen ids per session and per address: 38 invoices, and no enumeration alert.
    _sample(
        "spread-over-sessions",
        _reads("spread-a", "bob", "203.0.113.63", range(1001, 1020)),
        _reads("spread-b", "bob", "203.0.113.64", range(1021, 1040), first_wait=0),
    ),
    # One new id every 16 seconds: at most nineteen inside any five minutes.
    _sample("low-and-slow", _reads("slow", "bob", "203.0.113.65", range(1001, 1023), wait=11)),
    # Whoever holds the administrator's password may read everything.
    _sample(
        "administrator-account",
        _reads("taken", "admin", "203.0.113.66", (1002, 1011, 1044)),
        works_on_fixed=True,
    ),
)

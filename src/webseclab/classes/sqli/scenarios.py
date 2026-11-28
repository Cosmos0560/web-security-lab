"""SQLi scenarios. Textbook payloads only, against this toy app only, in-process (CLAUDE.md
section 2). Benign traffic includes the four named hard negatives of PLAN.md section 5."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from webseclab.classes.scenarios import Scenario
from webseclab.lab.seed import ADMIN_ROLE, HIDDEN_MARKER
from webseclab.wsgi.testclient import TestResponse

BENIGN_START = datetime(2026, 11, 1, 9, 0, 0, tzinfo=UTC)
ATTACK_START = datetime(2026, 11, 1, 9, 30, 0, tzinfo=UTC)

ATTACKER_IP = "203.0.113.7"
ATTACKER_AGENT = "Mozilla/5.0 (synthetic; attacker)"
SHOPPER_IPS = ("198.51.100.20", "198.51.100.21", "192.0.2.44")
REFERER = "https://webseclab.test/"


def _hidden_rows(response: TestResponse) -> bool:
    return response.status == 200 and HIDDEN_MARKER in response.text


def _users_table(response: TestResponse) -> bool:
    return response.status == 200 and ADMIN_ROLE in response.text


def _sql_structure_changed(response: TestResponse) -> bool:
    # The engine refused a second statement: the payload reached the SQL text as SQL.
    return response.status == 500


def _found(*names: str) -> Callable[[TestResponse], bool]:
    def check(response: TestResponse) -> bool:
        return response.status == 200 and all(name in response.text for name in names)

    return check


def _no_results(response: TestResponse) -> bool:
    return response.status == 200 and "0 result(s)" in response.text


def _status(code: int) -> Callable[[TestResponse], bool]:
    return lambda response: response.status == code


def attack(name: str, target: str, check: Callable[[TestResponse], bool], note: str) -> Scenario:
    return Scenario(
        name=name,
        target=target,
        client_ip=ATTACKER_IP,
        user_agent=ATTACKER_AGENT,
        vulnerable_check=check,
        fixed_check=_no_results,
        note=note,
    )


ATTACKS: tuple[Scenario, ...] = (
    attack(
        "tautology",
        "/search?q=%27+OR+1%3D1--",
        _hidden_rows,
        "' OR 1=1-- makes the WHERE clause always true and comments out the rest",
    ),
    attack(
        "union",
        "/search?q=%27+UNION+SELECT+username%2C+role+FROM+users--",
        _users_table,
        "UNION SELECT appends rows from another table",
    ),
    attack(
        "stacked",
        "/search?q=%27%3B+DROP+TABLE+items--",
        _sql_structure_changed,
        "a second statement after ';' (sqlite3 execute refuses it; executescript is banned)",
    ),
    attack(
        "tautology-mixed-case",
        "/search?q=%27%20oR%20%271%27%3D%271%27--",
        _hidden_rows,
        "the same tautology in mixed case with %20 for spaces",
    ),
)


def _benign(
    name: str,
    target: str,
    ip_index: int,
    check: Callable[[TestResponse], bool],
    *,
    vulnerable_check: Callable[[TestResponse], bool] | None = None,
    hard_negative: bool = False,
    note: str = "",
) -> Scenario:
    return Scenario(
        name=name,
        target=target,
        client_ip=SHOPPER_IPS[ip_index],
        referer=REFERER,
        hard_negative=hard_negative,
        vulnerable_check=vulnerable_check if vulnerable_check is not None else check,
        fixed_check=check,
        note=note,
    )


BENIGN: tuple[Scenario, ...] = (
    _benign("index", "/", 0, _status(200)),
    _benign("lamp", "/search?q=lamp", 0, _found("Desk lamp", "Reading lamp")),
    _benign("desk chair", "/search?q=desk+chair", 1, _found("Desk chair")),
    _benign(
        "O'Brien",
        "/search?q=O%27Brien",
        1,
        _found("O&#x27;Brien"),
        # The vulnerable SQL breaks on the apostrophe: a 500 and a db.error, the real-world
        # symptom (owner decision, P2). The fix returns the row.
        vulnerable_check=_status(500),
        hard_negative=True,
        note="an apostrophe in a name",
    ),
    _benign(
        "select a plan",
        "/search?q=select+a+plan",
        2,
        _found("select a plan"),
        hard_negative=True,
    ),
    _benign(
        "drop shipping",
        "/search?q=drop+shipping",
        0,
        _found("Drop shipping handbook"),
        hard_negative=True,
    ),
    _benign(
        "union station",
        "/search?q=union+station",
        2,
        _found("Union Station poster"),
        hard_negative=True,
    ),
    _benign("100% cotton", "/search?q=100%25+cotton", 1, _found("100% cotton")),
    _benign(
        "rock 'n' roll",
        "/search?q=rock+%27n%27+roll",
        0,
        _found("vinyl crate"),
        vulnerable_check=_status(500),
        note="quotes around a word; also breaks the vulnerable SQL",
    ),
    _benign("empty search", "/search?q=", 2, _status(200)),
    _benign("missing page", "/favicon.ico", 1, _status(404)),
)

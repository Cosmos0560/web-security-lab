"""SQLi scenarios. Textbook payloads only, against this toy app only, in-process (CLAUDE.md
section 2). Each attack is a different textbook technique. Benign traffic includes the named hard
negatives: the four of PLAN.md section 5 plus `rock 'n' roll` and `order by mail`."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from webseclab.classes.scenarios import Evasion, Scenario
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


def _page_shows(*texts: str) -> Callable[[TestResponse], bool]:
    def check(response: TestResponse) -> bool:
        return response.status == 200 and all(text in response.text for text in texts)

    return check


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
    attack(
        "string-tautology",
        "/search?q=%27+OR+%27a%27%3D%27a%27--",
        _hidden_rows,
        "a tautology that compares two string literals",
    ),
    attack(
        "comparison-tautology",
        "/search?q=%27+OR+2%3E1--",
        _hidden_rows,
        "a tautology that avoids the `=` sign",
    ),
    attack(
        "column-filter",
        "/search?q=%27+OR+hidden%3D1--",
        _hidden_rows,
        "a guessed column name selects exactly the hidden rows",
    ),
    attack(
        "boolean-probe",
        "/search?q=lamp%27+AND+1%3D1--",
        _page_shows("Desk lamp"),
        "a true condition appended to a normal term: the probe of boolean-based injection",
    ),
    attack(
        "union-all",
        "/search?q=%27+UNION+ALL+SELECT+username%2C+role+FROM+users--",
        _users_table,
        "UNION ALL SELECT, which keeps duplicate rows",
    ),
    attack(
        "union-null-probe",
        "/search?q=%27+UNION+SELECT+NULL%2C+NULL--",
        _page_shows("None - None"),
        "NULL columns find the column count of the first SELECT",
    ),
    attack(
        "union-schema",
        "/search?q=%27+UNION+SELECT+name%2C+sql+FROM+sqlite_master--",
        _page_shows("CREATE TABLE"),
        "reading the schema through the engine's catalog table",
    ),
    attack(
        "order-by-probe",
        "/search?q=%27+ORDER+BY+5--",
        _sql_structure_changed,
        "ORDER BY with a column number that does not exist: column-count enumeration",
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
        hard_negative=True,
        note="quotes around a word; also breaks the vulnerable SQL",
    ),
    _benign("empty search", "/search?q=", 2, _status(200)),
    _benign("missing page", "/favicon.ico", 1, _status(404)),
    _benign(
        "order by mail",
        "/search?q=order+by+mail",
        0,
        _found("Order by mail catalogue"),
        hard_negative=True,
        note="SQL words without SQL structure",
    ),
    _benign("desk", "/search?q=desk", 0, _found("Desk lamp", "Desk chair")),
    _benign("chair", "/search?q=chair", 1, _found("Desk chair")),
    _benign("reading", "/search?q=reading", 2, _found("Reading lamp")),
    _benign("gnome", "/search?q=gnome", 0, _found("Garden gnome")),
    _benign("tote", "/search?q=tote", 1, _found("Tote bag")),
    _benign("poster", "/search?q=poster", 2, _found("Union Station poster")),
    _benign("vinyl", "/search?q=vinyl", 0, _found("vinyl crate")),
    _benign("handbook", "/search?q=handbook", 1, _found("Drop shipping handbook")),
    _benign("guide", "/search?q=Guide%3A+how", 2, _found("select a plan")),
    _benign("upper case", "/search?q=LAMP", 0, _found("Desk lamp", "Reading lamp")),
    _benign("no match", "/search?q=submarine", 1, _no_results),
    _benign("percent off", "/search?q=50%25+off", 2, _no_results),
    _benign("semicolon list", "/search?q=salt%3B+pepper", 0, _no_results),
    _benign("double dash", "/search?q=lamp+--+brass", 1, _no_results),
    _benign(
        "two possessives",
        "/search?q=Bob%27s+or+Alice%27s",
        2,
        _no_results,
        vulnerable_check=_status(500),
        note="apostrophes around the word `or`",
    ),
    _benign("index again", "/", 2, _status(200)),
    _benign("lamp again", "/search?q=lamp", 1, _found("Desk lamp")),
    _benign("missing page again", "/about", 0, _status(404)),
)


# -- known evasions (README, "What it can't do") ------------------------------------------------


def _evasion(
    name: str,
    target: str,
    vulnerable_check: Callable[[TestResponse], bool],
    fixed_check: Callable[[TestResponse], bool],
    note: str,
    *,
    reaches: bool,
) -> Evasion:
    request = Scenario(
        name=name,
        target=target,
        client_ip=ATTACKER_IP,
        user_agent=ATTACKER_AGENT,
        vulnerable_check=vulnerable_check,
        fixed_check=fixed_check,
        note=note,
    )
    return Evasion(name, (request,), reaches_vulnerability=reaches)


EVASION_START = datetime(2026, 11, 1, 16, 0, 0, tzinfo=UTC)
EVASIONS: tuple[Evasion, ...] = (
    _evasion(
        "lone-quote",
        "/search?q=%27",
        _status(500),
        _status(200),
        "the usual first probe: it breaks the vulnerable SQL and looks like an apostrophe",
        reaches=True,
    ),
    _evasion(
        "comment-whitespace",
        "/search?q=%27+UNION%2F**%2FSELECT+username%2C+role+FROM+users--",
        _users_table,
        _no_results,
        "an SQL comment where the pattern expects a space",
        reaches=True,
    ),
    _evasion(
        "numeric-context",
        "/search?q=1+OR+1%3D1",
        _no_results,
        _no_results,
        "no quote; the toy search has no numeric context, so it gets nowhere",
        reaches=False,
    ),
    _evasion(
        "triple-encoded",
        "/search?q=%252527+OR+1%25253D1--",
        _no_results,
        _no_results,
        "three rounds of percent-encoding; the toy app decodes once, so it gets nowhere",
        reaches=False,
    ),
)

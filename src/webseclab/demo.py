"""`webseclab demo CLASS` (PLAN.md section 2.9): run one class's attack scenarios in-process against
both variants and print, per story, the payload, what each variant did and what the detectors say
about the lines the vulnerable app logged.

A story is one attack request, or one campaign for the two classes whose attack is a series of
requests (brute force, IDOR). Nothing listens and nothing is executed.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote_plus

from webseclab.classes.brute_force import scenarios as brute_scenarios
from webseclab.classes.catalog import ClassEntry, entry
from webseclab.classes.idor import scenarios as idor_scenarios
from webseclab.classes.scenarios import Scenario, ScenarioResult, run
from webseclab.detect.model import Alert
from webseclab.detect.registry import detectors_for
from webseclab.detect.runner import run_detectors
from webseclab.lab.seed import OUTSIDE_ROOT_MARKER
from webseclab.logs.formats import escape_field
from webseclab.wsgi.app import Variant


@dataclass(frozen=True, slots=True)
class Story:
    name: str
    note: str
    requests: tuple[Scenario, ...]


def stories(item: ClassEntry) -> list[Story]:
    """The attack scenarios of a class, in log order."""
    if item.info.class_id == "brute_force":
        return [Story(c.name, "", c.requests) for c in brute_scenarios.CAMPAIGNS]
    if item.info.class_id == "idor":
        return [
            Story(c.name, f"signed in as {c.username}", c.requests)
            for c in idor_scenarios.CAMPAIGNS
        ]
    return [Story(s.name, s.note, (s,)) for s in item.attacks]


# -- what a variant did --------------------------------------------------------------------------


def _sqli(results: Sequence[ScenarioResult]) -> str:
    response = results[0].response
    found = re.search(r"([0-9]+) result\(s\)", response.text)
    if found is None:
        return f"{response.status}, the SQL broke (database error)"
    return f"{response.status}, {found.group(1)} result(s)"


def _xss(results: Sequence[ScenarioResult]) -> str:
    scenario, response = results[0].scenario, results[0].response
    encoded = scenario.body.decode("ascii") if scenario.body else scenario.target.partition("?")[2]
    payload = next(iter(parse_qs(encoded).values()))[0]
    how = "as markup (it would run)" if payload in response.text else "as text (escaped)"
    return f"{response.status}, the payload is in the page {how}"


def _path_traversal(results: Sequence[ScenarioResult]) -> str:
    response = results[0].response
    if OUTSIDE_ROOT_MARKER in response.text:
        return f"{response.status}, a file outside the download folder was served"
    return f"{response.status}, nothing outside the download folder"


def _cmdi(results: Sequence[ScenarioResult]) -> str:
    response = results[0].response
    count = response.text.count("simulated ")
    if count == 0:
        return f"{response.status}, refused: no command"
    return f"{response.status}, {count} command(s) would run (simulated)"


def _brute_force(results: Sequence[ScenarioResult]) -> str:
    signed_in = sum("Signed in." in r.response.text for r in results)
    refused = sum(r.response.status == 401 for r in results)
    return f"{refused} refused, {signed_in} signed in"


def _idor(results: Sequence[ScenarioResult]) -> str:
    user = ""
    others = refused = own = 0
    for result in results:
        if result.scenario.target == "/login":
            user = parse_qs(result.scenario.body.decode("ascii"))["username"][0]
        elif result.response.status != 200:
            refused += 1
        elif json.loads(result.response.body)["owner"] == user:
            own += 1
        else:
            others += 1
    return f"served {others} of other users' invoices and {own} own; {refused} answered 404"


OUTCOMES: dict[str, Callable[[Sequence[ScenarioResult]], str]] = {
    "sqli": _sqli,
    "xss": _xss,
    "brute_force": _brute_force,
    "idor": _idor,
    "path_traversal": _path_traversal,
    "cmdi": _cmdi,
}


# -- the report ----------------------------------------------------------------------------------


def _request(scenario: Scenario) -> str:
    text = f'{scenario.method} "{escape_field(scenario.target)}"'
    if scenario.body:
        text += f' body "{escape_field(scenario.body.decode("ascii"))}"'
    return text


def _payload(story: Story) -> list[str]:
    first = story.requests[0]
    if len(story.requests) == 1:
        decoded = unquote_plus(first.body.decode("ascii") if first.body else first.target)
        return [
            f"   payload:    {_request(first)}",
            f'   decoded:    "{escape_field(decoded)}"',
        ]
    return [
        f"   payload:    {len(story.requests)} requests, from {_request(first)}",
        f"               to {_request(story.requests[-1])}",
    ]


def _verdict(alerts: Sequence[Alert], lines: range) -> str:
    """Per rule, how many of the story's log lines it references."""
    flagged: dict[str, set[int]] = {}
    severity: dict[str, str] = {}
    for alert in alerts:
        mine = {n for n in (*alert.access_lines, *alert.app_lines) if n in lines}
        if mine:
            flagged.setdefault(alert.rule_id, set()).update(mine)
            severity[alert.rule_id] = alert.severity.value
    if not flagged:
        return "no alert"
    return "; ".join(
        f"{rule} ({severity[rule]}) on {len(mine)} of {len(lines)} line(s)"
        for rule, mine in sorted(flagged.items())
    )


def demo_report(class_id: str) -> str:
    """The whole demo of one class as text, ending with LF. Raises KeyError for an unknown id."""
    item = entry(class_id)
    runs = {v: run(item.attacks, v, start=item.attack_start) for v in Variant}
    results = {v: run_results for v, (run_results, _) in runs.items()}
    sink = runs[Variant.VULNERABLE][1]
    alerts = run_detectors(
        detectors_for([class_id]),
        sink.access_text(),
        sink.app_text(),
        source_file=f"demo/{class_id}.access.log",
    ).alerts
    outcome = OUTCOMES[class_id]
    out = [
        f"webseclab demo {class_id}: {item.info.title} ({item.info.owasp}, {item.info.cwe})",
        "Educational lab, never use against real systems. In-process: nothing listens or executes.",
    ]
    before = 0
    flagged: set[int] = set()
    for number, story in enumerate(stories(item), start=1):
        size = len(story.requests)
        lines = range(before + 1, before + size + 1)
        title = f"{number}. {story.name}"
        out.append("")
        out.append(f"{title}: {story.note}" if story.note else title)
        out.extend(_payload(story))
        for variant in Variant:
            label = f"{variant.value}:"
            out.append(f"   {label:<12}{outcome(results[variant][before : before + size])}")
        out.append(f"   detector:   {_verdict(alerts, lines)}")
        before += size
    for alert in alerts:
        flagged.update(alert.access_lines, alert.app_lines)
    out.append("")
    out.append(
        f"{len(flagged)} of {before} attack log line(s) flagged, on the logs of the vulnerable app."
    )
    return "".join(line + "\n" for line in out)

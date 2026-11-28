"""Scripted scenarios: what `gen-logs` drives through the test client (PLAN.md D18) and what the
variant tests replay against both variants (section 5).

A scenario is one request. An attack scenario has an oracle that says whether the payload worked;
it must be true on VULNERABLE and false on FIXED. A benign scenario has an expectation per variant.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from webseclab.wsgi.app import DEFAULT_STEP, LogSink, SteppingClock, Variant, make_app
from webseclab.wsgi.testclient import DEFAULT_USER_AGENT, TestClient, TestResponse

Check = Callable[[TestResponse], bool]


@dataclass(frozen=True, slots=True)
class Scenario:
    name: str
    target: str
    client_ip: str
    method: str = "GET"
    body: bytes = b""
    content_type: str | None = None
    user_agent: str | None = DEFAULT_USER_AGENT
    referer: str | None = None
    hard_negative: bool = False
    # Attack: did the payload work? Benign: did the request behave as expected on this variant?
    vulnerable_check: Check | None = None
    fixed_check: Check | None = None
    note: str = ""

    def check(self, variant: Variant) -> Check | None:
        return self.vulnerable_check if variant is Variant.VULNERABLE else self.fixed_check


@dataclass(frozen=True, slots=True)
class ScenarioResult:
    scenario: Scenario
    response: TestResponse


def run(
    scenarios: Sequence[Scenario],
    variant: Variant,
    *,
    start: datetime,
    step: timedelta = DEFAULT_STEP,
) -> tuple[list[ScenarioResult], LogSink]:
    """Run the scenarios in order on a fresh app; one request per scenario, one log line each."""
    sink = LogSink()
    app = make_app(variant, clock=SteppingClock(start, step), sink=sink)
    results: list[ScenarioResult] = []
    clients: dict[tuple[str, str | None], TestClient] = {}
    for scenario in scenarios:
        key = (scenario.client_ip, scenario.user_agent)
        client = clients.get(key)
        if client is None:
            client = TestClient(app, client_ip=scenario.client_ip, user_agent=scenario.user_agent)
            clients[key] = client
        headers = {"Referer": scenario.referer} if scenario.referer is not None else None
        response = client.request(
            scenario.method,
            scenario.target,
            body=scenario.body,
            content_type=scenario.content_type,
            headers=headers,
        )
        results.append(ScenarioResult(scenario, response))
    app.close()
    return results, sink

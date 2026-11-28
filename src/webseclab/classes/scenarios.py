"""Scripted scenarios: what `gen-logs` drives through the test client (PLAN.md D18) and what the
variant tests replay against both variants (section 5).

A scenario is one request. An attack scenario has an oracle that says whether the payload worked;
it must be true on VULNERABLE and false on FIXED. A benign scenario has an expectation per variant.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from webseclab.wsgi.app import DEFAULT_STEP, LogSink, SteppingClock, Variant, make_app
from webseclab.wsgi.testclient import DEFAULT_USER_AGENT, TestClient, TestResponse

Check = Callable[[TestResponse], bool]

# Scripted scenarios use a small password work factor so they run fast; the app's default is
# `PBKDF2_ITERATIONS`. The logs do not depend on it.
LAB_PBKDF2_ITERATIONS = 1_000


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
    # Which cookie jar sends this request: two names are two browsers behind one address.
    session: str = ""
    # Seconds that pass before this request, on top of the fixed step.
    wait: int = 0

    def check(self, variant: Variant) -> Check | None:
        return self.vulnerable_check if variant is Variant.VULNERABLE else self.fixed_check


@dataclass(frozen=True, slots=True)
class Evasion:
    """One known-evasion sample: one item of the class writeup's "What it can't do", as one or
    more requests. Its oracles say how the app answers, whether or not the request gets anywhere."""

    name: str
    requests: tuple[Scenario, ...]
    # Whether the sample gets what it is after on the VULNERABLE toy app. A missed sample that
    # does is a real blind spot; one that does not is only an attempt the detector does not see.
    # No default: a new sample has to say which it is.
    reaches_vulnerability: bool = field(kw_only=True)
    # Whether it also gets through on the FIXED app, so this class's fix is not what stops it.
    # The default cannot hide a sample: the tests judge every one against the fixed app.
    works_on_fixed: bool = field(default=False, kw_only=True)
    # Positions in `requests` that the limitation is about; empty means every request. A burst
    # that another rule rightly flags is not what a sample about the sign-in after it is about.
    about: tuple[int, ...] = ()

    @property
    def targets(self) -> tuple[int, ...]:
        return self.about or tuple(range(len(self.requests)))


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
    clock = SteppingClock(start, step)
    app = make_app(variant, clock=clock, sink=sink, password_iterations=LAB_PBKDF2_ITERATIONS)
    results: list[ScenarioResult] = []
    clients: dict[tuple[str, str | None, str], TestClient] = {}
    for scenario in scenarios:
        clock.advance(scenario.wait)
        key = (scenario.client_ip, scenario.user_agent, scenario.session)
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

"""WEBLAB-CMDI-001: shell syntax followed by a command name in a decoded query value.

Both halves are needed. `AT&T`, `Q&A`, `salt; pepper` and `a|b testing` hold a shell character but
no command after it, so they stay quiet. A word that only starts like a command (`;identity`) or a
`name=value` pair (`&id=5` inside an encoded link) is not one either.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence

from webseclab.classes.cmdi import INFO
from webseclab.detect.base import AppIndex, NumberedAccess, NumberedApp, truncate_evidence
from webseclab.detect.decode import percent_decode, split_target
from webseclab.detect.model import Alert, DetectorInfo

SIGMA_RULE_ID = "7a2e9c40-5b18-4f63-8d07-c3a1e6b49f52"

# Commands a first probe typically asks for. Words that are common in English (`date`, `find`,
# `type`, `which`, `head`) are left out on purpose; the class writeup lists what that misses.
COMMANDS = (
    "bash",
    "cat",
    "curl",
    "echo",
    "env",
    "hostname",
    "id",
    "ifconfig",
    "ls",
    "nc",
    "ncat",
    "netstat",
    "ping",
    "printenv",
    "pwd",
    "sh",
    "sleep",
    "uname",
    "uptime",
    "wget",
    "whoami",
)
_INDICATOR = re.compile(
    r"(?P<syntax>\$\(|`|[;|&\r\n])\s*"
    r"(?:/(?:usr/)?(?:local/)?s?bin/)?"
    rf"(?:{'|'.join(COMMANDS)})"
    r"(?![\w.=-])"
)
_NAMES = {
    "$(": "command substitution",
    "`": "backtick substitution",
    ";": "command separator",
    "|": "pipe",
    "&": "ampersand",
    "\r": "newline",
    "\n": "newline",
}


def query_values(target: str) -> Iterator[str]:
    """Every query value of a raw target, percent-decoded up to two rounds. The split at `&`
    comes first: only an encoded ampersand is part of a value."""
    for pair in split_target(target)[1].split("&"):
        name, separator, value = pair.partition("=")
        yield percent_decode(value if separator else name, plus_is_space=True)


def scan(target: str) -> tuple[str, str] | None:
    """(indicator name, decoded value) of the first query value with one, or None."""
    for value in query_values(target):
        found = _INDICATOR.search(value)
        if found is not None:
            return _NAMES[found.group("syntax")], value
    return None


class CmdiDetector:
    info = DetectorInfo(
        rule_id="WEBLAB-CMDI-001",
        class_id=INFO.class_id,
        title="Command injection indicator in the query string",
        severity=INFO.severity,
        attack_ids=INFO.attack_ids,
        sigma_rule_ids=(SIGMA_RULE_ID,),
    )

    def detect(
        self,
        access: Sequence[NumberedAccess],
        app: Sequence[NumberedApp],
        *,
        source_file: str,
    ) -> list[Alert]:
        index = AppIndex(app)
        alerts: list[Alert] = []
        for line, record in access:
            paired = index.pair(record)
            found = scan(record.target)
            if found is None:
                continue
            name, evidence = found
            app_record = paired[1] if paired is not None else None
            alerts.append(
                Alert(
                    rule_id=self.info.rule_id,
                    rule_name=self.info.title,
                    class_id=self.info.class_id,
                    severity=self.info.severity,
                    timestamp=record.timestamp,
                    src_ip=record.client_ip,
                    user=app_record.user if app_record is not None else None,
                    session_id=app_record.session_id if app_record is not None else None,
                    method=record.method,
                    target=record.target,
                    user_agent=record.user_agent,
                    http_status=record.status,
                    source_file=source_file,
                    access_lines=(line,),
                    app_lines=(paired[0],) if paired is not None else (),
                    evidence=truncate_evidence(evidence),
                    message=f"Command injection indicator ({name}) in the query string",
                )
            )
        return alerts

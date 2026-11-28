"""WEBLAB-PATH-001: path traversal indicators in the decoded path and query values.

An indicator is about whole path *segments*: `..` between separators, a value that starts at a
system folder, or a NUL byte. So `report.final.v2.pdf`, `archive.tar.gz`, `notes..txt`,
`a/b/c.txt` and `...and-more.txt` stay quiet: their dots are part of a name.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence

from webseclab.classes.path_traversal import INFO
from webseclab.detect.base import AppIndex, NumberedAccess, NumberedApp, truncate_evidence
from webseclab.detect.decode import percent_decode, split_target
from webseclab.detect.model import Alert, DetectorInfo

SIGMA_RULE_ID = "b3f6d2a9-84c1-4e57-9a0b-1d7e5c2f6a48"

_SEPARATORS = re.compile(r"[\\/]")
_SYSTEM_PATH = re.compile(r"/+(?:bin|boot|etc|home|proc|root|srv|sys|usr|var)(?:/|\x00|$)")


def decoded_parts(target: str) -> Iterator[str]:
    """The path and every query value of a raw target, each percent-decoded up to two rounds."""
    path, query = split_target(target)
    yield percent_decode(path)
    for pair in query.split("&"):
        name, separator, value = pair.partition("=")
        yield percent_decode(value if separator else name, plus_is_space=True)


def find_indicator(value: str, *, in_query: bool = True) -> tuple[str, str] | None:
    """(indicator name, matched text) for one decoded part, or None. Only a query value is checked
    for a system folder: the request path always starts with `/`."""
    if "\x00" in value:
        return "NUL byte", value
    if ".." in _SEPARATORS.split(value):
        return "dot-dot segment", value
    if in_query and _SYSTEM_PATH.match(value):
        return "absolute system path", value
    return None


class PathTraversalDetector:
    info = DetectorInfo(
        rule_id="WEBLAB-PATH-001",
        class_id=INFO.class_id,
        title="Path traversal indicator in the request target",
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
                    message=f"Path traversal indicator ({name}) in the request target",
                )
            )
        return alerts


def scan(target: str) -> tuple[str, str] | None:
    """The first indicator anywhere in a raw request target."""
    for position, value in enumerate(decoded_parts(target)):
        found = find_indicator(value, in_query=position > 0)
        if found is not None:
            return found
    return None

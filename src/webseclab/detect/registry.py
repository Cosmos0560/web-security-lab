"""Every detector (PLAN.md section 2.5). `repo_check` cross-checks their Sigma rule ids and tags."""

from __future__ import annotations

from collections.abc import Iterable

from webseclab.classes.brute_force.detector import BruteForceDetector, LoginAfterBurstDetector
from webseclab.classes.cmdi.detector import CmdiDetector
from webseclab.classes.idor.detector import IdorEnumerationDetector, IdorOwnerDetector
from webseclab.classes.path_traversal.detector import PathTraversalDetector
from webseclab.classes.sqli.detector import SqliDetector
from webseclab.classes.xss.detector import XssReflectedDetector, XssStoredDetector
from webseclab.detect.base import Detector

DETECTORS: tuple[Detector, ...] = (
    SqliDetector(),
    XssReflectedDetector(),
    XssStoredDetector(),
    BruteForceDetector(),
    LoginAfterBurstDetector(),
    IdorOwnerDetector(),
    IdorEnumerationDetector(),
    PathTraversalDetector(),
    CmdiDetector(),
)


def class_ids() -> tuple[str, ...]:
    return tuple(dict.fromkeys(d.info.class_id for d in DETECTORS))


def detectors_for(selected: Iterable[str] | None = None) -> list[Detector]:
    """The detectors of the selected classes (all when None). Unknown ids raise KeyError."""
    if selected is None:
        return list(DETECTORS)
    wanted = list(dict.fromkeys(selected))
    known = set(class_ids())
    for class_id in wanted:
        if class_id not in known:
            raise KeyError(class_id)
    return [d for d in DETECTORS if d.info.class_id in wanted]

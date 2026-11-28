"""Path traversal (PLAN.md section 4 P3): every payload reaches a file outside the root on
VULNERABLE (marker VFS-OUTSIDE-ROOT) and none does on FIXED; dotted file names work on both and
are not flagged."""

from __future__ import annotations

from datetime import datetime

import pytest

from webseclab.classes.path_traversal import scenarios as path
from webseclab.classes.path_traversal.detector import (
    SIGMA_RULE_ID,
    PathTraversalDetector,
    scan,
)
from webseclab.classes.path_traversal.fixed import inside_root, rejection_reason
from webseclab.classes.scenarios import Scenario, run
from webseclab.detect.model import Alert
from webseclab.detect.runner import run_detectors
from webseclab.lab.seed import OUTSIDE_ROOT_MARKER, SERVED_ROOT, VFS_FILES
from webseclab.lab.vfs import VfsNotFoundError, VirtualFileSystem
from webseclab.logs.formats import Event, Level, pairing_mismatches
from webseclab.wsgi.app import Variant, make_app
from webseclab.wsgi.testclient import TestClient

HARD_NEGATIVES = {
    "report.final.v2.pdf",
    "archive.tar.gz",
    "notes..txt",
    "a/b/c.txt",
    "v1..v2-changes.txt",
    "...and-more.txt",
    "etc/notes.txt",
}


# -- the virtual filesystem ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("asked", "resolved"),
    [
        ("/etc/passwd", "/etc/passwd"),
        ("//etc/./passwd", "/etc/passwd"),
        ("/etc/../etc/passwd", "/etc/passwd"),
        ("/../../etc/passwd", "/etc/passwd"),
        ("/etc/passwd\x00.pdf", "/etc/passwd"),
        (f"{SERVED_ROOT}/a/b/../b/c.txt", f"{SERVED_ROOT}/a/b/c.txt"),
    ],
)
def test_vfs_resolves_like_posix(asked: str, resolved: str) -> None:
    vfs = VirtualFileSystem(VFS_FILES)
    assert vfs.resolve(asked) == resolved
    assert vfs.read(asked) == VFS_FILES[resolved]


@pytest.mark.parametrize(
    "asked",
    [
        "etc/passwd",  # not absolute
        "/etc",  # a folder
        "/",
        "",
        "/nope",
        "/nope/../etc/passwd",  # a missing folder cannot be stepped through
        "/etc/passwd/x",  # nothing is under a file
        "/etc/passwd/..",
        "/etc/passwd/",
        "/ETC/passwd",  # no case folding
        "/etc\\passwd",  # a backslash is an ordinary character
    ],
)
def test_vfs_refuses(asked: str) -> None:
    with pytest.raises(VfsNotFoundError):
        VirtualFileSystem(VFS_FILES).read(asked)


@pytest.mark.parametrize(
    "files",
    [
        {"relative": b""},
        {"/a/../b": b""},
        {"/": b""},
        {"/a": b"", "/a/b": b""},
        {"/a/b": b"", "/a": b""},
    ],
)
def test_vfs_refuses_a_bad_seed(files: dict[str, bytes]) -> None:
    with pytest.raises(ValueError, match=r"seed paths|through a file|twice"):
        VirtualFileSystem(files)


def test_every_outside_file_carries_the_marker_and_no_inside_file_does() -> None:
    marker = OUTSIDE_ROOT_MARKER.encode()
    for name, data in VFS_FILES.items():
        assert (marker in data) is (not name.startswith(SERVED_ROOT + "/")), name


# -- the two variants ---------------------------------------------------------------------------


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize("scenario", path.ATTACKS, ids=lambda s: s.name)
def test_payload_works_only_on_vulnerable(variant: Variant, scenario: Scenario) -> None:
    results, _ = run([scenario], variant, start=path.ATTACK_START)
    response = results[0].response
    assert (OUTSIDE_ROOT_MARKER in response.text) is (variant is Variant.VULNERABLE)
    check = scenario.check(variant)
    assert check is not None
    assert check(response), (scenario.name, response.status)


@pytest.mark.parametrize(
    "technique",
    [
        "../",
        "%2e%2e%2f",
        "..%252f",
        "=/etc/passwd",
        "%00",
    ],
)
def test_the_required_techniques_are_in_the_attacks(technique: str) -> None:
    assert any(technique in s.target for s in path.ATTACKS)


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("..%2f..%2f..%2fetc%2fpasswd", "outside_root"),
        ("/etc/passwd", "absolute_path"),
        ("../../../etc/passwd%00.pdf", "nul_byte"),
        ("..%5c..%5cetc", "backslash"),
        ("", "empty"),
        ("a/../../config/app.ini", "outside_root"),
        ("../files-other/x", "outside_root"),
    ],
)
def test_fixed_names_the_reason(value: str, reason: str) -> None:
    app = make_app(Variant.FIXED)
    response = TestClient(app).get(f"/download?file={value}")
    record = app.sink.app[0]
    assert response.status == 400
    assert (record.event, record.level) == (Event.FILE_REJECTED, Level.WARNING)
    assert record.detail["reason"] == reason
    app.close()


def test_fixed_decodes_only_once() -> None:
    app = make_app(Variant.FIXED)
    response = TestClient(app).get("/download?file=..%252f..%252fetc%252fpasswd")
    assert response.status == 404
    assert app.sink.app[0].event is Event.FILE_NOT_FOUND
    assert app.sink.app[0].detail["requested"] == "..%2f..%2fetc%2fpasswd"
    app.close()


def test_fixed_helpers() -> None:
    assert rejection_reason("a/b.txt") is None
    assert inside_root(SERVED_ROOT)
    assert inside_root(SERVED_ROOT + "/a")
    assert not inside_root(SERVED_ROOT + "-other/a")
    assert not inside_root("/etc/passwd")


def test_the_app_log_shows_where_a_traversal_led() -> None:
    app = make_app(Variant.VULNERABLE)
    TestClient(app).get("/download?file=..%252f..%252f..%252fetc%252fpasswd")
    detail = app.sink.app[0].detail
    assert detail["requested"] == "..%2f..%2f..%2fetc%2fpasswd"
    assert detail["resolved"] == "/etc/passwd"
    assert detail["bytes"] == len(VFS_FILES["/etc/passwd"])
    app.close()


@pytest.mark.parametrize("variant", list(Variant))
@pytest.mark.parametrize("scenario", path.BENIGN, ids=lambda s: s.name)
def test_benign_traffic_works_on_both_variants(variant: Variant, scenario: Scenario) -> None:
    results, _ = run([scenario], variant, start=path.BENIGN_START)
    check = scenario.check(variant)
    assert check is not None
    assert check(results[0].response), (scenario.name, results[0].response.status)


def test_hard_negatives_are_the_named_ones() -> None:
    assert {s.name for s in path.BENIGN if s.hard_negative} == HARD_NEGATIVES


# -- detector -----------------------------------------------------------------------------------


def _detect(variant: Variant, scenarios: tuple[Scenario, ...], start: datetime) -> list[Alert]:
    _, sink = run(scenarios, variant, start=start)
    assert pairing_mismatches(sink.access, sink.app) == []
    result = run_detectors(
        [PathTraversalDetector()], sink.access_text(), sink.app_text(), source_file="x"
    )
    assert (result.access_skipped, result.app_skipped) == ((), ())
    return list(result.alerts)


@pytest.mark.parametrize("variant", list(Variant))
def test_detector_flags_every_attack_line(variant: Variant) -> None:
    alerts = _detect(variant, path.ATTACKS, path.ATTACK_START)
    assert [a.access_lines for a in alerts] == [(n,) for n in range(1, len(path.ATTACKS) + 1)]


@pytest.mark.parametrize("variant", list(Variant))
def test_detector_flags_no_benign_line(variant: Variant) -> None:
    assert _detect(variant, path.BENIGN, path.BENIGN_START) == []


def test_alert_fields() -> None:
    first = _detect(Variant.VULNERABLE, path.ATTACKS, path.ATTACK_START)[0]
    assert first.rule_id == "WEBLAB-PATH-001"
    assert first.evidence == "../../../etc/passwd"
    assert first.app_lines == (1,)
    assert "dot-dot segment" in first.message


@pytest.mark.parametrize(
    ("target", "indicator"),
    [
        ("/download?file=../x", "dot-dot segment"),
        ("/download?file=%2e%2e%2fx", "dot-dot segment"),
        ("/download?file=..%252fx", "dot-dot segment"),
        ("/download?file=..%5cx", "dot-dot segment"),
        ("/download?file=..", "dot-dot segment"),
        ("/download?..%2fx", "dot-dot segment"),
        ("/static/..%2f..%2fetc", "dot-dot segment"),
        ("/download?file=/etc/passwd", "absolute system path"),
        ("/download?other=1&file=%2Fproc%2Fversion", "absolute system path"),
        ("/download?file=readme.txt%00", "NUL byte"),
    ],
)
def test_indicators(target: str, indicator: str) -> None:
    found = scan(target)
    assert found is not None, target
    assert found[0] == indicator


@pytest.mark.parametrize(
    "target",
    [
        *(f"/download?file={name}" for name in sorted(HARD_NEGATIVES)),
        "/download?file=wait...",
        "/download?file=...",
        "/download?next=/search",
        "/download?file=/etcetera/list.txt",
        "/etc/hosts",  # the request path itself is not "a value that starts at a system folder"
        "/search?q=and%2For",
        "/",
    ],
)
def test_dotted_names_and_ordinary_paths_have_no_indicator(target: str) -> None:
    assert scan(target) is None


def test_triple_encoding_is_a_documented_miss() -> None:
    assert scan("/download?file=..%25252fx") is None


def test_detector_metadata() -> None:
    info = PathTraversalDetector.info
    assert info.sigma_rule_ids == (SIGMA_RULE_ID,)
    assert info.attack_ids == ("T1190", "T1083")
    assert info.class_id == "path_traversal"

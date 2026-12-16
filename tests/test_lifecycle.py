"""Finding lifecycle (app.analysis.lifecycle), on in-memory model objects: no database.

Each case builds a project whose analyses detect findings ("eval" rule on "app.py" unless
said otherwise), then checks the findings' states and the analyses' new / fixed counts.
"""

from __future__ import annotations

import pytest


@pytest.fixture
def build(app):
    """Return a function building a project: build(*analyses) where each analysis is a dict
    with "detects" (finding names) and optional "status", "rules", "ignore", "incomplete";
    finding names map to Finding objects (rule "eval", file "<name>.py", or "rule:file")."""
    from app.analysis.models import Analysis, Detection, Finding, Vulnerability
    from app.constants import STATUS_FINISHED
    from app.projects.models import Project, Snapshot

    def _build(*analyses: dict):
        project = Project(name="p")
        snapshot = Snapshot(project=project)
        findings: dict[str, Finding] = {}
        for index, spec in enumerate(analyses, start=1):
            analysis = Analysis(
                id=index,
                snapshot=snapshot,
                status=spec.get("status", STATUS_FINISHED),
                sast_rule_ids=spec.get("rules", ["eval"]),
                sast_incomplete=spec.get("incomplete", False),
                ignore_filenames=spec.get("ignore"),
            )
            for name in spec.get("detects", []):
                if name not in findings:
                    rule_id, _, file_path = name.partition(":")
                    if not file_path:
                        rule_id, file_path = "eval", f"{name}.py"
                    findings[name] = Finding(project=project, rule_id=rule_id, file_path=file_path)
                vulnerability = Vulnerability(analysis=analysis, title="eval", severity="low")
                Detection(vulnerability=vulnerability, finding=findings[name])
        from app.analysis.lifecycle import update_lifecycle

        update_lifecycle(project)
        return project, findings

    return _build


def _counts(project) -> list[tuple]:
    return [(a.new_findings_count, a.fixed_findings_count) for a in project.snapshots[0].analyses]


def test_new_open_fixed_reopened(build) -> None:
    project, f = build(
        {"detects": ["a"]}, {"detects": ["a", "b"]}, {"detects": ["b"]}, {"detects": ["a", "b"]}
    )
    assert (f["a"].state, f["b"].state) == ("reopened", "open")
    assert (f["a"].first_seen_analysis_id, f["a"].last_seen_analysis_id) == (1, 4)
    assert f["a"].fixed_in_analysis_id is None  # cleared when reopened
    assert _counts(project) == [(1, 0), (1, 0), (0, 1), (0, 0)]


def test_fixed(build) -> None:
    project, f = build({"detects": ["a", "b"]}, {"detects": ["b"]})
    assert (f["a"].state, f["a"].fixed_in_analysis_id, f["a"].last_seen_analysis_id) == (
        "fixed",
        2,
        1,
    )
    assert f["b"].state == "open"
    assert _counts(project) == [(2, 0), (0, 1)]


def test_new_in_the_latest_analysis(build) -> None:
    _, f = build({"detects": ["a"]}, {"detects": ["a", "b"]})
    assert (f["a"].state, f["b"].state) == ("open", "new")


@pytest.mark.parametrize(
    "second",
    [
        {"rules": None},  # no SAST
        {"rules": ["other"]},  # SAST without the finding's rule
        {"incomplete": True},  # opengrep timeouts: files left unscanned
        {"ignore": "/test/\n.min.js,a.py"},  # the file is ignored
        {"status": 3},  # failed
        {"status": 5},  # aborted
    ],
    ids=["no-sast", "other-rules", "incomplete", "ignored", "error", "aborted"],
)
def test_not_fixed_by_an_analysis_not_covering_it(build, second: dict) -> None:
    project, f = build({"detects": ["a"]}, {"detects": [], **second})
    assert f["a"].state == "open"
    assert f["a"].fixed_in_analysis_id is None
    assert _counts(project)[1][1] in (0, None)


def test_running_analysis_is_skipped(build) -> None:
    project, f = build({"detects": ["a"]}, {"detects": ["b"], "status": 2})
    assert f["a"].state == "open"
    assert _counts(project) == [(1, 0), (None, None)]


def test_first_sast_analysis_is_the_starting_point(build) -> None:
    """Findings of the project's first SAST run are "open" (still counted as new by it);
    earlier analyses without SAST don't count."""
    project, f = build({"rules": None}, {"detects": ["a"]}, {"detects": ["a", "b"]})
    assert (f["a"].state, f["b"].state) == ("open", "new")
    assert f["a"].first_seen_analysis_id == 2
    assert _counts(project) == [(None, None), (1, 0), (1, 0)]


def test_ignore_list_matching() -> None:
    from app.analysis.lifecycle import is_ignored, parse_ignore_list

    ignore = parse_ignore_list("/test/\n.min.js, mock ,")
    assert ignore == {"/test/", ".min.js", "mock"}
    assert is_ignored("test/a.py", ignore) and is_ignored("src/x.min.js", ignore)
    assert not is_ignored("src/app.py", ignore) and not is_ignored("contest/a.py", ignore)

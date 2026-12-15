"""SAST results conversion: a real opengrep run (taint rule, dotted rule id) converted into
DetectionRecord objects, stored as detections, and its SARIF / text reports cleaned;
fingerprints (stable when code moves, distinct for identical matches).

Opengrep runs once for the module, laid out like a scan: rules and sources in folders
relative to the working directory (the test run's temporary cwd).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

TAINT_RULE = """rules:
  - id: taint-cmd
    mode: taint
    languages: [python]
    severity: ERROR
    message: user input reaches os.system
    metadata:
      cwe: ["CWE-78: OS Command Injection", "CWE-77: Command Injection"]
      owasp: ["A03:2021 - Injection"]
      impact: HIGH
      likelihood: HIGH
      confidence: MEDIUM
      references: ["https://example.org/a", "https://example.org/b"]
    pattern-sources:
      - pattern: request.args.get(...)
    pattern-sinks:
      - pattern: os.system(...)
  - id: my.dotted.rule
    languages: [python]
    severity: WARNING
    message: os.system call
    pattern: os.system(...)
"""

SOURCE = """import os
from flask import request

def run():
    cmd = request.args.get("cmd")
    full = "ls " + cmd
    os.system(full)
"""


@pytest.fixture(scope="module")
def opengrep_run(app, workdir) -> dict:
    """Run opengrep like sast_scan() does; return its JSON output and the report files."""
    from app.analysis.util import opengrep_invoke
    from app.constants import OPENGREP

    if not os.access(OPENGREP, os.X_OK):
        pytest.skip("opengrep not runnable")
    base = Path("data", "detections-test")
    rules_path, sources_path = base / "rules", base / "extract"
    (workdir / rules_path).mkdir(parents=True)
    (workdir / rules_path / "rules.yml").write_text(TAINT_RULE)
    (workdir / sources_path / "src").mkdir(parents=True)
    (workdir / sources_path / "src" / "app.py").write_text(SOURCE)
    outputs = {"sarif": str(base / "report.sarif"), "text": str(base / "report.txt")}
    with app.app_context():
        output = opengrep_invoke(
            SimpleNamespace(id=0),
            [str(sources_path / "src" / "app.py")],
            str(rules_path),
            outputs,
        )
    assert output, "opengrep produced no output"
    return {
        "report": json.loads(output),
        "rules_path": str(rules_path),
        "sources_path": str(sources_path),
        "outputs": outputs,
    }


@pytest.fixture(scope="module")
def detections(app, opengrep_run) -> dict:
    from app.analysis.detections import opengrep_json_to_detections

    with app.app_context():
        found = opengrep_json_to_detections(
            opengrep_run["report"], opengrep_run["rules_path"], opengrep_run["sources_path"]
        )
    return {d.rule_id: d for d in found}


def test_rule_ids_and_paths_are_clean(detections) -> None:
    # Rule ids lose the rules folder prefix but keep their own dots
    assert set(detections) == {"taint-cmd", "my.dotted.rule"}
    for detection in detections.values():
        assert detection.tool == "opengrep"
        assert detection.file_path == "src/app.py"


def test_metadata_and_severity(detections) -> None:
    from app.constants import SEVERITY_CRITICAL, SEVERITY_LOW

    taint = detections["taint-cmd"]
    assert (taint.line_start, taint.line_end) == (7, 7)
    assert taint.snippet.strip() == "os.system(full)"
    assert taint.message == "user input reaches os.system"
    # Lists keep the rule's order
    assert taint.cwe == ["CWE-78: OS Command Injection", "CWE-77: Command Injection"]
    assert taint.references == ["https://example.org/a", "https://example.org/b"]
    # HIGH + HIGH + MEDIUM -> critical; no impact/likelihood/confidence: WARNING -> low
    assert taint.severity == SEVERITY_CRITICAL
    assert detections["my.dotted.rule"].severity == SEVERITY_LOW


def test_dataflow_trace(detections) -> None:
    steps = detections["taint-cmd"].dataflow
    assert [step.kind for step in steps] == ["source", "through", "through", "sink"]
    assert steps[0].content == 'request.args.get("cmd")' and steps[0].line_start == 5
    assert steps[-1].content == "os.system(full)" and steps[-1].line_start == 7
    assert detections["my.dotted.rule"].dataflow == []


def test_detection_keeps_the_dataflow(detections) -> None:
    from app.analysis.models import Finding
    from app.analysis.util import load_detection, load_vulnerability

    taint = detections["taint-cmd"]
    vulnerability = load_vulnerability(taint)
    assert vulnerability.title == "taint-cmd"
    assert vulnerability.cwe == "CWE-78: OS Command Injection"
    detection = load_detection(taint, Finding(file_path=taint.file_path))
    assert detection.file_path == "src/app.py"
    assert [step["kind"] for step in detection.dataflow] == ["source", "through", "through", "sink"]
    assert [step["content"] for step in detection.dataflow] == [s.content for s in taint.dataflow]


def test_reports_are_cleaned(app, opengrep_run, workdir) -> None:
    from app.analysis.detections import clean_report_paths

    for fmt, path in opengrep_run["outputs"].items():
        clean_report_paths(path, opengrep_run["rules_path"], opengrep_run["sources_path"])
        content = (workdir / path).read_text()
        assert "detections-test" not in content, fmt
    sarif = json.loads((workdir / opengrep_run["outputs"]["sarif"]).read_text())
    run = sarif["runs"][0]
    assert {r["ruleId"] for r in run["results"]} == {"taint-cmd", "my.dotted.rule"}
    uris = {
        location["physicalLocation"]["artifactLocation"]["uri"]
        for result in run["results"]
        for location in result["locations"]
    }
    assert uris == {"src/app.py"}


# --- fingerprints ------------------------------------------------------------------


def _record(rule_id: str, line: int, col_start: int, col_end: int, snippet: str = ""):
    from app.analysis.detections import DetectionRecord

    return DetectionRecord(
        tool="opengrep",
        rule_id=rule_id,
        message="",
        severity="low",
        file_path="app.py",
        line_start=line,
        line_end=line,
        column_start=col_start,
        column_end=col_end,
        snippet=snippet,
    )


def _fingerprints(tmp_path: Path, source: str, records: list) -> list[str]:
    from app.analysis.detections import assign_fingerprints

    (tmp_path / "app.py").write_text(source)
    assign_fingerprints(records, str(tmp_path))
    return [r.fingerprint for r in records]


def test_fingerprint_follows_moved_code(tmp_path) -> None:
    """Lines added above, re-indentation: same fingerprint. Columns are 1-based bytes."""
    before = _fingerprints(tmp_path, "x = 'é'; eval(a)\n", [_record("r", 1, 13, 20)])
    after = _fingerprints(
        tmp_path, "import os\n\nif True:\n    x = 'é'; eval(a)\n", [_record("r", 4, 17, 24)]
    )
    assert before == after


def test_fingerprint_changes_with_code_rule_and_file(tmp_path) -> None:
    base = _fingerprints(tmp_path, "eval(a)\n", [_record("r", 1, 1, 8)])
    assert _fingerprints(tmp_path, "eval(b)\n", [_record("r", 1, 1, 8)]) != base
    assert _fingerprints(tmp_path, "eval(a)\n", [_record("other", 1, 1, 8)]) != base
    record = _record("r", 1, 1, 8)
    record.file_path = "lib.py"
    (tmp_path / "lib.py").write_text("eval(a)\n")
    assert _fingerprints(tmp_path, "", [record]) != base


def test_fingerprint_of_swapped_and_identical_matches(tmp_path) -> None:
    """Different matches keep their own fingerprint when they swap places; identical ones
    are told apart by their rank."""
    first = _fingerprints(
        tmp_path, "eval(a)\neval(b)\n", [_record("r", 1, 1, 8), _record("r", 2, 1, 8)]
    )
    swapped = _fingerprints(
        tmp_path, "eval(b)\neval(a)\n", [_record("r", 1, 1, 8), _record("r", 2, 1, 8)]
    )
    assert swapped == first[::-1]
    same = _fingerprints(
        tmp_path, "eval(a)\neval(a)\n", [_record("r", 2, 1, 8), _record("r", 1, 1, 8)]
    )
    assert len(set(same)) == 2 and same[1] == first[0]  # rank 0 = first in the file


def test_fingerprint_without_the_file_uses_the_snippet(tmp_path) -> None:
    from app.analysis.detections import assign_fingerprints

    records = [_record("r", 1, 1, 8, snippet="eval(a)")]
    assign_fingerprints(records, str(tmp_path / "missing"))
    assert (
        records[0].fingerprint == _fingerprints(tmp_path, "eval(a)\n", [_record("r", 1, 1, 8)])[0]
    )

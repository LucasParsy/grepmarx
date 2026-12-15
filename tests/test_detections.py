"""SAST results conversion: a real opengrep run (taint rule, dotted rule id) converted into
Detection records, stored as occurences, and its SARIF / text reports cleaned.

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


def test_occurence_keeps_the_dataflow(detections) -> None:
    from app.analysis.util import load_occurence, load_vulnerability

    taint = detections["taint-cmd"]
    vulnerability = load_vulnerability(taint)
    assert vulnerability.title == "taint-cmd"
    assert vulnerability.cwe == "CWE-78: OS Command Injection"
    occurence = load_occurence(taint)
    assert occurence.file_path == "src/app.py"
    assert [d.content for d in occurence.dataflow] == [s.content for s in taint.dataflow]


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

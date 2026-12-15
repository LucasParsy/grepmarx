"""Tool-independent records of SAST results.

Each scanner's output is converted into `Detection` objects (one per reported location):
the code that stores results, and later fingerprints them, only reads these records. One
converter per output format: `opengrep_json_to_detections()` for opengrep's JSON (which
carries the full rule metadata, unlike its SARIF output).
"""

import os
from dataclasses import dataclass, field

from app.rules.util import generate_severity


@dataclass
class DataflowStep:
    """One step of a taint trace: the source, an intermediate variable or the sink."""

    kind: str  # "source", "through" or "sink"
    content: str
    line_start: int
    line_end: int
    column_start: int
    column_end: int


@dataclass
class Detection:
    """One location reported by a SAST tool for one rule.
    """

    tool: str
    rule_id: str  # as written in the rule, without the rules folder prefix
    message: str
    severity: str
    file_path: str  # relative to the scanned sources' root
    line_start: int
    line_end: int
    column_start: int
    column_end: int
    snippet: str  # source lines holding the match
    impact: str | None = None
    likelihood: str | None = None
    confidence: str | None = None
    cwe: list[str] = field(default_factory=list)
    owasp: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    dataflow: list[DataflowStep] = field(default_factory=list)


def dotted_folder(path: str) -> str:
    """Prefix opengrep puts before the id of the rules found in `path`: the folder,
    relative to the working directory, with dots as separators ("a/b/" -> "a.b.")."""
    return os.path.normpath(path).strip(os.sep).replace(os.sep, ".") + "."


def _as_list(value) -> list[str]:
    """Metadata fields hold a single value or a list of them."""
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _dataflow_steps(trace: list[dict]) -> list[DataflowStep]:
    """Flatten opengrep's dataflow trace (list of steps, each with optional children)."""
    steps = []
    for node in trace:
        location = node["location"]
        steps.append(
            DataflowStep(
                kind=node.get("kind", ""),
                content=node.get("content", ""),
                line_start=location["start"]["line"],
                line_end=location["end"]["line"],
                column_start=location["start"]["col"],
                column_end=location["end"]["col"],
            )
        )
        steps += _dataflow_steps(node.get("children") or [])
    return steps


def opengrep_json_to_detections(
    report: dict, rules_path: str, sources_path: str
) -> list[Detection]:
    """Convert opengrep's JSON report into detections.

    Args:
        report: parsed JSON output of `opengrep scan --json --dataflow-traces`
        rules_path: the `--config` folder, relative to the working directory like
            opengrep's run: its dotted form prefixes every rule id
        sources_path: root of the scanned sources; reported paths become relative to it
    """
    rules_prefix = dotted_folder(rules_path)
    detections = []
    for result in report.get("results") or []:
        extra = result.get("extra", {})
        metadata = extra.get("metadata") or {}
        detection = Detection(
            tool="opengrep",
            rule_id=result["check_id"].removeprefix(rules_prefix),
            message=extra.get("message", ""),
            severity=extra.get("severity", ""),
            file_path=os.path.relpath(result["path"], sources_path),
            line_start=result["start"]["line"],
            line_end=result["end"]["line"],
            column_start=result["start"]["col"],
            column_end=result["end"]["col"],
            snippet=extra.get("lines", ""),
            impact=metadata.get("impact"),
            likelihood=metadata.get("likelihood"),
            confidence=metadata.get("confidence"),
            cwe=_as_list(metadata.get("cwe")),
            owasp=_as_list(metadata.get("owasp")),
            references=_as_list(metadata.get("references")),
            dataflow=_dataflow_steps(extra.get("dataflow_trace") or []),
        )
        generate_severity(detection)
        detections.append(detection)
    return detections


def clean_report_paths(report_file: str, rules_path: str, sources_path: str) -> None:
    """Rewrite an opengrep SARIF or text report in place: rule ids without the rules folder
    prefix, file paths relative to the scanned sources' root (the SARIF `%SRCROOT%`)."""
    replacements = {
        dotted_folder(rules_path): "",
        os.path.normpath(sources_path) + os.sep: "",
    }
    with open(report_file, encoding="utf-8") as f:
        content = f.read()
    for old, new in replacements.items():
        content = content.replace(old, new)
    with open(report_file, "w", encoding="utf-8") as f:
        f.write(content)

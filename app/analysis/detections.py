"""Tool-independent records of SAST results.

Each scanner's output is converted into `DetectionRecord` objects (one per reported
location): the code that fingerprints and stores results only reads these records. One
converter per output format: `opengrep_json_to_detections()` for opengrep's JSON (which
carries the full rule metadata, unlike its SARIF output).
"""

import os
from collections import defaultdict
from dataclasses import dataclass, field
from hashlib import sha256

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
class DetectionRecord:
    """One location reported by a SAST tool for one rule."""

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
    fingerprint: str = ""  # set by assign_fingerprints()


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
) -> list[DetectionRecord]:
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
        detection = DetectionRecord(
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


def matched_code(
    source: bytes, line_start: int, col_start: int, line_end: int, col_end: int
) -> str:
    """Code between two positions of a file, as opengrep reports them: 1-based lines and
    1-based columns counted in bytes. Positions outside the file give what remains in it."""
    lines = source.split(b"\n")
    if line_start < 1 or line_start > len(lines):
        return ""
    if line_start == line_end:
        code = lines[line_start - 1][col_start - 1 : col_end - 1]
    else:
        code = b"\n".join(
            [lines[line_start - 1][col_start - 1 :]]
            + lines[line_start : line_end - 1]
            + [lines[line_end - 1][: col_end - 1] if line_end <= len(lines) else b""]
        )
    return code.decode("utf-8", errors="replace")


def normalize_code(code: str) -> str:
    """replace all withespace/indentation to one space."""
    return " ".join(code.split())


def fingerprint(tool: str, rule_id: str, file_path: str, code: str, index: int) -> str:
    """Stable identity of a finding across scans: it doesn't depend on line numbers, so it
    survives code added or moved around it, but changes with the matched code itself.

    Args:
        code: normalized matched code
        index: rank of the match among the file's matches of the same rule with the same
            code (identical matches can't be told apart otherwise)
    """
    key = "\x1f".join((tool, rule_id, file_path, code, str(index)))
    return sha256(key.encode()).hexdigest()


def assign_fingerprints(records: list[DetectionRecord], sources_path: str) -> None:
    """Set the fingerprint of each record, reading the matched code in the scanned sources
    (the record's snippet when the file can't be read). Records of one file must all be in
    `records`: identical matches are numbered in the order of their positions."""
    sources: dict[str, bytes | None] = {}
    groups: dict[tuple, list[DetectionRecord]] = defaultdict(list)
    for record in records:
        if record.file_path not in sources:
            try:
                with open(os.path.join(sources_path, record.file_path), "rb") as f:
                    sources[record.file_path] = f.read()
            except OSError:
                sources[record.file_path] = None
        source = sources[record.file_path]
        code = (
            matched_code(
                source, record.line_start, record.column_start, record.line_end, record.column_end
            )
            if source is not None
            else record.snippet
        )
        key = (record.tool, record.rule_id, record.file_path, normalize_code(code))
        groups[key].append(record)
    for key, group in groups.items():
        group.sort(key=lambda r: (r.line_start, r.column_start))
        for index, record in enumerate(group):
            record.fingerprint = fingerprint(*key, index)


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

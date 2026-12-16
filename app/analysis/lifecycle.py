"""Finding lifecycle: when each finding of a project was first detected, last detected,
fixed and reopened, and how many findings each analysis brought or fixed.

Everything is recomputed for the whole project from its analyses (in id order, which is
the scan order), so a deleted analysis leaves no stale state. A finding is fixed by an
analysis that covers it without detecting it. An analysis covers a finding when it
finished, ran SAST on every file (no opengrep timeout) with the finding's rule, and didn't
ignore the finding's file: a scan with fewer rules, without SAST or with a wider ignore
list says nothing about the findings it didn't look for.
"""

from app.analysis.models import Analysis, Finding
from app.constants import (
    FINDING_FIXED,
    FINDING_NEW,
    FINDING_OPEN,
    FINDING_REOPENED,
    STATUS_ANALYZING,
    STATUS_FINISHED,
)
from app.projects.models import Project


def parse_ignore_list(ignore_string: str | None) -> set[str]:
    """Patterns of the scan form's ignore list (comma or newline separated)."""
    if not ignore_string:
        return set()
    return {p.strip() for line in ignore_string.splitlines() for p in line.split(",") if p.strip()}


def is_ignored(file_path: str, ignore: set[str]) -> bool:
    """Whether a path relative to the sources matches an ignore list pattern (a substring
    of the path with a leading slash, eg. "/test/", ".min.js")."""
    path = "/" + file_path.lstrip("/")
    return any(pattern in path for pattern in ignore)


def covers(analysis: Analysis, finding: Finding, rules: set[str], ignore: set[str]) -> bool:
    return (
        analysis.status == STATUS_FINISHED
        and analysis.sast_rule_ids is not None
        and not analysis.sast_incomplete
        and finding.rule_id in rules
        and not is_ignored(finding.file_path, ignore)
    )


def update_lifecycle(project: Project) -> None:
    """Recompute the lifecycle of the project's findings and the new / fixed counts of its
    analyses. Running analyses (incomplete results) and analyses without SAST are skipped,
    so the first analysis is the project's first SAST run: the findings it detects are its
    starting point, "open" rather than "new" (they still count in its new findings count)."""
    analyses = sorted(
        (
            a
            for s in project.snapshots
            for a in s.analyses
            if a.status != STATUS_ANALYZING and a.sast_rule_ids is not None
        ),
        key=lambda a: a.id,
    )
    detected = {
        a.id: {d.finding for v in a.vulnerabilities for d in v.detections} for a in analyses
    }
    rules = {a.id: set(a.sast_rule_ids or ()) for a in analyses}
    ignore = {a.id: parse_ignore_list(a.ignore_filenames) for a in analyses}
    new_counts = dict.fromkeys(detected, 0)
    fixed_counts = dict.fromkeys(detected, 0)
    for finding in project.findings:
        state = None
        first_seen = last_seen = fixed_in = None
        for analysis in analyses:
            if finding in detected[analysis.id]:
                if state is None:
                    first_seen = analysis.id
                    state = FINDING_NEW if analysis is not analyses[0] else FINDING_OPEN
                    new_counts[analysis.id] += 1
                elif state == FINDING_FIXED:
                    state, fixed_in = FINDING_REOPENED, None
                else:
                    state = FINDING_OPEN
                last_seen = analysis.id
            elif state not in (None, FINDING_FIXED) and covers(
                analysis, finding, rules[analysis.id], ignore[analysis.id]
            ):
                state, fixed_in = FINDING_FIXED, analysis.id
                fixed_counts[analysis.id] += 1
        finding.state = state or FINDING_NEW
        finding.first_seen_analysis_id = first_seen
        finding.last_seen_analysis_id = last_seen
        finding.fixed_in_analysis_id = fixed_in
    for analysis in analyses:
        analysis.new_findings_count = new_counts[analysis.id]
        # Only an analysis covering findings can tell they are fixed
        analysis.fixed_findings_count = (
            fixed_counts[analysis.id]
            if analysis.status == STATUS_FINISHED and analysis.sast_rule_ids is not None
            else None
        )

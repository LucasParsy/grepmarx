"""Filtering, grouping and paging of an analysis' results (app.analysis.findings_query), on
a small project written to the database (removed afterwards), plus the bulk status change
of app.analysis.triage.

Rows of the main analysis (rule, severity, file, snippet, status, state):

    sqli  critical  a.php       "query($x)"   to review   new
    sqli  critical  b.php       (none)        to review   open
    xss   high      a.js        "write(x)"    to review   new
    xss   high      b.js        "write(y)"    confirmed   open
    xss   high      test/c.js   "Write(z)"    false pos.  open
    eval  low       app.py      "eval(x)"     to review   open   (agent-triaged)

A second analysis (other project) detects "eval" in "other.py": it must never show up.
"""

from __future__ import annotations

import pytest
from sample_data import ADMIN_USERNAME

ROWS = [
    ("sqli", "critical", "a.php", "query($x)", 0, "new", False),
    ("sqli", "critical", "b.php", None, 0, "open", False),
    ("xss", "high", "a.js", "write(x)", 0, "new", False),
    ("xss", "high", "b.js", "write(y)", 1, "open", False),
    ("xss", "high", "test/c.js", "Write(z)", 2, "open", False),
    ("eval", "low", "app.py", "eval(x)", 0, "open", True),
]


def _project(name: str, creator, rows) -> int:
    from app import db
    from app.analysis.models import Analysis, Detection, Finding, Vulnerability
    from app.projects.models import Project, Snapshot

    project = Project(name=name, creator=creator)
    analysis = Analysis(snapshot=Snapshot(project=project))
    vulnerabilities = {}
    for rule, severity, path, snippet, status, state, agent in rows:
        if rule not in vulnerabilities:
            vulnerabilities[rule] = Vulnerability(analysis=analysis, title=rule, severity=severity)
        finding = Finding(
            fingerprint=f"{rule}:{path}",
            tool="opengrep",
            rule_id=rule,
            file_path=path,
            status=status,
            state=state,
            agent_triaged=agent,
        )
        project.findings.append(finding)
        Detection(
            vulnerability=vulnerabilities[rule],
            finding=finding,
            line_start=1,
            line_end=1,
            column_start=1,
            column_end=2,
            snippet=snippet,
        )
    db.session.add(project)
    db.session.commit()
    return analysis.id


@pytest.fixture(scope="module")
def analysis_id(app, admin):
    from app import db
    from app.base.models import User
    from app.projects.models import Project
    from app.projects.util import remove_project

    with app.app_context():
        creator = User.query.filter_by(username=ADMIN_USERNAME).one()
        main = _project("query-main", creator, ROWS)
        _project("query-other", creator, [("eval", "low", "other.py", "eval(o)", 0, "new", False)])
    yield main
    with app.app_context():
        for project in Project.query.filter(Project.name.in_(["query-main", "query-other"])):
            remove_project(project)
        db.session.commit()


@pytest.fixture
def q(app, analysis_id):
    """The query module, inside an application context, with the main analysis' id."""
    from app.analysis import findings_query

    with app.app_context():
        yield findings_query, analysis_id


def _files(q, filters=None, within=None) -> list[str]:
    module, analysis_id = q
    _, detections = module.rows(analysis_id, filters, within)
    return [d.finding.file_path for d in detections]


def test_rows_order_and_paging(q) -> None:
    module, analysis_id = q
    # Most severe first, then rule, file
    assert _files(q) == ["a.php", "b.php", "a.js", "b.js", "test/c.js", "app.py"]
    total, page = module.rows(analysis_id, offset=2, limit=2)
    assert total == 6 and [d.finding.file_path for d in page] == ["a.js", "b.js"]
    for offset, limit in ((-1, 10), (0, 0), (0, module.MAX_PAGE_SIZE + 1)):
        with pytest.raises(module.QueryError):
            module.rows(analysis_id, offset=offset, limit=limit)


@pytest.mark.parametrize(
    ("filters", "files"),
    [
        ({"severity": {"in": ["critical", "low"]}}, ["a.php", "b.php", "app.py"]),
        ({"status": {"in": [1, 2]}}, ["b.js", "test/c.js"]),
        ({"state": {"in": ["new"]}}, ["a.php", "a.js"]),
        ({"agent_triaged": {"in": [True]}}, ["app.py"]),
        ({"vulnerability": {"in": ["eval", "sqli"]}}, ["a.php", "b.php", "app.py"]),
        # contains / not_contains: case-insensitive, LIKE wildcards are literal
        ({"snippet": {"contains": "WRITE"}}, ["a.js", "b.js", "test/c.js"]),
        ({"file": {"contains": "_"}}, []),
        ({"file": {"not_contains": "test/"}}, ["a.php", "b.php", "a.js", "b.js", "app.py"]),
        # a missing snippet matches the negative operators only
        ({"snippet": {"not_contains": "("}}, ["b.php"]),
        # regex: case-sensitive, (?i) for insensitive
        ({"snippet": {"regex": r"^write\([xy]\)$"}}, ["a.js", "b.js"]),
        ({"snippet": {"regex": r"(?i)^write"}}, ["a.js", "b.js", "test/c.js"]),
        ({"file": {"not_regex": r"\.js$"}}, ["a.php", "b.php", "app.py"]),
        # several fields and operators: AND
        (
            {"severity": {"in": ["high"]}, "file": {"contains": "b", "not_contains": "test"}},
            ["b.js"],
        ),
    ],
)
def test_filters(q, filters, files) -> None:
    assert _files(q, filters) == files


@pytest.mark.parametrize(
    "filters",
    [
        {"nope": {"in": ["x"]}},  # unknown field
        {"severity": {"contains": "high"}},  # text operator on an enum
        {"severity": {"in": ["urgent"]}},  # unknown enum value
        {"status": {"in": [True]}},  # a bool isn't a status id
        {"status": {"in": []}},
        {"file": {"contains": ""}},
        {"file": {"regex": "("}},  # invalid regex
        {"file": "a.js"},
        ["file"],
    ],
)
def test_invalid_filters(q, filters) -> None:
    module, analysis_id = q
    with pytest.raises(module.QueryError):
        module.rows(analysis_id, filters)


def test_group_counts(q) -> None:
    module, analysis_id = q
    # Main groups: enum fields in their display order, text fields alphabetically
    assert module.group_counts(analysis_id, ["severity"]) == [
        {"values": {"severity": "critical"}, "count": 2},
        {"values": {"severity": "high"}, "count": 3},
        {"values": {"severity": "low"}, "count": 1},
    ]
    # Subgroups (2 fields) of one main group, with a filter
    assert module.group_counts(
        analysis_id,
        ["status", "file"],
        filters={"file": {"not_contains": "a."}},
        within={"vulnerability": "xss"},
    ) == [
        {"values": {"status": 1, "file": "b.js"}, "count": 1},
        {"values": {"status": 2, "file": "test/c.js"}, "count": 1},
    ]
    # The rows of a subgroup
    assert _files(q, within={"vulnerability": "sqli", "state": "open"}) == ["b.php"]
    for by in ([], ["snippet"], ["file", "file"], ["file", "status", "state", "severity"]):
        with pytest.raises(module.QueryError):
            module.group_counts(analysis_id, by)
    with pytest.raises(module.QueryError):
        module.group_counts(analysis_id, ["file"], within={"severity": "urgent"})


def test_bulk_status_on_a_selection(q) -> None:
    """A selection (filters + group) resolves to findings on the server; the bulk change
    records one event per changed finding, all with the same batch id."""
    from app import db
    from app.base.models import User
    from app.constants import FALSE_POSITIVE

    module, analysis_id = q
    findings = module.select_findings(
        analysis_id, {"file": {"not_contains": "b."}}, within={"vulnerability": "xss"}
    )
    assert [f.file_path for f in findings] == ["a.js", "test/c.js"]
    from app.analysis.triage import set_status_bulk

    user = User.query.filter_by(username=ADMIN_USERNAME).one()
    batch_id, events = set_status_bulk(findings, FALSE_POSITIVE["id"], user, reason="tests")
    db.session.commit()
    # test/c.js already was a false positive: no event
    assert [(e.finding.file_path, e.batch_id) for e in events] == [("a.js", batch_id)]
    assert _files(q, {"status": {"in": [FALSE_POSITIVE["id"]]}}) == ["a.js", "test/c.js"]

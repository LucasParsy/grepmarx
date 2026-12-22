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
        # global search: any text field (rule, file, snippet)
        ({"any": {"contains": "EVAL"}}, ["app.py"]),
        ({"any": {"contains": "b."}}, ["b.php", "b.js"]),
        ({"any": {"contains": "(x)"}, "severity": {"in": ["high"]}}, ["a.js"]),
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
        {"any": {"regex": "x"}},
        {"any": {"contains": ""}},
        {"any": "x"},
        ["file"],
    ],
)
def test_invalid_filters(q, filters) -> None:
    module, analysis_id = q
    with pytest.raises(module.QueryError):
        module.rows(analysis_id, filters)


def test_rule_id_separators(q) -> None:
    """Rule ids are shown with spaces: "-", "_" and spaces are equivalent when searching them."""
    from app import db
    from app.analysis.models import Vulnerability

    _, analysis_id = q
    rule = Vulnerability.query.filter_by(analysis_id=analysis_id, title="eval").one()
    rule.title = "code-eval_call"
    db.session.flush()
    for text in ("code eval call", "Code-Eval", "eval_call"):
        for field in ("vulnerability", "any"):
            assert _files(q, {field: {"contains": text}}) == ["app.py"], (field, text)
    assert "app.py" not in _files(q, {"vulnerability": {"not_contains": "eval call"}})
    db.session.rollback()


@pytest.mark.parametrize(
    ("field", "descending", "files"),
    [
        ("severity", True, ["app.py", "a.js", "b.js", "test/c.js", "a.php", "b.php"]),
        ("vulnerability", False, ["app.py", "a.php", "b.php", "a.js", "b.js", "test/c.js"]),
        # Folder ("" at the root), then the default order
        ("folder", True, ["test/c.js", "a.php", "b.php", "a.js", "b.js", "app.py"]),
        ("file_name", False, ["a.js", "a.php", "app.py", "b.js", "b.php", "test/c.js"]),
        ("status", True, ["test/c.js", "b.js", "a.php", "b.php", "a.js", "app.py"]),
        ("line", False, ["a.php", "b.php", "a.js", "b.js", "test/c.js", "app.py"]),
    ],
)
def test_rows_sort(q, field, descending, files) -> None:
    module, analysis_id = q
    _, rows = module.rows(analysis_id, sort={"field": field, "descending": descending})
    assert [d.finding.file_path for d in rows] == files


def test_rows_sort_missing_values_and_errors(q) -> None:
    module, analysis_id = q
    for descending in (False, True):
        _, rows = module.rows(analysis_id, sort={"field": "snippet", "descending": descending})
        assert rows[-1].snippet is None
    for sort in ("file", {}, {"field": "id"}, {"field": []}, {"field": "file", "descending": 1}):
        with pytest.raises(module.QueryError):
            module.rows(analysis_id, sort=sort)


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


def test_fields_info(q) -> None:
    """Field descriptions for the clients: every field, enum values in display order, the
    snippet not groupable, and values JSON can carry."""
    import json

    module, _ = q
    info = {field["name"]: field for field in module.fields_info()}
    assert list(info) == list(module.FIELDS)
    assert info["severity"] == {
        "name": "severity",
        "label": "Severity",
        "kind": "enum",
        "groupable": True,
        "values": ["critical", "high", "medium", "low", "info"],
    }
    assert info["status"]["values"] == [0, 1, 2]
    assert not info["snippet"]["groupable"] and info["file"]["values"] == []
    assert json.loads(json.dumps(module.fields_info())) == module.fields_info()


def test_bulk_status_on_a_selection(q) -> None:
    """A selection (filters + group) resolves to findings on the server; the bulk change
    records one event per changed finding, all with the same batch id."""
    from app import db
    from app.analysis.triage import set_status
    from app.base.models import User
    from app.constants import FALSE_POSITIVE, TO_REVIEW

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
    # Back to the module's data, for the other tests
    set_status(findings[0], TO_REVIEW["id"], user)
    db.session.commit()


# --- JSON endpoints of the workbench -----------------------------------------


def _detection_ids(db_context, analysis_id: int) -> dict[str, int]:
    """Detection ids of an analysis, by file."""
    from app.analysis.models import Detection, Vulnerability

    with db_context():
        detections = Detection.query.join(Detection.vulnerability).filter(
            Vulnerability.analysis_id == analysis_id
        )
        return {d.finding.file_path: d.id for d in detections}


def test_results_groups_and_rows(app, client, analysis_id) -> None:
    url = f"/analysis/{analysis_id}/results"
    response = client.post(
        f"{url}/groups",
        json={"by": ["status", "file"], "within": {"vulnerability": "xss"}},
    )
    assert response.status_code == 200
    assert response.json["groups"] == [
        {"values": {"status": 0, "file": "a.js"}, "count": 1},
        {"values": {"status": 1, "file": "b.js"}, "count": 1},
        {"values": {"status": 2, "file": "test/c.js"}, "count": 1},
    ]
    response = client.post(
        f"{url}/rows", json={"filters": {"severity": {"in": ["critical"]}}, "limit": 1}
    )
    assert response.status_code == 200 and response.json["total"] == 2
    [row] = response.json["rows"]
    assert {k: v for k, v in row.items() if k not in ("id", "finding_id")} == {
        "vulnerability": "sqli",
        "severity": "critical",
        "file": "a.php",
        "line_start": 1,
        "line_end": 1,
        "snippet": "query($x)",
        "status": 0,
        "state": "new",
        "agent_triaged": False,
    }
    response = client.post(
        f"{url}/rows", json={"sort": {"field": "file", "descending": True}, "limit": 1}
    )
    assert response.json["rows"][0]["file"] == "test/c.js"
    # A named group is valid in Python (and SQLite, which uses it), not in PostgreSQL
    response = client.post(f"{url}/rows", json={"filters": {"file": {"regex": "(?P<x>a)"}}})
    if app.config["SQLALCHEMY_DATABASE_URI"].startswith("postgresql"):
        assert response.status_code == 400 and "regular expression" in response.json["error"]
    else:
        assert response.status_code == 200
    # Errors: JSON with a message
    for endpoint, body in [
        ("groups", {"by": "file"}),
        ("groups", {"by": ["snippet"]}),
        ("rows", {"filters": {"file": {"regex": "("}}}),
        ("rows", {"limit": "10"}),
        ("rows", {"sort": {"field": "nope"}}),
        ("rows", {"offset": 2**70}),
        ("groups", {"by": [["severity"]]}),
        ("rows", ["not", "an", "object"]),
    ]:
        response = client.post(f"{url}/{endpoint}", json=body)
        assert response.status_code == 400 and response.json["error"], (endpoint, body)
    assert client.post(f"{url}/rows", data="x").status_code == 400  # not JSON
    assert client.get(f"{url}/rows").status_code == 405
    assert client.post("/analysis/999999/results/rows", json={}).status_code == 404


def test_results_bulk_status_and_comment(client, analysis_id, db_context) -> None:
    from app.analysis.models import Finding, FindingComment, TriageEvent
    from app.constants import CONFIRMED, TO_REVIEW

    ids = _detection_ids(db_context, analysis_id)
    url = f"/analysis/{analysis_id}/results"
    selected = [ids["a.php"], ids["b.php"]]
    response = client.post(
        f"{url}/status", json={"ids": selected, "status": CONFIRMED["id"], "reason": "sqli"}
    )
    assert response.status_code == 200 and response.json["changed"] == 2
    batch_id = response.json["batch_id"]
    response = client.post(f"{url}/comment", json={"ids": selected, "text": "same sink"})
    assert response.status_code == 200 and response.json["commented"] == 2
    with db_context():
        findings = Finding.query.filter(Finding.file_path.in_(["a.php", "b.php"])).all()
        assert {f.status for f in findings} == {CONFIRMED["id"]}
        events = TriageEvent.query.filter_by(batch_id=batch_id).all()
        assert sorted(e.finding.file_path for e in events) == ["a.php", "b.php"]
        assert {e.reason for e in events} == {"sqli"}
        assert FindingComment.query.filter_by(text="same sink").count() == 2
    # Back to "to review", for the other tests
    client.post(f"{url}/status", json={"ids": selected, "status": TO_REVIEW["id"]})
    # Invalid requests change nothing
    with db_context():
        from app.analysis.models import Detection

        other = Detection.query.join(Detection.finding).filter_by(file_path="other.py").one().id
    for endpoint, body in [
        ("status", {"ids": [other], "status": 1}),  # a detection of another analysis
        ("status", {"ids": [ids["a.js"]], "status": 7}),
        ("status", {"ids": [ids["a.js"]], "status": True}),
        ("status", {"ids": [ids["a.js"]], "status": [1]}),
        ("status", {"ids": [2**70], "status": 1}),
        ("status", {"ids": [], "status": 1}),
        ("status", {"ids": ["1"], "status": 1}),
        ("comment", {"ids": [ids["a.js"]], "text": "  "}),
        ("comment", {"ids": [ids["a.js"]], "text": "x" * 5001}),
    ]:
        response = client.post(f"{url}/{endpoint}", json=body)
        assert response.status_code == 400 and response.json["error"], (endpoint, body)
    with db_context():
        assert Finding.query.filter_by(file_path="other.py").one().status == TO_REVIEW["id"]
        assert Finding.query.filter_by(file_path="a.js").one().status == TO_REVIEW["id"]


def test_results_access_and_csrf(
    app, client, anonymous_client, login, analysis_id, db_context, monkeypatch
) -> None:
    """A user outside the project's teams gets 403; with CSRF protection on, the triage
    endpoints need the token in an X-CSRFToken header (the reads don't)."""
    import re

    from app import db
    from app.base.models import User

    with db_context():
        db.session.add(User(username="outsider", email="o@example.com", password="Outs1der-pw!"))
        db.session.commit()
    try:
        assert login(anonymous_client, "outsider", "Outs1der-pw!").status_code == 302
        url = f"/analysis/{analysis_id}/results"
        for endpoint in ("groups", "rows", "status", "comment"):
            assert anonymous_client.post(f"{url}/{endpoint}", json={}).status_code == 403
    finally:
        with db_context():
            db.session.delete(User.query.filter_by(username="outsider").one())
            db.session.commit()

    ids = _detection_ids(db_context, analysis_id)
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
    body = {"ids": [ids["a.js"]], "text": "csrf check"}
    response = client.post(f"{url}/comment", json=body)
    assert response.status_code == 400 and "CSRF" in response.json["error"]
    assert client.post(f"{url}/rows", json={}).status_code == 200
    page = client.get(f"/analysis/workbench/{analysis_id}").get_data(as_text=True)
    token = re.search(r'name="csrf_token" type="hidden" value="([^"]+)"', page).group(1)
    response = client.post(f"{url}/comment", json=body, headers={"X-CSRFToken": token})
    assert response.status_code == 200

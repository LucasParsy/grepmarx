"""Projects and scans: upload, SAST + AppInspector scan, results, exports, removal.

The scan runs once for the session (``scanned_project`` fixture), with the real
opengrep and ApplicationInspector binaries; these tests are skipped when they can't run.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import zipfile
from pathlib import Path

import pytest
from openpyxl import load_workbook
from sample_data import SAMPLE_PROJECT_FILES, SAMPLE_RULE_ID, SCAN_IGNORE_LIST


@pytest.fixture
def vulnerability(scanned_project, db_context) -> dict:
    """The single vulnerability (sample rule) found by the scan, as plain values."""
    from app.analysis.models import Vulnerability

    with db_context():
        vulnerabilities = Vulnerability.query.filter_by(
            analysis_id=scanned_project["analysis_id"]
        ).all()
        assert len(vulnerabilities) == 1
        vuln = vulnerabilities[0]
        return {
            "id": vuln.id,
            "title": vuln.title,
            "cwe": vuln.cwe,
            "detections": [
                {
                    "id": d.id,
                    "finding_id": d.finding_id,
                    "file_path": d.file_path,
                    "line_start": d.line_start,
                    "snippet": d.snippet,
                }
                for d in vuln.detections
            ],
        }


# --- project creation -------------------------------------------------------


def test_project_upload_extracts_sources(create_project, workdir, db_context) -> None:
    from app import db
    from app.projects.models import Project

    project_id = create_project("upload-check")
    with db_context():
        project = db.session.get(Project, project_id)
        assert project.creator.username == "admin"
        [snapshot] = project.snapshots
        assert snapshot.archive_sha256sum and snapshot.creator.username == "admin"
        assert snapshot.lines_count.total_file_count > 0
        assert snapshot.analyses == []
        snapshot_path = Path(snapshot.path)
    assert snapshot_path == Path("data/projects", str(project_id), "snapshots", str(snapshot.id))
    assert (workdir / snapshot_path / snapshot.archive_filename).is_file()
    extract = workdir / snapshot_path / "extract"
    assert sorted(str(p.relative_to(extract)) for p in extract.rglob("*") if p.is_file()) == sorted(
        SAMPLE_PROJECT_FILES
    )


def test_unscanned_project_pages(client, create_project) -> None:
    """Pages of a project that was never scanned (no analysis yet)."""
    project_id = create_project("unscanned")
    assert client.get(f"/projects/{project_id}").status_code == 200
    assert client.get(f"/projects/{project_id}/status").get_data(as_text=True) == "0"
    assert "unscanned" in client.get("/projects").get_data(as_text=True)
    assert client.get(f"/projects/{project_id}/download_sources").status_code == 200


def test_project_upload_without_archive_is_rejected(client) -> None:
    response = client.post("/projects/create", data={"name": "", "team": "Global"})
    assert response.status_code == 403
    errors = json.loads(response.get_data(as_text=True))
    assert "name" in errors and "source_archive" in errors


def test_scan_without_rule_pack_is_rejected(client, create_project, db_context) -> None:
    from app import db
    from app.projects.models import Project

    project_id = create_project("no-rule-pack")
    response = client.post(
        "/analysis/scans/launch",
        data={"project_id": str(project_id), "scans": ["SAST"], "rule_packs": []},
    )
    assert response.status_code == 200  # scan form shown again
    with db_context():
        assert db.session.get(Project, project_id).latest_snapshot.analyses == []


def test_scan_refused_while_analyzing(client, rule_pack_id, create_project, db_context) -> None:
    """A second launch (double click, another user) while a scan runs creates nothing."""
    from app import db
    from app.analysis.models import Analysis
    from app.constants import STATUS_ANALYZING
    from app.projects.models import Project

    project_id = create_project("double-launch")
    with db_context():
        snapshot = db.session.get(Project, project_id).latest_snapshot
        db.session.add(Analysis(snapshot=snapshot, status=STATUS_ANALYZING))
        db.session.commit()
    response = client.post(
        "/analysis/scans/launch",
        data={"project_id": str(project_id), "scans": ["SAST"], "rule_packs": [str(rule_pack_id)]},
    )
    assert response.status_code == 302
    with db_context():
        assert len(db.session.get(Project, project_id).latest_snapshot.analyses) == 1


def test_missing_rule_file_fails_the_scan(
    client, rule_pack_id, create_project, db_context, monkeypatch, tmp_path
) -> None:
    """The worker copies the rules: a missing rule file ends the analysis in error, with a hint."""
    from app import db
    from app.constants import STATUS_ERROR
    from app.projects.models import Project

    monkeypatch.setattr("app.analysis.util.RULES_PATH", str(tmp_path))  # no rule file there
    project_id = create_project("missing-rule")
    response = client.post(
        "/analysis/scans/launch",
        data={"project_id": str(project_id), "scans": ["SAST"], "rule_packs": [str(rule_pack_id)]},
    )
    assert response.status_code == 302
    with db_context():
        analysis = db.session.get(Project, project_id).latest_analysis
        assert analysis.status == STATUS_ERROR
        assert "synchronize the rules" in analysis.error_message


def test_new_scan_page(client, rule_pack_id, create_project) -> None:
    project_id = create_project("new-scan-page")
    response = client.get(f"/analysis/scans/new/{project_id}")
    assert response.status_code == 200
    assert "test pack" in response.get_data(as_text=True)


# --- scan results -----------------------------------------------------------


def test_scan_reports_written(scanned_project, workdir, db_context) -> None:
    from app import db
    from app.analysis.models import Analysis

    with db_context():
        analysis = db.session.get(Analysis, scanned_project["analysis_id"])
        reports = workdir / analysis.reports_path
        log = workdir / analysis.log_path
    assert log.is_file()
    # merged_sast_report.sarif is only created when the SARIF export is downloaded
    assert {
        "inspector_report.json",
        "sast_report_0.json",
        "sast_report_0.sarif",
        "sast_report_0.txt",
    } <= set(os.listdir(reports))


def test_scan_finds_eval_and_honors_ignore_list(vulnerability) -> None:
    assert vulnerability["title"] == SAMPLE_RULE_ID
    assert vulnerability["cwe"].startswith("CWE-95")
    # test/skip.py also calls eval(), but /test/ is in the ignore list
    assert [d["file_path"] for d in vulnerability["detections"]] == ["src/app.py"]
    detection = vulnerability["detections"][0]
    assert detection["line_start"] == 4
    assert "eval(x)" in detection["snippet"]


def test_appinspector_results_loaded(scanned_project, db_context) -> None:
    from app.analysis.models import AppInspector

    with db_context():
        assert AppInspector.query.filter_by(analysis_id=scanned_project["analysis_id"]).count() == 1


def test_project_pages_after_scan(client, scanned_project) -> None:
    project_id = scanned_project["project_id"]
    assert client.get(f"/projects/{project_id}").status_code == 200
    assert client.get(f"/projects/{project_id}/status").get_data(as_text=True) == "1"
    assert client.get(f"/projects/{project_id}/progress").get_data(as_text=True) == "100"
    assert "scanned" in client.get("/projects").get_data(as_text=True)
    assert client.get("/dashboard").status_code == 200


def test_workbench_lists_finding(client, scanned_project) -> None:
    response = client.get(f"/analysis/workbench/{scanned_project['analysis_id']}")
    assert response.status_code == 200
    # the vulnerabilities list shows the rule id with spaces instead of dashes
    assert SAMPLE_RULE_ID.replace("-", " ") in response.get_data(as_text=True)


def test_occurence_views(client, vulnerability) -> None:
    occurence_id = vulnerability["detections"][0]["id"]
    response = client.get(f"/analysis/occurences_table/{vulnerability['id']}")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert 'title="src/"' in html and 'title="app.py"' in html
    assert "return eval(x)" in html
    response = client.get(f"/analysis/codeview/{occurence_id}")
    assert response.status_code == 200
    assert "return eval(x)" in response.get_data(as_text=True)
    assert client.get(f"/analysis/occurence_details/{occurence_id}").status_code == 200


@pytest.mark.parametrize("file_path", ["../extract_x/secret.txt", "../../../../etc/hostname"])
def test_codeview_refuses_files_outside_extract(
    client, vulnerability, scanned_project, db_context, file_path: str
) -> None:
    """A finding path pointing outside the project's extract folder is refused (403),
    including a sibling folder whose name starts with "extract"."""
    from app import db
    from app.analysis.models import Finding
    from app.projects.models import Project

    detection = vulnerability["detections"][0]
    with db_context():
        snapshot_path = db.session.get(Project, scanned_project["project_id"]).latest_snapshot.path
    sibling = Path(snapshot_path) / "extract_x"
    sibling.mkdir(exist_ok=True)
    (sibling / "secret.txt").write_text("secret\n")
    with db_context():
        db.session.get(Finding, detection["finding_id"]).file_path = file_path
        db.session.commit()
    try:
        response = client.get(f"/analysis/codeview/{detection['id']}")
        assert response.status_code == 403
        assert "secret" not in response.get_data(as_text=True)
    finally:
        with db_context():
            db.session.get(Finding, detection["finding_id"]).file_path = detection["file_path"]
            db.session.commit()


def test_save_occurence_status(client, vulnerability, db_context) -> None:
    from app import db
    from app.analysis.models import Finding
    from app.constants import CONFIRMED, TO_REVIEW

    detection = vulnerability["detections"][0]
    url = f"/analysis/occurences_table/{detection['id']}/save_status?status="
    response = client.get(url + str(CONFIRMED["id"]))
    assert response.status_code == 200
    assert response.is_json
    # The status is the finding's
    with db_context():
        assert db.session.get(Finding, detection["finding_id"]).status == CONFIRMED["id"]
    # Unknown statuses are refused
    for status in ("7", "x", ""):
        assert client.get(url + status).status_code == 400
    client.get(url + str(TO_REVIEW["id"]))


def test_appinspector_page(client, scanned_project, db_context) -> None:
    from app.analysis.models import AppInspector

    with db_context():
        inspector_id = (
            AppInspector.query.filter_by(analysis_id=scanned_project["analysis_id"]).one().id
        )
    assert client.get(f"/analysis/inspector/{inspector_id}").status_code == 200


def test_dependencies_pages(client, scanned_project) -> None:
    # SCA (depscan) is not part of this scan: the pages must work with no dependency
    analysis_id = scanned_project["analysis_id"]
    assert client.get(f"/analysis/dependencies/{analysis_id}").status_code == 200
    response = client.get(f"/analysis/{analysis_id}/dependencies/export/csv")
    assert response.status_code == 200
    assert response.content_type.startswith("text/csv")
    response = client.post(
        f"/analysis/{analysis_id}/dependencies/export/md",
        data={"analysis_id": str(analysis_id), "dependency_column": []},
    )
    assert response.status_code == 200


def test_opengrep_timeout_is_reported(
    client, rule_pack_id, create_project, workdir, db_context, monkeypatch
) -> None:
    """A timed-out opengrep run (one file per run here) drops its files' findings: the scan
    still finishes, but with a warning shown in the projects list and on the dashboard,
    and without the killed run's reports. A clean rescan clears the warning."""
    if not os.access(__import__("app.constants").constants.OPENGREP, os.X_OK):
        pytest.skip("opengrep not runnable")
    from app import db
    from app.analysis import util
    from app.analysis.models import Vulnerability
    from app.projects.models import Project

    project_id = create_project("timeout")
    launch = {
        "project_id": str(project_id),
        "rule_packs": [str(rule_pack_id)],
        "scans": ["SAST"],
        "exports": ["SARIF"],
        "ignore_filenames": SCAN_IGNORE_LIST,
    }
    real_run = subprocess.run

    def run(cmd, *args, **kwargs):
        # Opengrep run on src/app.py (the file with the finding): leave a partial report
        # behind, then time out
        if cmd[0] == util.OPENGREP and any(arg.endswith("src/app.py") for arg in cmd):
            for arg in cmd:
                if arg.startswith("--sarif-output="):
                    Path(arg.split("=", 1)[1]).write_text("{truncated")
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout"))
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(util, "OPENGREP_MAX_FILES", 1)
    monkeypatch.setattr(subprocess, "run", run)
    assert client.post("/analysis/scans/launch", data=launch).status_code == 302
    with db_context():
        project = db.session.get(Project, project_id)
        assert project.status == 1, project.error_message  # finished, not failed
        assert "1/2 execution(s) timed out" in project.error_message
        assert "1/2 files were not scanned" in project.error_message
        assert Vulnerability.query.filter_by(analysis_id=project.latest_analysis.id).count() == 0
        reports = workdir / project.latest_analysis.reports_path
    # Only the report of the run that completed (src/lib.py) is left
    assert len(list(reports.glob("sast_report_*.sarif"))) == 1
    assert all(json.loads(f.read_text()) for f in reports.glob("sast_report_*.sarif"))
    assert "scan-warning" in client.get("/projects").get_data(as_text=True)
    dashboard = client.get(f"/projects/{project_id}").get_data(as_text=True)
    assert "The last scan is incomplete" in dashboard and "timed out" in dashboard

    monkeypatch.setattr(subprocess, "run", real_run)
    assert client.post("/analysis/scans/launch", data=launch).status_code == 302
    with db_context():
        project = db.session.get(Project, project_id)
        assert project.status == 1 and not project.error_message
        assert Vulnerability.query.filter_by(analysis_id=project.latest_analysis.id).count() == 1
        # A rescan of the snapshot adds an analysis, the previous one is kept
        assert len(project.latest_snapshot.analyses) == 2
    assert "The last scan is incomplete" not in client.get(f"/projects/{project_id}").get_data(
        as_text=True
    )


@pytest.mark.parametrize(
    "mode, expected",
    [
        (
            "exit",
            [
                "SCA (depscan): exited with code 2",
                "Inspector (ApplicationInspector): no report was written",
            ],
        ),
        (
            "timeout",
            ["SCA (depscan): timed out after", "Inspector (ApplicationInspector): timed out after"],
        ),
        (
            "garbage",
            [
                "SCA (depscan): no SBOM was generated",
                "Inspector (ApplicationInspector): the report is unreadable",
            ],
        ),
    ],
)
def test_scanner_failures_are_reported(
    client,
    rule_pack_id,
    create_project,
    workdir,
    db_context,
    monkeypatch,
    mode: str,
    expected: list[str],
) -> None:
    """depscan / ApplicationInspector failures (fake runs) don't fail the scan, but are shown
    as warnings; a truncated AppInspector report is deleted."""
    from app import db
    from app.analysis import util
    from app.projects.models import Project

    project_id = create_project(f"failure-{mode}")
    real_run = subprocess.run

    def run(*args, **kwargs):
        cmd = args[0] if args else kwargs["args"]
        if cmd[0] not in (util.DEPSCAN, util.APPLICATION_INSPECTOR):
            return real_run(*args, **kwargs)
        if cmd[0] == util.APPLICATION_INSPECTOR and mode != "exit":
            output = cmd[cmd.index("--output-file-path") + 1]
            Path(output).write_text("{truncated")
        if mode == "timeout":
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout"))
        return subprocess.CompletedProcess(cmd, 2 if mode == "exit" else 0, "", "boom")

    monkeypatch.setattr(subprocess, "run", run)
    response = client.post(
        "/analysis/scans/launch",
        data={
            "project_id": str(project_id),
            "rule_packs": [str(rule_pack_id)],
            "scans": ["SCA", "Appinspector"],
        },
    )
    assert response.status_code == 302
    with db_context():
        project = db.session.get(Project, project_id)
        assert project.status == 1, project.error_message  # finished, not failed
        lines = project.error_message.splitlines()  # one warning per scanner, in scan order
        assert len(lines) == 2 and all(line.startswith(p) for line, p in zip(lines, expected))
        assert project.latest_analysis.appinspector.match == []
        reports = workdir / project.latest_analysis.reports_path
    if mode == "timeout":
        assert not (reports / "inspector_report.json").exists()  # truncated report deleted
    assert "The last scan is incomplete" in client.get(f"/projects/{project_id}").get_data(
        as_text=True
    )


# --- exports ------------------------------------------------------------------


def test_xls_export(client, scanned_project) -> None:
    response = client.get(f"/projects/xls_export/{scanned_project['project_id']}")
    assert response.status_code == 200
    workbook = load_workbook(io.BytesIO(response.data))
    cells = [
        str(cell)
        for sheet in workbook.worksheets
        for row in sheet.iter_rows(values_only=True)
        for cell in row
        if cell is not None
    ]
    assert any(SAMPLE_RULE_ID in cell for cell in cells)


def test_sarif_export(client, scanned_project) -> None:
    response = client.get(f"/projects/{scanned_project['project_id']}/download_sarif_export")
    assert response.status_code == 200
    sarif = json.loads(response.data)
    results = [result for run in sarif["runs"] for result in run["results"]]
    assert len(results) == 1
    assert results[0]["ruleId"] == SAMPLE_RULE_ID
    uri = results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "src/app.py"


def test_sources_download(client, scanned_project) -> None:
    response = client.get(f"/projects/{scanned_project['project_id']}/download_sources")
    assert response.status_code == 200
    with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
        assert sorted(archive.namelist()) == sorted(SAMPLE_PROJECT_FILES)


def test_scan_log_download(client, scanned_project) -> None:
    response = client.get(f"/projects/{scanned_project['project_id']}/download_analysis_logs")
    assert response.status_code == 200
    log = response.get_data(as_text=True)
    assert "2 files to scan after applying ignore list (1 ignored)" in log
    assert "Loading 1 SAST results in database" in log


# --- removal ------------------------------------------------------------------


def test_project_removal(client, create_project, workdir, db_context) -> None:
    from app import db
    from app.projects.models import Project

    project_id = create_project("to-remove")
    response = client.get(f"/projects/remove/{project_id}")
    assert response.status_code == 302
    with db_context():
        assert db.session.get(Project, project_id) is None
    assert not (workdir / "data" / "projects" / str(project_id)).exists()


def test_triage_carries_over_to_the_next_version(
    client, rule_pack_id, create_project, db_context
) -> None:
    """A finding confirmed in one version keeps its status in the next one, where its code
    moved; a new match is a new finding. Deleting analyses removes the findings no analysis
    detects any more."""
    from conftest import _scanners_available, make_zip

    from app import db
    from app.analysis.models import Finding
    from app.constants import CONFIRMED, TO_REVIEW
    from app.projects.models import Project

    if not _scanners_available():
        pytest.skip("opengrep / ApplicationInspector not runnable")

    def scan() -> list[tuple[int, str, int]]:
        """Scan the latest version; return its (finding id, file path, status) list."""
        response = client.post(
            "/analysis/scans/launch",
            data={
                "project_id": str(project_id),
                "rule_packs": [str(rule_pack_id)],
                "scans": ["SAST"],
                "ignore_filenames": SCAN_IGNORE_LIST,
            },
        )
        assert response.status_code == 302
        with db_context():
            analysis = db.session.get(Project, project_id).latest_analysis
            return sorted(
                (d.finding_id, d.file_path, d.status)
                for v in analysis.vulnerabilities
                for d in v.detections
            )

    project_id = create_project("carry-over")
    ((finding_id, _, _),) = scan()
    with db_context():
        detection_id = db.session.get(Finding, finding_id).detections[0].id
    client.get(f"/analysis/occurences_table/{detection_id}/save_status?status={CONFIRMED['id']}")
    # Version 2: the eval() moves down, another eval() appears in a new file
    files = dict(SAMPLE_PROJECT_FILES)
    files["src/app.py"] = b"import sys\n\n\n" + files["src/app.py"]
    files["src/new.py"] = b"eval('2')\n"
    response = client.post(
        f"/projects/{project_id}/snapshots/add",
        data={"source_archive": (io.BytesIO(make_zip(files)), "v2.zip")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 302
    second = scan()
    assert (finding_id, "src/app.py", CONFIRMED["id"]) in second
    assert len(second) == 2
    assert [status for _, path, status in second if path == "src/new.py"] == [TO_REVIEW["id"]]
    # Lifecycle: the moved finding is open, the other one new; the history shows "+1 new"
    with db_context():
        project = db.session.get(Project, project_id)
        states = {f.file_path: f.state for f in project.findings}
        assert states == {"src/app.py": "open", "src/new.py": "new"}
        latest = project.latest_analysis
        assert (latest.new_findings_count, latest.fixed_findings_count) == (1, 0)
        assert latest.sast_rule_ids and not latest.sast_incomplete
    assert "+1 new" in client.get(f"/projects/{project_id}").get_data(as_text=True)
    # Deleting the second analysis removes the finding only it detected
    with db_context():
        project = db.session.get(Project, project_id)
        first_id, second_id = (s.analyses[0].id for s in project.snapshots)
    client.post(f"/analysis/{second_id}/remove")
    with db_context():
        assert [f.id for f in db.session.get(Project, project_id).findings] == [finding_id]
    client.post(f"/analysis/{first_id}/remove")
    with db_context():
        assert db.session.get(Project, project_id).findings == []

"""Project versions (snapshots) and their analyses: upload of a new version, history,
per-version / per-analysis downloads, deletion and its refusals, access control.

Analyses are inserted directly in the database (no scan) where only their rows and
folders matter; the real scan results come from the ``scanned_project`` fixture.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from conftest import make_zip
from sample_data import ADMIN_PASSWORD, SAMPLE_PROJECT_FILES

NEW_VERSION_FILES = {**SAMPLE_PROJECT_FILES, "added.py": b"print('version 2')\n"}


def _upload(client, project_id: int, content: bytes, filename: str = "v2.zip"):
    return client.post(
        f"/projects/{project_id}/snapshots/add",
        data={"source_archive": (io.BytesIO(content), filename)},
        content_type="multipart/form-data",
    )


def _add_analysis(db_context, snapshot_id: int, status: int) -> tuple[int, Path]:
    """Insert an analysis of the snapshot with a scan log on disk; return its id and folder."""
    from app import db
    from app.analysis.models import Analysis
    from app.projects.models import Snapshot

    with db_context():
        analysis = Analysis(snapshot=db.session.get(Snapshot, snapshot_id), status=status)
        db.session.add(analysis)
        db.session.commit()
        Path(analysis.path).mkdir(parents=True)
        Path(analysis.log_path).write_text("scan log\n")
        return analysis.id, Path(analysis.path).absolute()


def _snapshot_ids(db_context, project_id: int) -> list[int]:
    from app import db
    from app.projects.models import Project

    with db_context():
        return [s.id for s in db.session.get(Project, project_id).snapshots]


@pytest.fixture
def two_versions(client, create_project, db_context) -> dict:
    """Project with its first upload and a second version, both unscanned."""
    project_id = create_project("versions")
    response = _upload(client, project_id, make_zip(NEW_VERSION_FILES))
    assert response.status_code == 302
    first, second = _snapshot_ids(db_context, project_id)
    return {"project_id": project_id, "first": first, "second": second}


# --- upload ------------------------------------------------------------------


def test_upload_new_version(client, two_versions, workdir, db_context) -> None:
    from app import db
    from app.projects.models import Project, Snapshot

    project_id = two_versions["project_id"]
    with db_context():
        project = db.session.get(Project, project_id)
        latest = project.latest_snapshot
        assert latest.id == two_versions["second"]
        assert latest.archive_filename == "v2.zip"
        assert latest.lines_count.total_file_count == len(NEW_VERSION_FILES)
        assert (workdir / latest.extract_path / "added.py").is_file()
        assert project.latest_analysis is None
        assert (project.occurences_count, project.risk_level) == (0, 0)
        first_archive = workdir / db.session.get(Snapshot, two_versions["first"]).archive_path
    # The dashboard lists both versions and says the latest one isn't scanned
    page = client.get(f"/projects/{project_id}").get_data(as_text=True)
    assert "The latest version is not scanned yet" in page
    assert (
        f"snapshot-{two_versions['first']}" in page and f"snapshot-{two_versions['second']}" in page
    )
    # Each version's archive stays downloadable
    response = client.get(f"/projects/snapshots/{two_versions['first']}/download_sources")
    assert response.status_code == 200
    assert response.data == first_archive.read_bytes()


def test_upload_redirects_to_scan_form(client, create_project) -> None:
    project_id = create_project("upload-redirect")
    response = _upload(client, project_id, make_zip(NEW_VERSION_FILES))
    assert response.status_code == 302
    assert response.headers["Location"].endswith(f"/analysis/scans/new/{project_id}")


def test_upload_invalid_archive_is_rejected(client, create_project, workdir, db_context) -> None:
    project_id = create_project("upload-invalid")
    snapshots_dir = workdir / "data" / "projects" / str(project_id) / "snapshots"
    before = sorted(snapshots_dir.iterdir())
    response = _upload(client, project_id, b"not a zip file")
    assert response.status_code == 302
    assert response.headers["Location"].endswith(f"/projects/{project_id}")
    assert len(_snapshot_ids(db_context, project_id)) == 1
    assert sorted(snapshots_dir.iterdir()) == before


def test_upload_refused_while_analyzing(client, create_project, db_context) -> None:
    from app.constants import STATUS_ANALYZING

    project_id = create_project("upload-busy")
    (snapshot_id,) = _snapshot_ids(db_context, project_id)
    _add_analysis(db_context, snapshot_id, STATUS_ANALYZING)
    response = _upload(client, project_id, make_zip(NEW_VERSION_FILES))
    assert response.status_code == 302
    assert _snapshot_ids(db_context, project_id) == [snapshot_id]


# --- deletion ----------------------------------------------------------------


def test_remove_analysis(client, two_versions, db_context) -> None:
    from app import db
    from app.analysis.models import Analysis
    from app.constants import STATUS_FINISHED

    analysis_id, folder = _add_analysis(db_context, two_versions["second"], STATUS_FINISHED)
    response = client.post(f"/analysis/{analysis_id}/remove")
    assert response.status_code == 302
    assert response.headers["Location"].endswith(f"/projects/{two_versions['project_id']}")
    with db_context():
        assert db.session.get(Analysis, analysis_id) is None
    assert not folder.exists()


def test_remove_running_analysis_is_refused(client, two_versions, db_context) -> None:
    from app import db
    from app.analysis.models import Analysis
    from app.constants import STATUS_ANALYZING

    analysis_id, folder = _add_analysis(db_context, two_versions["second"], STATUS_ANALYZING)
    assert client.post(f"/analysis/{analysis_id}/remove").status_code == 302
    with db_context():
        assert db.session.get(Analysis, analysis_id) is not None
    assert folder.is_dir()
    # Deleting its snapshot is refused too
    client.post(f"/projects/snapshots/{two_versions['second']}/remove")
    assert two_versions["second"] in _snapshot_ids(db_context, two_versions["project_id"])


def test_remove_snapshot(client, two_versions, workdir, db_context) -> None:
    from app import db
    from app.analysis.models import Analysis
    from app.constants import STATUS_FINISHED
    from app.projects.models import Project, Snapshot

    project_id = two_versions["project_id"]
    analysis_id, _ = _add_analysis(db_context, two_versions["second"], STATUS_FINISHED)
    with db_context():
        second_path = workdir / db.session.get(Snapshot, two_versions["second"]).path
    # Deleting the latest version makes the previous one the latest again
    response = client.post(f"/projects/snapshots/{two_versions['second']}/remove")
    assert response.status_code == 302
    assert _snapshot_ids(db_context, project_id) == [two_versions["first"]]
    with db_context():
        assert db.session.get(Analysis, analysis_id) is None
        assert db.session.get(Project, project_id).latest_snapshot.id == two_versions["first"]
    assert not second_path.exists()
    # The only version left goes with the project: refused
    client.post(f"/projects/snapshots/{two_versions['first']}/remove")
    assert _snapshot_ids(db_context, project_id) == [two_versions["first"]]
    assert client.get(f"/projects/{project_id}").status_code == 200


# --- scanned project -----------------------------------------------------------


def test_history_of_scanned_project(client, scanned_project) -> None:
    analysis_id = scanned_project["analysis_id"]
    page = client.get(f"/projects/{scanned_project['project_id']}").get_data(as_text=True)
    assert f'action="/analysis/{analysis_id}/remove"' in page
    assert f"/projects/analyses/{analysis_id}/download_sarif_export" in page
    response = client.get(f"/projects/analyses/{analysis_id}/download_logs")
    assert response.status_code == 200 and response.data
    response = client.get(f"/projects/analyses/{analysis_id}/download_sarif_export")
    assert response.status_code == 200
    assert json.loads(response.data)["runs"]


# --- access control ----------------------------------------------------------


def test_versions_need_project_access(
    client, anonymous_client, login, two_versions, db_context
) -> None:
    """A user outside the project's teams can't open its pages, upload, download or delete versions."""
    from app import db
    from app.base.models import Team, User
    from app.constants import STATUS_FINISHED

    analysis_id, _ = _add_analysis(db_context, two_versions["second"], STATUS_FINISHED)
    response = client.post(
        "/users/add",
        data={
            "save-user": "1",
            "id": "",
            "username": "outsider",
            "first_name": "Out",
            "last_name": "Sider",
            "email": "outsider@example.com",
            "password": ADMIN_PASSWORD,
            "password_confirm": ADMIN_PASSWORD,
            "role": "0",
        },
    )
    assert response.status_code == 302
    with db_context():
        user = User.query.filter_by(username="outsider").one()
        global_team = Team.query.filter_by(name="Global").one()
        global_team.members.remove(user)
        db.session.commit()
    assert login(anonymous_client, "outsider", ADMIN_PASSWORD).status_code == 302
    project_id = two_versions["project_id"]
    assert _upload(anonymous_client, project_id, make_zip(NEW_VERSION_FILES)).status_code == 403
    for url in (
        f"/projects/{project_id}",
        f"/analysis/scans/new/{project_id}",
        f"/projects/snapshots/{two_versions['first']}/download_sources",
        f"/projects/analyses/{analysis_id}/download_logs",
        f"/projects/analyses/{analysis_id}/download_sarif_export",
    ):
        assert anonymous_client.get(url).status_code == 403, url
    assert anonymous_client.post(f"/analysis/{analysis_id}/remove").status_code == 403
    assert (
        anonymous_client.post(f"/projects/snapshots/{two_versions['first']}/remove").status_code
        == 403
    )
    assert len(_snapshot_ids(db_context, project_id)) == 2


def test_deletions_need_csrf_token(app, client, two_versions, db_context, monkeypatch) -> None:
    """With CSRF protection on (off elsewhere in the suite), a deletion is refused without
    the token the dashboard renders in its forms, and accepted with it."""
    import re

    from app import db
    from app.analysis.models import Analysis
    from app.constants import STATUS_FINISHED

    analysis_id, _ = _add_analysis(db_context, two_versions["second"], STATUS_FINISHED)
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
    client.post(f"/analysis/{analysis_id}/remove")
    with db_context():
        assert db.session.get(Analysis, analysis_id) is not None
    page = client.get(f"/projects/{two_versions['project_id']}").get_data(as_text=True)
    token = re.search(r'name="csrf_token" type="hidden" value="([^"]+)"', page).group(1)
    client.post(f"/analysis/{analysis_id}/remove", data={"csrf_token": token})
    with db_context():
        assert db.session.get(Analysis, analysis_id) is None

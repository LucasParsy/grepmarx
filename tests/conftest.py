"""Shared fixtures for the grepmarx test suite.

The suite drives the real application through Flask's test client: first run,
login, rules, a real opengrep + ApplicationInspector scan, exports, administration.

Isolation (the application writes under ``data/`` relative to the current directory,
and its first-run code empties ``data/projects`` and ``data/rules``):

* the whole session runs in a temporary working directory, so the repository's
  ``data/`` folder is never touched. It holds its own ``data/`` and a symlink to the
  repository's ``app/``: like the repository root, where the application is meant to
  run from (tool paths such as ``app/third-party/...`` are relative to it);
* the database is a throwaway one: an SQLite file in that directory (default), or a
  PostgreSQL database created for the run and dropped afterwards (``--db postgres``).
  Its schema is built by the Alembic migrations (``flask db upgrade``), like a real
  install, so every run also exercises them;
* celery tasks run inline (eager mode), so no worker is needed;
* the frontend bundles (``npm run build``) are rebuilt first when their sources changed
  since the last build: the templates' script tags come from the build's manifest.

The temporary directory is removed after a successful run and kept after a failure
(its path is printed) to help debugging. A PostgreSQL test database is always dropped.

Everything is configured in ``pytest_configure``, before any ``app`` module is
imported: ``app.config`` and ``app.constants`` read the environment at import time.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import tempfile
import uuid
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest
from sample_data import (
    ADMIN_PASSWORD,
    ADMIN_USERNAME,
    SAMPLE_PROJECT_FILES,
    SAMPLE_RULE,
    SAMPLE_RULE_ID,
    SCAN_IGNORE_LIST,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

# Set by pytest_configure, read by pytest_unconfigure
_state: dict[str, object] = {}


# ---------------------------------------------------------------------------
# Session setup: options, working directory, database
# ---------------------------------------------------------------------------


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("grepmarx")
    group.addoption(
        "--db",
        choices=("sqlite", "postgres"),
        default="sqlite",
        help="database backend for the run: a temporary SQLite file (default), or a "
        "PostgreSQL database created for the run and dropped afterwards. The PostgreSQL "
        "server is given by GREPMARX_TEST_PG_URL (any existing database on it, used to "
        "create/drop the test database); in the devcontainer it defaults to the local "
        "server socket.",
    )
    group.addoption(
        "--run-network",
        action="store_true",
        default=False,
        help="also run the tests that need internet access (git clone of a public repository)",
    )


def _postgres_admin_url() -> str:
    url = os.environ.get("GREPMARX_TEST_PG_URL")
    if url:
        return url
    state_dir = os.environ.get("GREPMARX_STATE_DIR")
    if state_dir:  # devcontainer: local server reached through its unix socket
        return f"postgresql+psycopg2:///postgres?host={state_dir}/run"
    raise pytest.UsageError(
        "--db postgres needs GREPMARX_TEST_PG_URL, e.g. "
        "postgresql+psycopg2://user:password@localhost:5432/postgres"
    )


def _create_postgres_database() -> str:
    """Create an empty database for the run and return its SQLAlchemy URL."""
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    admin_url = make_url(_postgres_admin_url())
    name = f"grepmarx_test_{uuid.uuid4().hex[:8]}"
    engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with engine.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    engine.dispose()
    _state["pg_admin_url"] = admin_url
    _state["pg_database"] = name
    return admin_url.set(database=name).render_as_string(hide_password=False)


def _drop_postgres_database() -> None:
    from sqlalchemy import create_engine, text

    engine = create_engine(_state["pg_admin_url"], isolation_level="AUTOCOMMIT")
    with engine.connect() as conn:
        # FORCE closes connections still open in the application's pool (PostgreSQL 13+)
        conn.execute(text(f'DROP DATABASE IF EXISTS "{_state["pg_database"]}" WITH (FORCE)'))
    engine.dispose()


FRONTEND_SOURCES = (
    "frontend",
    "package.json",
    "package-lock.json",
    "vite.config.ts",
    "tsconfig.json",
)
FRONTEND_MANIFEST = REPO_ROOT / "app" / "base" / "static" / "dist" / ".vite" / "manifest.json"


def _latest_mtime(path: Path) -> float:
    if path.is_dir():
        return max((_latest_mtime(child) for child in path.iterdir()), default=0.0)
    return path.stat().st_mtime if path.exists() else 0.0


def _build_frontend() -> None:
    """Run ``npm run build`` when the frontend sources are newer than its manifest."""
    sources = max(_latest_mtime(REPO_ROOT / name) for name in FRONTEND_SOURCES)
    if FRONTEND_MANIFEST.exists() and FRONTEND_MANIFEST.stat().st_mtime >= sources:
        return
    if not (REPO_ROOT / "node_modules").is_dir():
        pytest.exit("frontend dependencies missing: run `npm ci` in the repository root", 1)
    result = subprocess.run(
        ["npm", "run", "build"], cwd=REPO_ROOT, capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        pytest.exit(f"frontend build failed:\n{result.stdout}{result.stderr}", 1)


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers", "network: needs internet access; skipped unless --run-network is given"
    )
    _build_frontend()
    workdir = Path(tempfile.mkdtemp(prefix="grepmarx-tests-"))
    (workdir / "data" / "projects").mkdir(parents=True)
    (workdir / "data" / "rules").mkdir(parents=True)
    (workdir / "app").symlink_to(REPO_ROOT / "app", target_is_directory=True)
    _state["workdir"] = workdir
    _state["previous_cwd"] = os.getcwd()

    os.environ["DEBUG"] = "True"
    os.environ.setdefault("SECRET_KEY", "grepmarx-test-secret")
    # Celery tasks run eagerly; the broker URL is still resolved (and the redis transport
    # imported) when a task is sent. Use a dedicated Redis database, not the dev one.
    os.environ["CELERY_BROKER_URL"] = os.environ.get(
        "GREPMARX_TEST_BROKER_URL", "redis://localhost:6379/15"
    )
    os.environ["RESULT_BACKEND"] = os.environ["CELERY_BROKER_URL"]

    if config.getoption("--db") == "postgres":
        os.environ["DATABASE_URL"] = _create_postgres_database()
    else:
        os.environ["DATABASE_URL"] = f"sqlite:///{workdir / 'test.db'}"

    # The application finds its packages through sys.path, and data/ through the cwd
    os.chdir(workdir)


def pytest_unconfigure(config: pytest.Config) -> None:
    if "workdir" not in _state:
        return
    os.chdir(_state["previous_cwd"])
    if "pg_database" in _state:
        _drop_postgres_database()
    workdir = _state["workdir"]
    if _state.get("failed"):
        print(f"\ngrepmarx tests: working directory kept for debugging: {workdir}")
    else:
        shutil.rmtree(workdir, ignore_errors=True)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    _state["failed"] = exitstatus not in (pytest.ExitCode.OK, pytest.ExitCode.NO_TESTS_COLLECTED)


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if config.getoption("--run-network"):
        return
    skip = pytest.mark.skip(reason="needs internet access: run with --run-network")
    for item in items:
        if "network" in item.keywords:
            item.add_marker(skip)


# ---------------------------------------------------------------------------
# Application and authentication
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def workdir() -> Path:
    """Temporary working directory of the run (contains data/)."""
    return _state["workdir"]


@pytest.fixture(scope="session")
def app():
    """The Flask application, configured for tests (CSRF off, eager celery tasks).

    TESTING makes exceptions raised in views propagate to the test, with their traceback,
    instead of being turned into a 500 page.
    """
    from flask_migrate import upgrade

    from app import celery, create_app, db
    from app.config import config_dict

    flask_app = create_app(config_dict["Debug"])
    flask_app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    with flask_app.app_context():
        upgrade()
    celery.conf.task_always_eager = True
    celery.conf.task_eager_propagates = True
    yield flask_app
    with flask_app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture(scope="session")
def login(app) -> Callable:
    """Return a function logging a test client in with a local account."""

    def _login(client, username: str = ADMIN_USERNAME, password: str = ADMIN_PASSWORD):
        return client.post(
            "/login", data={"login": "1", "username": username, "password": password}
        )

    return _login


@pytest.fixture(scope="session")
def admin(app) -> dict[str, str]:
    """Go through the first-run flow on the empty database and create the admin account.

    The first-run checks live here because they need the empty database, before any
    other fixture uses the application.
    """
    client = app.test_client()
    # No user yet: "/" initializes the database and redirects to the welcome page
    response = client.get("/")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/welcome")
    # Reloading before creating an account must not crash (duplicate default data)
    response = client.get("/")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/welcome")
    assert client.get("/welcome").status_code == 200

    response = client.post(
        "/welcome",
        data={
            "username": ADMIN_USERNAME,
            "first_name": "Admin",
            "last_name": "User",
            "email": "admin@example.com",
            "password": ADMIN_PASSWORD,
            "password_confirm": ADMIN_PASSWORD,
        },
    )
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")
    # Once an account exists, "/" goes to the login page
    response = client.get("/")
    assert response.headers["Location"].endswith("/login")
    return {"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD}


@pytest.fixture(scope="session")
def client(app, admin, login):
    """Test client logged in as the admin, shared by the session."""
    client = app.test_client()
    response = login(client)
    assert response.status_code == 302, "admin login failed"
    return client


@pytest.fixture
def anonymous_client(app, admin):
    """Fresh test client, not logged in (the admin account exists)."""
    return app.test_client()


# ---------------------------------------------------------------------------
# Rules, projects, scan
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def sample_rule_ids(app, client, workdir) -> list[int]:
    """Write the sample opengrep rule in the local rules folder and sync rules to the DB.

    Written after the first run (``admin``), which empties data/rules.
    """
    from app.rules.models import Rule

    rule_file = workdir / "data" / "rules" / "local_rules" / "python" / "test-eval.yaml"
    rule_file.parent.mkdir(parents=True, exist_ok=True)
    rule_file.write_text(SAMPLE_RULE)
    response = client.get("/rules/sync")
    assert response.status_code == 200
    with app.app_context():
        ids = [rule.id for rule in Rule.query.filter_by(title=SAMPLE_RULE_ID).all()]
    assert ids, "the sample rule was not imported by the rules sync"
    return ids


@pytest.fixture(scope="session")
def rule_pack_id(app, client, sample_rule_ids) -> int:
    """Rule pack containing the sample rule, for Python."""
    from app.rules.models import RulePack, SupportedLanguage

    with app.app_context():
        python_id = SupportedLanguage.query.filter_by(name="Python").one().id
    response = client.post(
        "/rules/packs/create",
        data={
            "save-rule-pack": "1",
            "id": "",
            "name": "test pack",
            "description": "sample rule only",
            "languages": [str(python_id)],
            "rules": ",".join(str(i) for i in sample_rule_ids),
        },
    )
    assert response.status_code == 302, response.get_data(as_text=True)[:2000]
    with app.app_context():
        return RulePack.query.filter_by(name="test pack").one().id


def make_zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


@pytest.fixture(scope="session")
def create_project(client) -> Callable[[str], int]:
    """Return a function uploading the sample project as a new project; it returns its id."""

    def _create(name: str) -> int:
        response = client.post(
            "/projects/create",
            data={
                "name": name,
                "team": "Global",
                "source_archive": (io.BytesIO(make_zip(SAMPLE_PROJECT_FILES)), f"{name}.zip"),
            },
            content_type="multipart/form-data",
        )
        assert response.status_code == 200, response.get_data(as_text=True)
        return int(response.get_data(as_text=True))

    return _create


def _scanners_available() -> bool:
    from app.constants import APPLICATION_INSPECTOR, OPENGREP

    return all(os.access(tool, os.X_OK) for tool in (OPENGREP, APPLICATION_INSPECTOR))


@pytest.fixture(scope="session")
def scanned_project(app, client, rule_pack_id, create_project) -> dict[str, int]:
    """Project scanned once with SAST (opengrep) + AppInspector, SARIF and text exports.

    Returns the project and analysis ids. Tests using it are skipped when the scanners
    can't run (set GREPMARX_OPENGREP and GREPMARX_APPLICATION_INSPECTOR).
    """
    if not _scanners_available():
        pytest.skip("opengrep / ApplicationInspector not runnable")
    from app import db
    from app.constants import STATUS_FINISHED
    from app.projects.models import Project

    project_id = create_project("scanned")
    response = client.post(
        "/analysis/scans/launch",
        data={
            "project_id": str(project_id),
            "rule_packs": [str(rule_pack_id)],
            "scans": ["SAST", "Appinspector"],
            "exports": ["SARIF", "TEXT"],
            "ignore_filenames": SCAN_IGNORE_LIST,
        },
    )
    assert response.status_code == 302, response.get_data(as_text=True)[:2000]
    with app.app_context():
        project = db.session.get(Project, project_id)
        assert project.status == STATUS_FINISHED, project.error_message
        analysis = project.latest_analysis
        analysis_id = analysis.id
        # A scanner failure doesn't fail the scan: check that each one wrote its report
        reports = Path(analysis.reports_path)
        for report in ("sast_report_0.json", "inspector_report.json"):
            assert (reports / report).is_file(), f"{report} missing: see the scan log"
    return {"project_id": project_id, "analysis_id": analysis_id}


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


@pytest.fixture(scope="session")
def db_context(app) -> Callable:
    """Return a context manager opening an application context, for checks on stored data.

    Open it only around database queries, never around test client requests: a request
    reuses the current application context, and the application's teardown then closes
    its session (objects loaded before become detached).
    """
    return app.app_context

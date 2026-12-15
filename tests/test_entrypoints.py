"""Entry points named in the deployment and launch configurations exist.

Checked statically (the modules create the application from the environment when
imported): `celery -A app.celery_worker.celery` and gunicorn's `run:app` look these names up
at start, and nothing else in the code uses them, so a linter may see them as unused.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _module_names(path: Path) -> set[str]:
    """Names bound at the top level of a module (assignments and imports)."""
    names = set()
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names |= {(alias.asname or alias.name).split(".")[0] for alias in node.names}
        elif isinstance(node, ast.Assign):
            names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    return names


def test_celery_worker_exposes_celery_and_app() -> None:
    assert {"celery", "app"} <= _module_names(ROOT / "app" / "celery_worker.py")


def test_run_exposes_app() -> None:
    assert "app" in _module_names(ROOT / "run.py")


def test_configurations_name_these_entry_points() -> None:
    """If a configuration names another entry point, extend the tests above."""
    configs = {
        ".vscode/launch.json": "app.celery_worker.celery",
        "docker/alpine/supervisord.conf": "app.celery_worker.celery",
    }
    for config, target in configs.items():
        assert target in (ROOT / config).read_text(), config

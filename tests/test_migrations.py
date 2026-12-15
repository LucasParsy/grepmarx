"""Alembic migrations: they build the schema the models describe.

The session database is created by ``flask db upgrade`` (see conftest), so the whole suite
already runs on a migrated schema; these tests check that nothing is missing from it.
"""

from __future__ import annotations

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory


def test_migrations_match_models(app) -> None:
    """A model change without its migration fails here (fix: ``flask db migrate``, then review).

    Compares the migrated database with the models the way ``flask db migrate`` would
    (column types included), on SQLite or PostgreSQL depending on ``--db``.
    """
    from app import db

    with app.app_context(), db.engine.connect() as connection:
        context = MigrationContext.configure(connection, opts={"compare_type": True})
        differences = compare_metadata(context, db.metadata)
    assert differences == []


def test_database_is_at_the_single_head(app) -> None:
    """The database is at the latest revision, and the history has one head (no branches
    left by two migrations written from the same parent)."""
    from app import db

    with app.app_context():
        config = app.extensions["migrate"].migrate.get_config()
        heads = ScriptDirectory.from_config(config).get_heads()
        assert len(heads) == 1
        with db.engine.connect() as connection:
            assert MigrationContext.configure(connection).get_current_revision() == heads[0]

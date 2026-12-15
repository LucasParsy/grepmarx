"""snapshots: Project 1-n Snapshot 1-n Analysis

A project holds snapshots (one per upload of its sources); each snapshot holds its archive
metadata, its lines of code count and its analyses. Each analysis holds its own status,
error/warnings and AppInspector result.

Existing projects are converted: each one gets a snapshot (its archive, lines count and
analysis), its status and warnings go to its analysis, its AppInspector result to that
analysis. Rows that belong to no project (analyses without a project, AppInspector results
of projects never scanned) are deleted.

Files are moved to the new layout, relative to the working directory (the application
folder, where "flask db upgrade" runs):
    data/projects/<p>/extract, <archive>         -> data/projects/<p>/snapshots/<s>/
    data/projects/<p>/reports, rules, exports    -> .../snapshots/<s>/analyses/<a>/
    data/projects/<p>/logs/<a>.log               -> .../snapshots/<s>/analyses/<a>/scan.log
Skipped when data/projects/ isn't there (eg. run from another folder: move them by hand
then) and in offline (--sql) mode. Nothing is overwritten.

The downgrade deletes projects and everything attached to them (their files are left in
place); users, teams, rules, rule packs and settings are kept.

Revision ID: 0002_snapshots
Revises: 0001_baseline
Create Date: 2026-12-10 18:00:00.000000

"""

import logging
import os
import shutil

import sqlalchemy as sa
from alembic import context, op

# revision identifiers, used by Alembic.
revision = "0002_snapshots"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None

logger = logging.getLogger("alembic.runtime.migration")

PROJECTS_PATH = os.path.join("data", "projects")


def execute(sql: str) -> None:
    op.execute(sa.text(sql))


def delete_analyses(analysis_ids: str) -> None:
    """Delete the analyses selected by a subquery, with their findings and dependencies."""
    vulnerabilities = f'SELECT id FROM "Vulnerability" WHERE analysis_id IN ({analysis_ids})'
    occurences = f'SELECT id FROM "Occurence" WHERE vulnerability_id IN ({vulnerabilities})'
    dependencies = f'SELECT id FROM "VulnerableDependency" WHERE analysis_id IN ({analysis_ids})'
    execute(f'DELETE FROM "DataflowPosition" WHERE occurence_id IN ({occurences})')
    execute(f'DELETE FROM "Position" WHERE occurence_id IN ({occurences})')
    execute(f'DELETE FROM "Occurence" WHERE id IN ({occurences})')
    execute(f'DELETE FROM "Vulnerability" WHERE id IN ({vulnerabilities})')
    execute(
        f'DELETE FROM "VulnerableDependencyReference" WHERE vulnerable_dependency_id IN ({dependencies})'
    )
    execute(f'DELETE FROM "VulnerableDependency" WHERE id IN ({dependencies})')
    execute(f'DELETE FROM "AnalysisToRulePackAssociation" WHERE analysis_id IN ({analysis_ids})')
    execute(f'DELETE FROM "Analysis" WHERE id IN ({analysis_ids})')


def delete_appinspectors(appinspector_ids: str) -> None:
    """Delete the AppInspector results selected by a subquery, with their matches."""
    matches = f'SELECT id FROM "Match" WHERE app_inspector_id IN ({appinspector_ids})'
    execute(f'DELETE FROM "InspectorTag" WHERE match_id IN ({matches})')
    execute(f'DELETE FROM "Match" WHERE id IN ({matches})')
    execute(f'DELETE FROM "AppInspector" WHERE id IN ({appinspector_ids})')


def move(src: str, dst: str) -> None:
    if os.path.exists(src) and not os.path.exists(dst):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.move(src, dst)


def move_files() -> None:
    """Move each project's files to its snapshot / analysis folders."""
    if context.is_offline_mode():
        return
    if not os.path.isdir(PROJECTS_PATH):
        logger.warning(
            "%s not found in %s: project files not moved to the snapshots layout",
            PROJECTS_PATH,
            os.getcwd(),
        )
        return
    rows = (
        op.get_bind()
        .execute(
            sa.text(
                'SELECT s.project_id, s.id, s.archive_filename, a.id FROM "Snapshot" s '
                'LEFT JOIN "Analysis" a ON a.snapshot_id = s.id ORDER BY s.id, a.id'
            )
        )
        .all()
    )
    # One snapshot per project; its latest analysis gets the project's reports
    latest: dict[tuple[int, int, str | None], int | None] = {}
    for project_id, snapshot_id, archive_filename, analysis_id in rows:
        latest[(project_id, snapshot_id, archive_filename)] = analysis_id
    for (project_id, snapshot_id, archive_filename), analysis_id in latest.items():
        project_path = os.path.join(PROJECTS_PATH, str(project_id))
        if not os.path.isdir(project_path):
            continue
        snapshot_path = os.path.join(project_path, "snapshots", str(snapshot_id))
        os.makedirs(snapshot_path, exist_ok=True)
        move(os.path.join(project_path, "extract"), os.path.join(snapshot_path, "extract"))
        if archive_filename:
            move(
                os.path.join(project_path, archive_filename),
                os.path.join(snapshot_path, archive_filename),
            )
        if analysis_id is not None:
            analysis_path = os.path.join(snapshot_path, "analyses", str(analysis_id))
            for folder in ("reports", "rules", "exports"):
                move(os.path.join(project_path, folder), os.path.join(analysis_path, folder))
            move(
                os.path.join(project_path, "logs", f"{analysis_id}.log"),
                os.path.join(analysis_path, "scan.log"),
            )
        logger.info("Project %s: files moved to %s", project_id, snapshot_path)


def upgrade() -> None:
    # Rows attached to no project can't be converted
    delete_analyses(
        'SELECT id FROM "Analysis" WHERE project_id IS NULL '
        'OR project_id NOT IN (SELECT id FROM "Project")'
    )
    delete_appinspectors(
        'SELECT id FROM "AppInspector" WHERE project_id IS NULL '
        'OR project_id NOT IN (SELECT project_id FROM "Analysis")'
    )

    op.create_table(
        "Snapshot",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("created_on", sa.DateTime(), nullable=False),
        sa.Column("creator_id", sa.Integer(), nullable=True),
        sa.Column("archive_filename", sa.String(), nullable=True),
        sa.Column("archive_sha256sum", sa.String(), nullable=True),
        sa.Column("commit_sha", sa.String(), nullable=True),
        sa.ForeignKeyConstraint(["project_id"], ["Project.id"], name="fk_snapshot_project_id"),
        sa.ForeignKeyConstraint(["creator_id"], ["User.id"], name="fk_snapshot_creator_id"),
        sa.PrimaryKeyConstraint("id"),
    )
    # One snapshot per project, dated by its first scan (projects never scanned: now)
    execute(
        'INSERT INTO "Snapshot" (project_id, created_on, creator_id, archive_filename, '
        "archive_sha256sum) "
        'SELECT p.id, COALESCE((SELECT MIN(a.started_on) FROM "Analysis" a '
        "WHERE a.project_id = p.id), CURRENT_TIMESTAMP), p.creator_id, p.archive_filename, "
        'p.archive_sha256sum FROM "Project" p ORDER BY p.id'
    )

    # Analysis: snapshot, status and warnings of its project
    with op.batch_alter_table("Analysis", schema=None) as batch_op:
        batch_op.add_column(sa.Column("snapshot_id", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("status", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("error_message", sa.String(), nullable=True))
    execute(
        'UPDATE "Analysis" SET '
        'snapshot_id = (SELECT s.id FROM "Snapshot" s WHERE s.project_id = "Analysis".project_id), '
        'status = (SELECT p.status FROM "Project" p WHERE p.id = "Analysis".project_id), '
        'error_message = (SELECT p.error_message FROM "Project" p WHERE p.id = "Analysis".project_id)'
    )

    # AppInspector: the analysis of its project (read before Analysis.project_id is dropped)
    with op.batch_alter_table("AppInspector", schema=None) as batch_op:
        batch_op.add_column(sa.Column("analysis_id", sa.Integer(), nullable=True))
    execute(
        'UPDATE "AppInspector" SET analysis_id = (SELECT MAX(a.id) FROM "Analysis" a '
        'WHERE a.project_id = "AppInspector".project_id)'
    )

    # ProjectLinesCount: the snapshot of its project
    with op.batch_alter_table("ProjectLinesCount", schema=None) as batch_op:
        batch_op.add_column(sa.Column("snapshot_id", sa.Integer(), nullable=True))
    execute(
        'UPDATE "ProjectLinesCount" SET snapshot_id = (SELECT s.id FROM "Snapshot" s '
        'WHERE s.project_id = "ProjectLinesCount".project_id)'
    )

    # Final shape. Dropping project_id also drops its (unnamed) foreign key.
    with op.batch_alter_table("Analysis", schema=None) as batch_op:
        batch_op.drop_column("project_id")
        batch_op.alter_column("snapshot_id", existing_type=sa.Integer(), nullable=False)
        batch_op.alter_column("status", existing_type=sa.Integer(), nullable=False)
        batch_op.create_foreign_key("fk_analysis_snapshot_id", "Snapshot", ["snapshot_id"], ["id"])
    with op.batch_alter_table("AppInspector", schema=None) as batch_op:
        batch_op.drop_column("project_id")
        batch_op.alter_column("analysis_id", existing_type=sa.Integer(), nullable=False)
        batch_op.create_foreign_key(
            "fk_appinspector_analysis_id", "Analysis", ["analysis_id"], ["id"]
        )
    with op.batch_alter_table("ProjectLinesCount", schema=None) as batch_op:
        batch_op.drop_column("project_id")
        batch_op.alter_column("snapshot_id", existing_type=sa.Integer(), nullable=False)
        batch_op.create_foreign_key(
            "fk_projectlinescount_snapshot_id", "Snapshot", ["snapshot_id"], ["id"]
        )
    with op.batch_alter_table("Project", schema=None) as batch_op:
        batch_op.drop_column("archive_filename")
        batch_op.drop_column("archive_sha256sum")
        batch_op.drop_column("status")
        batch_op.drop_column("error_message")

    move_files()


def downgrade() -> None:
    delete_analyses('SELECT id FROM "Analysis"')
    delete_appinspectors('SELECT id FROM "AppInspector"')
    execute('DELETE FROM "LanguageLinesCount"')
    execute('DELETE FROM "ProjectLinesCount"')
    execute('DELETE FROM "team_projets"')
    execute('DELETE FROM "Snapshot"')
    execute('DELETE FROM "Project"')

    with op.batch_alter_table("ProjectLinesCount", schema=None) as batch_op:
        batch_op.drop_constraint("fk_projectlinescount_snapshot_id", type_="foreignkey")
        batch_op.drop_column("snapshot_id")
        batch_op.add_column(sa.Column("project_id", sa.Integer(), nullable=False))
        batch_op.create_foreign_key(
            "fk_projectlinescount_project_id", "Project", ["project_id"], ["id"]
        )

    with op.batch_alter_table("AppInspector", schema=None) as batch_op:
        batch_op.drop_constraint("fk_appinspector_analysis_id", type_="foreignkey")
        batch_op.drop_column("analysis_id")
        batch_op.add_column(sa.Column("project_id", sa.Integer(), nullable=True))
        batch_op.create_foreign_key("fk_appinspector_project_id", "Project", ["project_id"], ["id"])

    with op.batch_alter_table("Analysis", schema=None) as batch_op:
        batch_op.drop_constraint("fk_analysis_snapshot_id", type_="foreignkey")
        batch_op.drop_column("error_message")
        batch_op.drop_column("status")
        batch_op.drop_column("snapshot_id")
        batch_op.add_column(sa.Column("project_id", sa.Integer(), nullable=True))
        batch_op.create_foreign_key("fk_analysis_project_id", "Project", ["project_id"], ["id"])

    with op.batch_alter_table("Project", schema=None) as batch_op:
        batch_op.add_column(sa.Column("error_message", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("status", sa.Integer(), nullable=False))
        batch_op.add_column(sa.Column("archive_sha256sum", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("archive_filename", sa.String(), nullable=True))

    op.drop_table("Snapshot")

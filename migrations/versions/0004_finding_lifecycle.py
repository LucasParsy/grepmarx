"""finding lifecycle: state and first seen / last seen / fixed-in analyses of findings

Finding gets a state (new, open, fixed, reopened) and the analyses that first detected it,
last detected it and found it fixed. Analysis gets what its SAST scan covered (the rule ids
it ran with, NULL when it ran no SAST; whether opengrep timeouts left files unscanned) and
its new / fixed findings counts.

Existing analyses: the rule ids are read from the rules copied in their folder
(data/projects/<p>/snapshots/<s>/analyses/<a>/rules/, relative to the working directory);
without that folder an analysis is taken as covering nothing, so it can't mark findings
fixed. Analyses whose warnings report an opengrep timeout are incomplete. The lifecycle is
then computed as app.analysis.lifecycle does at this revision (copied below): from the
project's SAST analyses, the first one being the starting point (its findings are "open"). Not computed
in offline (--sql) mode: every finding is "new" until its project's next scan.

Revision ID: 0004_finding_lifecycle
Revises: 0003_findings
Create Date: 2026-12-15 22:00:00.000000

"""

import logging
import os
from collections import defaultdict

import sqlalchemy as sa
import yaml
from alembic import context, op

# revision identifiers, used by Alembic.
revision = "0004_finding_lifecycle"
down_revision = "0003_findings"
branch_labels = None
depends_on = None

logger = logging.getLogger("alembic.runtime.migration")

PROJECTS_PATH = os.path.join("data", "projects")
STATUS_FINISHED = 1
STATUS_ANALYZING = 2
NEW, OPEN, FIXED, REOPENED = "new", "open", "fixed", "reopened"
YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

analysis_table = sa.table(
    "Analysis",
    sa.column("id", sa.Integer),
    sa.column("sast_rule_ids", sa.JSON),
    sa.column("sast_incomplete", sa.Boolean),
    sa.column("new_findings_count", sa.Integer),
    sa.column("fixed_findings_count", sa.Integer),
)
finding_table = sa.table(
    "Finding",
    sa.column("id", sa.Integer),
    sa.column("state", sa.String),
    sa.column("first_seen_analysis_id", sa.Integer),
    sa.column("last_seen_analysis_id", sa.Integer),
    sa.column("fixed_in_analysis_id", sa.Integer),
)


def rule_ids_in(folder: str) -> list[str] | None:
    """Ids of the rules in a folder of YAML rule files (None when there's no folder)."""
    if not os.path.isdir(folder):
        return None
    ids = set()
    for name in os.listdir(folder):
        try:
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                content = yaml.load(f, Loader=YAML_LOADER)
        except OSError, yaml.YAMLError, UnicodeDecodeError:
            continue
        rules = content.get("rules") if isinstance(content, dict) else None
        for rule in rules if isinstance(rules, list) else []:
            if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                ids.add(rule["id"])
    return sorted(ids)


# Lifecycle, as app.analysis.lifecycle computes it at this revision


def parse_ignore_list(ignore_string: str | None) -> set[str]:
    if not ignore_string:
        return set()
    return {p.strip() for line in ignore_string.splitlines() for p in line.split(",") if p.strip()}


def is_ignored(file_path: str, ignore: set[str]) -> bool:
    path = "/" + file_path.lstrip("/")
    return any(pattern in path for pattern in ignore)


def compute_lifecycle() -> None:
    bind = op.get_bind()
    detected = defaultdict(set)  # analysis id -> finding ids
    for analysis_id, finding_id in bind.execute(
        sa.text(
            'SELECT v.analysis_id, d.finding_id FROM "Detection" d '
            'JOIN "Vulnerability" v ON v.id = d.vulnerability_id'
        )
    ):
        detected[analysis_id].add(finding_id)
    analyses = defaultdict(list)  # project id -> analyses in id order
    for row in bind.execute(
        sa.text(
            "SELECT a.id, s.project_id, a.status, a.ignore_filenames, a.sast_rule_ids, "
            'a.sast_incomplete FROM "Analysis" a JOIN "Snapshot" s ON s.id = a.snapshot_id '
            "ORDER BY a.id"
        ).columns(sa.column("sast_rule_ids", sa.JSON))
    ):
        analysis_id, project_id, status, ignore, rule_ids, incomplete = row
        # SAST analyses only; an analysis whose rules folder is gone (rule ids unknown) still
        # counts when it detected findings, it just can't mark any fixed
        if status != STATUS_ANALYZING and (rule_ids is not None or analysis_id in detected):
            analyses[project_id].append(
                {
                    "id": analysis_id,
                    "covering": status == STATUS_FINISHED and rule_ids is not None,
                    "complete": not incomplete,
                    "rules": set(rule_ids or ()),
                    "ignore": parse_ignore_list(ignore),
                }
            )
    new_counts, fixed_counts = defaultdict(int), defaultdict(int)
    for finding_id, project_id, rule_id, file_path in bind.execute(
        sa.text('SELECT id, project_id, rule_id, file_path FROM "Finding"')
    ):
        state = first_seen = last_seen = fixed_in = None
        project_analyses = analyses[project_id]
        for a in project_analyses:
            if finding_id in detected[a["id"]]:
                if state is None:
                    # The project's first SAST run is the starting point: "open", not "new"
                    state = NEW if a is not project_analyses[0] else OPEN
                    first_seen = a["id"]
                    new_counts[a["id"]] += 1
                elif state == FIXED:
                    state, fixed_in = REOPENED, None
                else:
                    state = OPEN
                last_seen = a["id"]
            elif (
                state not in (None, FIXED)
                and a["covering"]
                and a["complete"]
                and rule_id in a["rules"]
                and not is_ignored(file_path, a["ignore"])
            ):
                state, fixed_in = FIXED, a["id"]
                fixed_counts[a["id"]] += 1
        bind.execute(
            finding_table.update()
            .where(finding_table.c.id == finding_id)
            .values(
                state=state or NEW,
                first_seen_analysis_id=first_seen,
                last_seen_analysis_id=last_seen,
                fixed_in_analysis_id=fixed_in,
            )
        )
    for project_analyses in analyses.values():
        for a in project_analyses:
            bind.execute(
                analysis_table.update()
                .where(analysis_table.c.id == a["id"])
                .values(
                    new_findings_count=new_counts[a["id"]],
                    fixed_findings_count=fixed_counts[a["id"]] if a["covering"] else None,
                )
            )


def fill_coverage() -> None:
    bind = op.get_bind()
    rows = bind.execute(
        sa.text(
            'SELECT a.id, a.snapshot_id, s.project_id, a.error_message FROM "Analysis" a '
            'JOIN "Snapshot" s ON s.id = a.snapshot_id'
        )
    ).all()
    for analysis_id, snapshot_id, project_id, error_message in rows:
        rules_folder = os.path.join(
            PROJECTS_PATH,
            str(project_id),
            "snapshots",
            str(snapshot_id),
            "analyses",
            str(analysis_id),
            "rules",
        )
        bind.execute(
            analysis_table.update()
            .where(analysis_table.c.id == analysis_id)
            .values(
                sast_rule_ids=rule_ids_in(rules_folder),
                sast_incomplete="SAST (opengrep)" in (error_message or ""),
            )
        )


def upgrade() -> None:
    with op.batch_alter_table("Analysis", schema=None) as batch_op:
        batch_op.add_column(sa.Column("sast_rule_ids", sa.JSON(), nullable=True))
        batch_op.add_column(
            sa.Column("sast_incomplete", sa.Boolean(), nullable=False, server_default=sa.false())
        )
        batch_op.add_column(sa.Column("new_findings_count", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("fixed_findings_count", sa.Integer(), nullable=True))
    with op.batch_alter_table("Finding", schema=None) as batch_op:
        batch_op.add_column(sa.Column("state", sa.String(), nullable=False, server_default=NEW))
        batch_op.add_column(sa.Column("first_seen_analysis_id", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("last_seen_analysis_id", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("fixed_in_analysis_id", sa.Integer(), nullable=True))
        for column in ("first_seen", "last_seen", "fixed_in"):
            batch_op.create_foreign_key(
                f"fk_finding_{column}_analysis",
                "Analysis",
                [f"{column}_analysis_id"],
                ["id"],
                ondelete="SET NULL",
            )
    if context.is_offline_mode():
        logger.warning("Offline mode: finding lifecycle not computed")
    else:
        fill_coverage()
        compute_lifecycle()
    # The defaults only filled the existing rows: the application sets these columns
    with op.batch_alter_table("Analysis", schema=None) as batch_op:
        batch_op.alter_column("sast_incomplete", server_default=None)
    with op.batch_alter_table("Finding", schema=None) as batch_op:
        batch_op.alter_column("state", server_default=None)


def downgrade() -> None:
    with op.batch_alter_table("Finding", schema=None) as batch_op:
        for column in ("first_seen", "last_seen", "fixed_in"):
            batch_op.drop_constraint(f"fk_finding_{column}_analysis", type_="foreignkey")
        batch_op.drop_column("fixed_in_analysis_id")
        batch_op.drop_column("last_seen_analysis_id")
        batch_op.drop_column("first_seen_analysis_id")
        batch_op.drop_column("state")
    with op.batch_alter_table("Analysis", schema=None) as batch_op:
        batch_op.drop_column("fixed_findings_count")
        batch_op.drop_column("new_findings_count")
        batch_op.drop_column("sast_incomplete")
        batch_op.drop_column("sast_rule_ids")

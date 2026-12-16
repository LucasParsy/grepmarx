"""triage history and comments of findings

TriageEvent records each change of a finding's triage status (author, old and new status,
reason, batch of a bulk change); FindingComment holds comments on findings. Both keep the
author's name, so they stay readable once the user is deleted. Finding gets agent_triaged
(its status was last set by an agent).

Existing data: findings keep their status; their history starts empty (earlier changes
weren't recorded) and agent_triaged is false.

Revision ID: 0005_triage_history
Revises: 0004_finding_lifecycle
Create Date: 2026-12-16 15:00:00.000000

"""

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "0005_triage_history"
down_revision = "0004_finding_lifecycle"
branch_labels = None
depends_on = None


def author_and_finding_columns(table: str) -> list:
    """Columns shared by both tables: finding, date and author."""
    return [
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("finding_id", sa.Integer(), nullable=False),
        sa.Column("created_on", sa.DateTime(), nullable=False),
        sa.Column("by_agent", sa.Boolean(), nullable=False),
        sa.Column("author_id", sa.Integer(), nullable=True),
        sa.Column("author_name", sa.String(), nullable=False),
        sa.ForeignKeyConstraint(
            ["author_id"], ["User.id"], name=f"fk_{table.lower()}_author", ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"], ["Finding.id"], name=f"fk_{table.lower()}_finding", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    ]


def upgrade() -> None:
    op.create_table(
        "TriageEvent",
        *author_and_finding_columns("TriageEvent"),
        sa.Column("old_status", sa.Integer(), nullable=False),
        sa.Column("new_status", sa.Integer(), nullable=False),
        sa.Column("reason", sa.String(), nullable=True),
        sa.Column("batch_id", sa.String(), nullable=True),
    )
    op.create_table(
        "FindingComment",
        *author_and_finding_columns("FindingComment"),
        sa.Column("text", sa.String(), nullable=False),
    )
    # Server default for the existing rows only (the models set the value)
    with op.batch_alter_table("Finding", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("agent_triaged", sa.Boolean(), nullable=False, server_default=sa.false())
        )
    with op.batch_alter_table("Finding", schema=None) as batch_op:
        batch_op.alter_column("agent_triaged", server_default=None)


def downgrade() -> None:
    with op.batch_alter_table("Finding", schema=None) as batch_op:
        batch_op.drop_column("agent_triaged")
    op.drop_table("FindingComment")
    op.drop_table("TriageEvent")

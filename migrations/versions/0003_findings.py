"""findings: Finding (per project, fingerprint, triage status) 1-n Detection (per analysis)

SAST results were Vulnerability (one rule in one analysis) 1-n Occurence 1-1 Position,
1-n DataflowPosition, with the triage status on each occurence. Now:
- Finding: one SAST issue of a project, identified by a fingerprint (tool, rule id, file
  path, normalized matched code, rank among identical matches), holding the triage status
  so that it carries over to the later scans detecting it again;
- Detection: where one analysis found a finding (position, matched lines, taint trace as
  a JSON list), attached to the analysis' Vulnerability (rule metadata) as occurences were.

Existing occurences are converted: each one becomes a Detection (same id) of the Finding
of its fingerprint; occurences of several analyses with the same fingerprint share one
Finding, whose status is the one of the latest analysis. The matched code is read in the
snapshot's extracted sources (data/projects/<p>/snapshots/<s>/extract/, relative to the
working directory, as the application lays them out); when the file isn't there, the
occurence's matched lines are used instead. Taint traces get their step kinds from their
order (source, through..., sink). Not converted in offline (--sql) mode.

The downgrade converts detections back into occurences (status of their finding).

Revision ID: 0003_findings
Revises: 0002_snapshots
Create Date: 2026-12-15 20:00:00.000000

"""

import logging
import os
from collections import defaultdict
from hashlib import sha256

import sqlalchemy as sa
from alembic import context, op

# revision identifiers, used by Alembic.
revision = "0003_findings"
down_revision = "0002_snapshots"
branch_labels = None
depends_on = None

logger = logging.getLogger("alembic.runtime.migration")

PROJECTS_PATH = os.path.join("data", "projects")
TO_REVIEW = 0

finding_table = sa.table(
    "Finding",
    sa.column("id", sa.Integer),
    sa.column("project_id", sa.Integer),
    sa.column("fingerprint", sa.String),
    sa.column("tool", sa.String),
    sa.column("rule_id", sa.String),
    sa.column("file_path", sa.String),
    sa.column("status", sa.Integer),
)
detection_table = sa.table(
    "Detection",
    sa.column("id", sa.Integer),
    sa.column("vulnerability_id", sa.Integer),
    sa.column("finding_id", sa.Integer),
    sa.column("line_start", sa.Integer),
    sa.column("line_end", sa.Integer),
    sa.column("column_start", sa.Integer),
    sa.column("column_end", sa.Integer),
    sa.column("snippet", sa.String),
    sa.column("dataflow", sa.JSON),
)
occurence_table = sa.table(
    "Occurence",
    sa.column("id", sa.Integer),
    sa.column("vulnerability_id", sa.Integer),
    sa.column("match_string", sa.String),
    sa.column("file_path", sa.String),
    sa.column("status", sa.Integer),
)
position_table = sa.table(
    "Position",
    sa.column("occurence_id", sa.Integer),
    sa.column("line_start", sa.Integer),
    sa.column("line_end", sa.Integer),
    sa.column("column_start", sa.Integer),
    sa.column("column_end", sa.Integer),
)
dataflow_table = sa.table(
    "DataflowPosition",
    sa.column("id", sa.Integer),
    sa.column("occurence_id", sa.Integer),
    sa.column("content", sa.String),
    sa.column("line_start", sa.Integer),
    sa.column("line_end", sa.Integer),
    sa.column("column_start", sa.Integer),
    sa.column("column_end", sa.Integer),
)


# Fingerprint, as app.analysis.detections computes it at this revision (copied: the
# migration must keep producing these values whatever the application's code becomes).


def matched_code(
    source: bytes, line_start: int, col_start: int, line_end: int, col_end: int
) -> str:
    lines = source.split(b"\n")
    if line_start < 1 or line_start > len(lines):
        return ""
    if line_start == line_end:
        code = lines[line_start - 1][col_start - 1 : col_end - 1]
    else:
        code = b"\n".join(
            [lines[line_start - 1][col_start - 1 :]]
            + lines[line_start : line_end - 1]
            + [lines[line_end - 1][: col_end - 1] if line_end <= len(lines) else b""]
        )
    return code.decode("utf-8", errors="replace")


def normalize_code(code: str) -> str:
    return " ".join(code.split())


def fingerprint(tool: str, rule_id: str, file_path: str, code: str, index: int) -> str:
    key = "\x1f".join((tool, rule_id, file_path, code, str(index)))
    return sha256(key.encode()).hexdigest()


def read_source(path: str, cache: dict[str, bytes | None]) -> bytes | None:
    if path not in cache:
        try:
            with open(path, "rb") as f:
                cache[path] = f.read()
        except OSError:
            cache[path] = None
    return cache[path]


def dataflow_kinds(count: int) -> list[str]:
    """Kinds of the steps of a trace stored as source, intermediate variables, sink."""
    if count < 2:
        return [""] * count
    return ["source"] + ["through"] * (count - 2) + ["sink"]


def reset_sequence(table: str) -> None:
    """After inserts with explicit ids, PostgreSQL's id sequence must follow."""
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            sa.text(
                f"SELECT setval(pg_get_serial_sequence('\"{table}\"', 'id'), "
                f'COALESCE((SELECT MAX(id) FROM "{table}"), 0) + 1, false)'
            )
        )


def convert_occurences() -> None:
    if context.is_offline_mode():
        logger.warning("Offline mode: SAST results are not converted into findings")
        return
    bind = op.get_bind()
    rows = bind.execute(
        sa.text(
            "SELECT o.id, o.vulnerability_id, o.match_string, o.file_path, o.status, "
            "p.line_start, p.line_end, p.column_start, p.column_end, "
            "v.title, v.analysis_id, s.project_id, s.id "
            'FROM "Occurence" o '
            'JOIN "Vulnerability" v ON v.id = o.vulnerability_id '
            'JOIN "Analysis" a ON a.id = v.analysis_id '
            'JOIN "Snapshot" s ON s.id = a.snapshot_id '
            'LEFT JOIN "Position" p ON p.occurence_id = o.id '
            "ORDER BY a.id, o.id"
        )
    ).all()
    traces: dict[int, list[dict]] = defaultdict(list)
    for step in bind.execute(sa.select(dataflow_table).order_by(dataflow_table.c.id)).mappings():
        traces[step["occurence_id"]].append(
            {
                "content": step["content"] or "",
                "line_start": step["line_start"] or 0,
                "line_end": step["line_end"] or 0,
                "column_start": step["column_start"] or 0,
                "column_end": step["column_end"] or 0,
            }
        )
    # Fingerprint each occurence: identical matches are numbered within their analysis
    sources: dict[str, bytes | None] = {}
    groups: dict[tuple, list] = defaultdict(list)
    for row in rows:
        (_, _, match_string, file_path, _, line_start, line_end, col_start, col_end) = row[:9]
        title, analysis_id, project_id, snapshot_id = row[9:]
        path = os.path.join(
            PROJECTS_PATH, str(project_id), "snapshots", str(snapshot_id), "extract", file_path
        )
        source = read_source(path, sources) if line_start is not None else None
        code = (
            matched_code(source, line_start, col_start, line_end, col_end)
            if source is not None
            else match_string or ""
        )
        key = (analysis_id, project_id, title, file_path, normalize_code(code))
        groups[key].append(row)
    findings: dict[tuple[int, str], int] = {}
    detections = []
    for (_, project_id, title, file_path, code), group in groups.items():
        group.sort(key=lambda r: (r[5] or 0, r[7] or 0))
        for index, row in enumerate(group):
            occurence_id, vulnerability_id, match_string, _, status = row[:5]
            line_start, line_end, col_start, col_end = row[5:9]
            fp = fingerprint("opengrep", title, file_path, code, index)
            status = status if status is not None else TO_REVIEW
            finding_id = findings.get((project_id, fp))
            if finding_id is None:
                finding_id = bind.execute(
                    finding_table.insert()
                    .values(
                        project_id=project_id,
                        fingerprint=fp,
                        tool="opengrep",
                        rule_id=title,
                        file_path=file_path,
                        status=status,
                    )
                    .returning(finding_table.c.id)
                ).scalar_one()
                findings[(project_id, fp)] = finding_id
            else:
                # Analyses come in id order: the latest one's status wins
                bind.execute(
                    finding_table.update()
                    .where(finding_table.c.id == finding_id)
                    .values(status=status)
                )
            trace = traces.get(occurence_id, [])
            for step, kind in zip(trace, dataflow_kinds(len(trace)), strict=True):
                step["kind"] = kind
            detections.append(
                {
                    "id": occurence_id,
                    "vulnerability_id": vulnerability_id,
                    "finding_id": finding_id,
                    "line_start": line_start or 0,
                    "line_end": line_end or 0,
                    "column_start": col_start or 0,
                    "column_end": col_end or 0,
                    "snippet": match_string,
                    "dataflow": trace,
                }
            )
    if detections:
        bind.execute(detection_table.insert(), detections)
    reset_sequence("Detection")
    logger.info(
        "%i occurence(s) converted into detections of %i finding(s)", len(detections), len(findings)
    )


def upgrade() -> None:
    op.create_table(
        "Finding",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("fingerprint", sa.String(), nullable=False),
        sa.Column("tool", sa.String(), nullable=False),
        sa.Column("rule_id", sa.String(), nullable=False),
        sa.Column("file_path", sa.String(), nullable=False),
        sa.Column("status", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["Project.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "fingerprint", name="uq_finding_project_fingerprint"),
    )
    op.create_table(
        "Detection",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("vulnerability_id", sa.Integer(), nullable=False),
        sa.Column("finding_id", sa.Integer(), nullable=False),
        sa.Column("line_start", sa.Integer(), nullable=False),
        sa.Column("line_end", sa.Integer(), nullable=False),
        sa.Column("column_start", sa.Integer(), nullable=False),
        sa.Column("column_end", sa.Integer(), nullable=False),
        sa.Column("snippet", sa.String(), nullable=True),
        sa.Column("dataflow", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["Finding.id"]),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["Vulnerability.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    convert_occurences()
    op.drop_table("DataflowPosition")
    op.drop_table("Position")
    op.drop_table("Occurence")


def downgrade() -> None:
    op.create_table(
        "Occurence",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("vulnerability_id", sa.Integer(), nullable=False),
        sa.Column("match_string", sa.String(), nullable=True),
        sa.Column("file_path", sa.String(), nullable=False),
        sa.Column("status", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["Vulnerability.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "Position",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("occurence_id", sa.Integer(), nullable=True),
        sa.Column("line_start", sa.Integer(), nullable=True),
        sa.Column("line_end", sa.Integer(), nullable=True),
        sa.Column("column_start", sa.Integer(), nullable=True),
        sa.Column("column_end", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(["occurence_id"], ["Occurence.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "DataflowPosition",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("occurence_id", sa.Integer(), nullable=True),
        sa.Column("content", sa.String(), nullable=True),
        sa.Column("line_start", sa.Integer(), nullable=True),
        sa.Column("line_end", sa.Integer(), nullable=True),
        sa.Column("column_start", sa.Integer(), nullable=True),
        sa.Column("column_end", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(["occurence_id"], ["Occurence.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    if not context.is_offline_mode():
        bind = op.get_bind()
        rows = bind.execute(
            sa.select(detection_table, finding_table.c.file_path, finding_table.c.status)
            .join(finding_table, finding_table.c.id == detection_table.c.finding_id)
            .order_by(detection_table.c.id)
        ).mappings()
        occurences, positions, steps = [], [], []
        for row in rows:
            occurences.append(
                {
                    "id": row["id"],
                    "vulnerability_id": row["vulnerability_id"],
                    "match_string": row["snippet"],
                    "file_path": row["file_path"],
                    "status": row["status"],
                }
            )
            positions.append(
                {
                    "occurence_id": row["id"],
                    "line_start": row["line_start"],
                    "line_end": row["line_end"],
                    "column_start": row["column_start"],
                    "column_end": row["column_end"],
                }
            )
            for step in row["dataflow"] or []:
                steps.append(
                    {
                        "occurence_id": row["id"],
                        "content": step.get("content"),
                        "line_start": step.get("line_start"),
                        "line_end": step.get("line_end"),
                        "column_start": step.get("column_start"),
                        "column_end": step.get("column_end"),
                    }
                )
        for table, values in (
            (occurence_table, occurences),
            (position_table, positions),
            (dataflow_table, steps),
        ):
            if values:
                bind.execute(table.insert(), values)
        reset_sequence("Occurence")
    op.drop_table("Detection")
    op.drop_table("Finding")

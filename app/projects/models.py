"""
Copyright (c) 2021 - present Orange Cyberdefense
"""

import os
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app import db
from app.constants import EXTRACT_FOLDER_NAME, PROJECTS_SRC_PATH, SNAPSHOTS_FOLDER, STATUS_NEW

if TYPE_CHECKING:
    from app.analysis.models import Analysis, Finding
    from app.base.models import Team, User


class Project(db.Model):
    """A codebase followed over time: each upload of its sources is a Snapshot.

    ``occurences_count`` and ``risk_level`` summarize the latest analysis of the latest
    snapshot (computed when a scan ends), so the projects list needs no extra query.
    """

    __tablename__ = "Project"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str | None]
    occurences_count: Mapped[int | None] = mapped_column(default=0)
    risk_level: Mapped[int | None] = mapped_column(default=0)
    creator_id: Mapped[int] = mapped_column(ForeignKey("User.id"))
    creator: Mapped[User] = relationship(back_populates="projects")
    snapshots: Mapped[list[Snapshot]] = relationship(
        back_populates="project",
        order_by="Snapshot.id",
        cascade="all, delete-orphan",
    )
    findings: Mapped[list[Finding]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    teams: Mapped[list[Team]] = relationship(secondary="team_projets", back_populates="projects")

    def __repr__(self) -> str:
        return f"<Project {self.id}>"

    @property
    def path(self) -> str:
        """Folder holding the project's files, relative to the working directory."""
        return os.path.join(PROJECTS_SRC_PATH, str(self.id))

    @property
    def latest_snapshot(self) -> Snapshot | None:
        return self.snapshots[-1] if self.snapshots else None

    @property
    def latest_analysis(self) -> Analysis | None:
        """Latest analysis of the latest snapshot (None before the first scan)."""
        snapshot = self.latest_snapshot
        return snapshot.latest_analysis if snapshot else None

    @property
    def status(self) -> int:
        """Status of the latest analysis; STATUS_NEW when the project was never scanned."""
        analysis = self.latest_analysis
        return analysis.status if analysis else STATUS_NEW

    @property
    def error_message(self) -> str | None:
        """Error or warnings of the latest analysis."""
        analysis = self.latest_analysis
        return analysis.error_message if analysis else None


class Snapshot(db.Model):
    """One upload of a project's sources, scanned by one or more analyses.

    Files live in ``data/projects/<project id>/snapshots/<snapshot id>/``: the uploaded
    archive under its original name and the extracted sources in ``extract/``.
    ``commit_sha`` identifies snapshots taken from a git repository (NULL for archives).
    """

    __tablename__ = "Snapshot"

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("Project.id"))
    project: Mapped[Project] = relationship(back_populates="snapshots")
    created_on: Mapped[datetime] = mapped_column(default=datetime.now)
    creator_id: Mapped[int | None] = mapped_column(ForeignKey("User.id"))
    creator: Mapped[User | None] = relationship()
    archive_filename: Mapped[str | None]
    archive_sha256sum: Mapped[str | None]
    commit_sha: Mapped[str | None]
    lines_count: Mapped[ProjectLinesCount | None] = relationship(
        back_populates="snapshot", cascade="all, delete-orphan"
    )
    analyses: Mapped[list[Analysis]] = relationship(
        back_populates="snapshot",
        order_by="Analysis.id",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return f"<Snapshot {self.id} of project {self.project_id}>"

    @property
    def latest_analysis(self) -> Analysis | None:
        return self.analyses[-1] if self.analyses else None

    @property
    def path(self) -> str:
        """Folder holding the snapshot's files, relative to the working directory."""
        return os.path.join(self.project.path, SNAPSHOTS_FOLDER, str(self.id))

    @property
    def extract_path(self) -> str:
        """Extracted sources."""
        return os.path.join(self.path, EXTRACT_FOLDER_NAME)

    @property
    def archive_path(self) -> str:
        """Uploaded archive."""
        return os.path.join(self.path, self.archive_filename)


class ProjectLinesCount(db.Model):
    __tablename__ = "ProjectLinesCount"

    id: Mapped[int] = mapped_column(primary_key=True)
    total_file_count: Mapped[int | None]
    total_line_count: Mapped[int | None]
    total_blank_count: Mapped[int | None]
    total_comment_count: Mapped[int | None]
    total_code_count: Mapped[int | None]
    total_complexity_count: Mapped[int | None]
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("Snapshot.id"))
    snapshot: Mapped[Snapshot] = relationship(back_populates="lines_count")
    language_lines_counts: Mapped[list[LanguageLinesCount]] = relationship(
        back_populates="project_lines_count", cascade="all, delete-orphan"
    )


class LanguageLinesCount(db.Model):
    __tablename__ = "LanguageLinesCount"

    id: Mapped[int] = mapped_column(primary_key=True)
    language: Mapped[str | None]
    file_count: Mapped[int | None]
    line_count: Mapped[int | None]
    blank_count: Mapped[int | None]
    comment_count: Mapped[int | None]
    code_count: Mapped[int | None]
    complexity_count: Mapped[int | None]
    project_lines_count_id: Mapped[int] = mapped_column(ForeignKey("ProjectLinesCount.id"))
    project_lines_count: Mapped[ProjectLinesCount] = relationship(
        back_populates="language_lines_counts"
    )

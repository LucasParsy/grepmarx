# -*- encoding: utf-8 -*-
"""
Copyright (c) 2021 - present Orange Cyberdefense
"""

import os
from datetime import datetime

from sqlalchemy import Column, DateTime, Integer, String
from sqlalchemy.sql.schema import ForeignKey

from app import db
from app.constants import EXTRACT_FOLDER_NAME, PROJECTS_SRC_PATH, SNAPSHOTS_FOLDER, STATUS_NEW


class Project(db.Model):
    """A codebase followed over time: each upload of its sources is a Snapshot.

    ``occurences_count`` and ``risk_level`` summarize the latest analysis of the latest
    snapshot (computed when a scan ends), so the projects list needs no extra query.
    """

    __tablename__ = "Project"

    id = Column(Integer, primary_key=True)
    name = Column(String)
    occurences_count = Column(Integer, default=0)
    risk_level = Column(Integer, default=0)
    creator_id = db.Column(db.Integer, db.ForeignKey("User.id"), nullable=False)
    creator = db.relationship("User", backref=db.backref("projects", lazy=True))
    snapshots = db.relationship(
        "Snapshot",
        back_populates="project",
        order_by="Snapshot.id",
        cascade="all, delete-orphan",
    )

    def __repr__(self):
        return f"<Project {self.id}>"

    @property
    def path(self) -> str:
        """Folder holding the project's files, relative to the working directory."""
        return os.path.join(PROJECTS_SRC_PATH, str(self.id))

    @property
    def latest_snapshot(self) -> "Snapshot | None":
        return self.snapshots[-1] if self.snapshots else None

    @property
    def latest_analysis(self):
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

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("Project.id"), nullable=False)
    project = db.relationship("Project", back_populates="snapshots")
    created_on = Column(DateTime, nullable=False, default=datetime.now)
    creator_id = Column(Integer, ForeignKey("User.id"), nullable=True)
    creator = db.relationship("User")
    archive_filename = Column(String)
    archive_sha256sum = Column(String)
    commit_sha = Column(String)
    lines_count = db.relationship(
        "ProjectLinesCount",
        uselist=False,
        back_populates="snapshot",
        cascade="all, delete-orphan",
    )
    analyses = db.relationship(
        "Analysis",
        back_populates="snapshot",
        order_by="Analysis.id",
        cascade="all, delete-orphan",
    )

    def __repr__(self):
        return f"<Snapshot {self.id} of project {self.project_id}>"

    @property
    def latest_analysis(self):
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

    id = Column("id", Integer, primary_key=True)
    total_file_count = Column(Integer)
    total_line_count = Column(Integer)
    total_blank_count = Column(Integer)
    total_comment_count = Column(Integer)
    total_code_count = Column(Integer)
    total_complexity_count = Column(Integer)
    snapshot_id = Column(Integer, ForeignKey("Snapshot.id"), nullable=False)
    snapshot = db.relationship("Snapshot", back_populates="lines_count")


class LanguageLinesCount(db.Model):

    __tablename__ = "LanguageLinesCount"

    id = Column("id", Integer, primary_key=True)
    language = Column(String)
    file_count = Column(Integer)
    line_count = Column(Integer)
    blank_count = Column(Integer)
    comment_count = Column(Integer)
    code_count = Column(Integer)
    complexity_count = Column(Integer)
    project_lines_count_id = Column(
        Integer, ForeignKey("ProjectLinesCount.id"), nullable=False
    )
    project_lines_count = db.relationship(
        "ProjectLinesCount",
        backref=db.backref(
            "language_lines_counts", lazy=True, cascade="all, delete-orphan"
        ),
    )

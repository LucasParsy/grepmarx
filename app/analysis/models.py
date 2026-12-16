"""
Copyright (c) 2021 - present Orange Cyberdefense
"""

import os
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import JSON, ForeignKey, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app import db
from app.constants import (
    ANALYSES_FOLDER,
    ANALYSIS_RULES_FOLDER,
    EXPORT_FOLDER_NAME,
    FINDING_NEW,
    RESULT_FOLDER,
    SCAN_LOG_FILENAME,
    STATUS_NEW,
    TO_REVIEW,
)
from app.rules.models import analysis_to_rule_pack_association_table

if TYPE_CHECKING:
    from app.base.models import User
    from app.projects.models import Project, Snapshot
    from app.rules.models import RulePack


class Analysis(db.Model):
    """One scan run of a snapshot (SAST, SCA and/or AppInspector) and its results.

    ``error_message`` holds the error of a failed scan, or the warnings of a finished but
    incomplete one (eg. timed-out opengrep chunks). Files live in the snapshot's
    ``analyses/<analysis id>/`` folder: tool reports, the copied rules, exports, scan log.
    """

    __tablename__ = "Analysis"

    id: Mapped[int] = mapped_column(primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("Snapshot.id"))
    snapshot: Mapped[Snapshot] = relationship(back_populates="analyses")
    status: Mapped[int] = mapped_column(default=STATUS_NEW)
    error_message: Mapped[str | None]
    appinspector: Mapped[AppInspector | None] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )
    progress: Mapped[int | None]
    progress_updated_on: Mapped[datetime | None]
    started_on: Mapped[datetime | None]
    finished_on: Mapped[datetime | None]
    rule_packs: Mapped[list[RulePack]] = relationship(
        secondary=analysis_to_rule_pack_association_table, back_populates="analyzes"
    )
    ignore_paths: Mapped[str | None]
    ignore_filenames: Mapped[str | None]
    task_id: Mapped[str | None]
    # Ids of the rules SAST ran with (NULL: no SAST), and whether some files were left
    # unscanned (opengrep timeouts): what the analysis covers, to tell fixed findings
    sast_rule_ids: Mapped[list[str] | None] = mapped_column(JSON)
    sast_incomplete: Mapped[bool] = mapped_column(default=False)
    # Findings first detected by this analysis, and findings it no longer detects
    # (app.analysis.lifecycle; NULL while the analysis runs)
    new_findings_count: Mapped[int | None]
    fixed_findings_count: Mapped[int | None]
    vulnerabilities: Mapped[list[Vulnerability]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )
    vulnerable_dependencies: Mapped[list[VulnerableDependency]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )

    @property
    def project(self) -> Project:
        return self.snapshot.project

    @property
    def path(self) -> str:
        """Folder holding the analysis' files, relative to the working directory."""
        return os.path.join(self.snapshot.path, ANALYSES_FOLDER, str(self.id))

    @property
    def reports_path(self) -> str:
        """Tool reports (opengrep, depscan, AppInspector) and SARIF / text exports."""
        return os.path.join(self.path, RESULT_FOLDER)

    @property
    def rules_path(self) -> str:
        """Copy of the rules selected for the scan, removed when the scan ends."""
        return os.path.join(self.path, ANALYSIS_RULES_FOLDER)

    @property
    def exports_path(self) -> str:
        """Generated XLSX exports."""
        return os.path.join(self.path, EXPORT_FOLDER_NAME)

    @property
    def log_path(self) -> str:
        """Scan log."""
        return os.path.join(self.path, SCAN_LOG_FILENAME)


class Vulnerability(db.Model):
    """Results of one rule in one analysis: the rule's metadata as scanned (title is the
    rule id) and its detections."""

    __tablename__ = "Vulnerability"

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("Analysis.id"))
    analysis: Mapped[Analysis] = relationship(back_populates="vulnerabilities")
    title: Mapped[str]
    severity: Mapped[str]
    impact: Mapped[str | None]
    likelihood: Mapped[str | None]
    confidence: Mapped[str | None]
    description: Mapped[str | None]
    cwe: Mapped[str | None]
    owasp: Mapped[str | None]
    references: Mapped[str | None]
    detections: Mapped[list[Detection]] = relationship(
        back_populates="vulnerability",
        order_by="Detection.id",
        cascade="all, delete-orphan",
    )


class Finding(db.Model):
    """A SAST issue of a project, followed across its analyses by its fingerprint."""

    __tablename__ = "Finding"
    __table_args__ = (
        UniqueConstraint("project_id", "fingerprint", name="uq_finding_project_fingerprint"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("Project.id"))
    project: Mapped[Project] = relationship(back_populates="findings")
    fingerprint: Mapped[str]
    tool: Mapped[str]
    rule_id: Mapped[str]
    file_path: Mapped[str]
    status: Mapped[int] = mapped_column(default=TO_REVIEW["id"])
    # Lifecycle (app.analysis.lifecycle): state, and the analyses that first / last detected
    # the finding and that found it fixed
    state: Mapped[str] = mapped_column(default=FINDING_NEW)
    first_seen_analysis_id: Mapped[int | None] = mapped_column(
        ForeignKey("Analysis.id", ondelete="SET NULL")
    )
    last_seen_analysis_id: Mapped[int | None] = mapped_column(
        ForeignKey("Analysis.id", ondelete="SET NULL")
    )
    fixed_in_analysis_id: Mapped[int | None] = mapped_column(
        ForeignKey("Analysis.id", ondelete="SET NULL")
    )
    # The latest status change came from an agent (cleared when a user sets the status)
    agent_triaged: Mapped[bool] = mapped_column(default=False)
    detections: Mapped[list[Detection]] = relationship(back_populates="finding")
    triage_events: Mapped[list[TriageEvent]] = relationship(
        back_populates="finding", order_by="TriageEvent.id", cascade="all, delete-orphan"
    )
    comments: Mapped[list[FindingComment]] = relationship(
        back_populates="finding", order_by="FindingComment.id", cascade="all, delete-orphan"
    )


class TriageEvent(db.Model):
    """A change of a finding's triage status."""

    __tablename__ = "TriageEvent"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("Finding.id", ondelete="CASCADE"))
    finding: Mapped[Finding] = relationship(back_populates="triage_events")
    created_on: Mapped[datetime] = mapped_column(default=datetime.now)
    by_agent: Mapped[bool] = mapped_column(default=False)  # an agent acting for the author
    author_id: Mapped[int | None] = mapped_column(ForeignKey("User.id", ondelete="SET NULL"))
    author: Mapped[User | None] = relationship()
    author_name: Mapped[str]
    old_status: Mapped[int]
    new_status: Mapped[int]
    reason: Mapped[str | None]
    batch_id: Mapped[str | None]


class FindingComment(db.Model):
    """A comment on a finding (app.analysis.triage.add_comment()); authors as TriageEvent."""

    __tablename__ = "FindingComment"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("Finding.id", ondelete="CASCADE"))
    finding: Mapped[Finding] = relationship(back_populates="comments")
    created_on: Mapped[datetime] = mapped_column(default=datetime.now)
    by_agent: Mapped[bool] = mapped_column(default=False)  # an agent acting for the author
    author_id: Mapped[int | None] = mapped_column(ForeignKey("User.id", ondelete="SET NULL"))
    author: Mapped[User | None] = relationship()
    author_name: Mapped[str]
    text: Mapped[str]


class Detection(db.Model):
    """One location where an analysis found a finding: position, matched source lines and taint trace"""

    __tablename__ = "Detection"

    id: Mapped[int] = mapped_column(primary_key=True)
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("Vulnerability.id"))
    vulnerability: Mapped[Vulnerability] = relationship(back_populates="detections")
    finding_id: Mapped[int] = mapped_column(ForeignKey("Finding.id"))
    finding: Mapped[Finding] = relationship(back_populates="detections")
    line_start: Mapped[int]
    line_end: Mapped[int]
    column_start: Mapped[int]
    column_end: Mapped[int]
    snippet: Mapped[str | None]
    # Taint trace steps (app.analysis.detections.DataflowStep as dicts)
    dataflow: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)

    @property
    def file_path(self) -> str:
        return self.finding.file_path

    @property
    def status(self) -> int:
        """Triage status of the finding."""
        return self.finding.status


class VulnerableDependency(db.Model):
    __tablename__ = "VulnerableDependency"

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("Analysis.id"))
    analysis: Mapped[Analysis] = relationship(back_populates="vulnerable_dependencies")
    common_id: Mapped[str]
    bom_ref: Mapped[str]
    pkg_type: Mapped[str]
    pkg_ref: Mapped[str]
    pkg_name: Mapped[str]
    dependency_tree: Mapped[str | None]
    source: Mapped[str]
    severity: Mapped[str]
    cvss_score: Mapped[str | None]
    cvss_version: Mapped[str | None]
    cwes: Mapped[str | None]
    description: Mapped[str | None]
    recommendation: Mapped[str | None]
    version: Mapped[str]
    fix_version: Mapped[str | None]
    prioritized: Mapped[bool | None]
    vendor_confirmed: Mapped[bool | None]
    direct_usage: Mapped[bool | None]
    distro_specific: Mapped[bool | None]
    direct_dep: Mapped[bool | None]
    known_exploit: Mapped[bool | None]
    exploitable: Mapped[bool | None]
    flagged_weakness: Mapped[bool | None]
    suppress_for_containers: Mapped[bool | None]
    uninstall_candidate: Mapped[bool | None]
    indirect_dependency: Mapped[bool | None]
    local_install: Mapped[bool | None]
    reachable_Bounty_target: Mapped[bool | None]
    bug_Bounty_target: Mapped[bool | None]
    has_PoC: Mapped[bool | None]
    reachable: Mapped[bool | None]
    reachable_and_Exploitable: Mapped[bool | None]
    malicious: Mapped[bool | None]
    source_files: Mapped[str | None]
    advisories: Mapped[list[VulnerableDependencyReference]] = relationship(
        back_populates="vulnerable_dependency", cascade="all, delete-orphan"
    )


class VulnerableDependencyReference(db.Model):
    __tablename__ = "VulnerableDependencyReference"

    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str | None]
    url: Mapped[str | None]
    vulnerable_dependency_id: Mapped[int | None] = mapped_column(
        ForeignKey("VulnerableDependency.id")
    )
    vulnerable_dependency: Mapped[VulnerableDependency | None] = relationship(
        back_populates="advisories"
    )


class AppInspector(db.Model):
    __tablename__ = "AppInspector"

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("Analysis.id"))
    analysis: Mapped[Analysis] = relationship(back_populates="appinspector")
    match: Mapped[list[Match]] = relationship(
        back_populates="appinspector", cascade="all, delete-orphan"
    )


class Match(db.Model):
    __tablename__ = "Match"

    id: Mapped[int] = mapped_column(primary_key=True)
    app_inspector_id: Mapped[int] = mapped_column(ForeignKey("AppInspector.id"))
    appinspector: Mapped[AppInspector] = relationship(back_populates="match")
    title: Mapped[str]
    description: Mapped[str | None]
    pattern: Mapped[str | None]
    language: Mapped[str | None]
    filename: Mapped[str | None]
    tags: Mapped[str | None]
    tag: Mapped[list[InspectorTag]] = relationship(
        back_populates="match", cascade="all, delete-orphan"
    )


class InspectorTag(db.Model):
    __tablename__ = "InspectorTag"

    id: Mapped[int] = mapped_column(primary_key=True)
    match_id: Mapped[int] = mapped_column(ForeignKey("Match.id"))
    match: Mapped[Match] = relationship(back_populates="tag")
    excerpt: Mapped[str | None]
    filename: Mapped[str | None]
    severity: Mapped[str]
    start_column: Mapped[int | None]
    start_line: Mapped[int | None]
    end_column: Mapped[int | None]
    end_line: Mapped[int | None]

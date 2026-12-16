"""
Copyright (c) 2021 - present Orange Cyberdefense
"""

import os

from sqlalchemy import JSON, Boolean, Column, ForeignKey, Integer, String, UniqueConstraint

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


class Analysis(db.Model):
    """One scan run of a snapshot (SAST, SCA and/or AppInspector) and its results.

    ``error_message`` holds the error of a failed scan, or the warnings of a finished but
    incomplete one (eg. timed-out opengrep chunks). Files live in the snapshot's
    ``analyses/<analysis id>/`` folder: tool reports, the copied rules, exports, scan log.
    """

    __tablename__ = "Analysis"

    id = Column(Integer, primary_key=True)
    snapshot_id = db.Column(db.Integer, db.ForeignKey("Snapshot.id"), nullable=False)
    snapshot = db.relationship("Snapshot", back_populates="analyses")
    status = Column(Integer, nullable=False, default=STATUS_NEW)
    error_message = Column(String)
    appinspector = db.relationship(
        "AppInspector",
        uselist=False,
        back_populates="analysis",
        cascade="all, delete-orphan",
    )
    progress = db.Column(Integer)
    progress_updated_on = db.Column(db.DateTime())
    started_on = db.Column(db.DateTime())
    finished_on = db.Column(db.DateTime())
    rule_packs = db.relationship(
        "RulePack",
        secondary=analysis_to_rule_pack_association_table,
        back_populates="analyzes",
    )
    ignore_paths = Column(String)
    ignore_filenames = Column(String)
    task_id = Column(String)
    # Ids of the rules SAST ran with (NULL: no SAST), and whether some files were left
    # unscanned (opengrep timeouts): what the analysis covers, to tell fixed findings
    sast_rule_ids = Column(JSON)
    sast_incomplete = Column(Boolean, nullable=False, default=False)
    # Findings first detected by this analysis, and findings it no longer detects
    # (app.analysis.lifecycle; NULL while the analysis runs)
    new_findings_count = Column(Integer)
    fixed_findings_count = Column(Integer)

    @property
    def project(self):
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
        """Copy of the rules selected for the scan."""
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

    id = Column(Integer, primary_key=True)
    analysis_id = db.Column(db.Integer, db.ForeignKey("Analysis.id"), nullable=False)
    analysis = db.relationship(
        "Analysis",
        backref=db.backref("vulnerabilities", lazy=True, cascade="all, delete-orphan"),
    )
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    impact = Column(String)
    likelihood = Column(String)
    confidence = Column(String)
    description = Column(String)
    cwe = Column(String)
    owasp = Column(String)
    references = Column(String)
    detections = db.relationship(
        "Detection",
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

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("Project.id"), nullable=False)
    project = db.relationship(
        "Project", backref=db.backref("findings", lazy=True, cascade="all, delete-orphan")
    )
    fingerprint = Column(String, nullable=False)
    tool = Column(String, nullable=False)
    rule_id = Column(String, nullable=False)
    file_path = Column(String, nullable=False)
    status = Column(Integer, nullable=False, default=TO_REVIEW["id"])
    # Lifecycle (app.analysis.lifecycle): state, and the analyses that first / last detected
    # the finding and that found it fixed
    state = Column(String, nullable=False, default=FINDING_NEW)
    first_seen_analysis_id = Column(Integer, ForeignKey("Analysis.id", ondelete="SET NULL"))
    last_seen_analysis_id = Column(Integer, ForeignKey("Analysis.id", ondelete="SET NULL"))
    fixed_in_analysis_id = Column(Integer, ForeignKey("Analysis.id", ondelete="SET NULL"))
    detections = db.relationship("Detection", back_populates="finding")


class Detection(db.Model):
    """One location where an analysis found a finding: position, matched source lines and taint trace"""

    __tablename__ = "Detection"

    id = Column(Integer, primary_key=True)
    vulnerability_id = Column(Integer, ForeignKey("Vulnerability.id"), nullable=False)
    vulnerability = db.relationship("Vulnerability", back_populates="detections")
    finding_id = Column(Integer, ForeignKey("Finding.id"), nullable=False)
    finding = db.relationship("Finding", back_populates="detections")
    line_start = Column(Integer, nullable=False)
    line_end = Column(Integer, nullable=False)
    column_start = Column(Integer, nullable=False)
    column_end = Column(Integer, nullable=False)
    snippet = Column(String)
    dataflow = Column(JSON, nullable=False, default=list)

    @property
    def file_path(self) -> str:
        return self.finding.file_path

    @property
    def status(self) -> int:
        """Triage status of the finding."""
        return self.finding.status


class VulnerableDependency(db.Model):
    __tablename__ = "VulnerableDependency"

    id = Column(Integer, primary_key=True)
    analysis_id = db.Column(db.Integer, db.ForeignKey("Analysis.id"), nullable=False)
    analysis = db.relationship(
        "Analysis",
        backref=db.backref("vulnerable_dependencies", lazy=True, cascade="all, delete-orphan"),
    )
    common_id = Column(String, nullable=False)
    bom_ref = Column(String, nullable=False)
    pkg_type = Column(String, nullable=False)
    pkg_ref = Column(String, nullable=False)
    pkg_name = Column(String, nullable=False)
    dependency_tree = Column(String)
    source = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    cvss_score = Column(String)
    cvss_version = Column(String)
    cwes = Column(String)
    description = Column(String)
    recommendation = Column(String)
    version = Column(String, nullable=False)
    fix_version = Column(String)
    prioritized = Column(Boolean)
    vendor_confirmed = Column(Boolean)
    direct_usage = Column(Boolean)
    distro_specific = Column(Boolean)
    direct_dep = Column(Boolean)
    known_exploit = Column(Boolean)
    exploitable = Column(Boolean)
    flagged_weakness = Column(Boolean)
    suppress_for_containers = Column(Boolean)
    uninstall_candidate = Column(Boolean)
    indirect_dependency = Column(Boolean)
    local_install = Column(Boolean)
    reachable_Bounty_target = Column(Boolean)
    bug_Bounty_target = Column(Boolean)
    has_PoC = Column(Boolean)
    reachable = Column(Boolean)
    reachable_and_Exploitable = Column(Boolean)
    malicious = Column(Boolean)
    source_files = Column(String)


class VulnerableDependencyReference(db.Model):
    __tablename__ = "VulnerableDependencyReference"

    id = Column(Integer, primary_key=True)
    title = Column(String)
    url = Column(String)
    vulnerable_dependency_id = db.Column(
        db.Integer, db.ForeignKey("VulnerableDependency.id"), nullable=True
    )
    vulnerable_dependency = db.relationship(
        "VulnerableDependency",
        backref=db.backref("advisories", lazy=True, cascade="all, delete-orphan"),
    )


class AppInspector(db.Model):
    __tablename__ = "AppInspector"

    id = Column(Integer, primary_key=True)
    analysis_id = db.Column(db.Integer, db.ForeignKey("Analysis.id"), nullable=False)
    analysis = db.relationship("Analysis", back_populates="appinspector")


class Match(db.Model):
    __tablename__ = "Match"
    id = Column(Integer, primary_key=True)
    app_inspector_id = db.Column(db.Integer, db.ForeignKey("AppInspector.id"), nullable=False)
    appinspector = db.relationship(
        "AppInspector",
        backref=db.backref("match", lazy=True, cascade="all, delete-orphan"),
    )
    title = Column(String, nullable=False)
    description = Column(String)
    pattern = Column(String)
    language = Column(String)
    filename = Column(String)
    tags = Column(String)


class InspectorTag(db.Model):
    __tablename__ = "InspectorTag"

    id = Column(Integer, primary_key=True)
    match_id = db.Column(db.Integer, db.ForeignKey("Match.id"), nullable=False)
    match = db.relationship(
        "Match",
        backref=db.backref("tag", lazy=True, cascade="all, delete-orphan"),
    )
    excerpt = Column(String)
    filename = Column(String)
    severity = Column(String, nullable=False)
    start_column = Column(Integer)
    start_line = Column(Integer)
    end_column = Column(Integer)
    end_line = Column(Integer)

# -*- encoding: utf-8 -*-
"""
Copyright (c) 2021 - present Orange Cyberdefense
"""

from flask_wtf import FlaskForm
from flask_wtf.file import FileAllowed, FileField, FileRequired
from wtforms import RadioField, SelectChoice, SelectField, StringField, SubmitField
from wtforms.validators import DataRequired


class ProjectForm(FlaskForm):
    name = StringField("Project name", id="project-name", validators=[DataRequired()])
    source_archive = FileField(
        "Source archive",
        id="project-source-archive",
        validators=[FileRequired(), FileAllowed(["zip"], "Zip archives only")],
    )
    team = SelectField("team", id="team")


class SnapshotForm(FlaskForm):
    """Upload of a new version of a project's sources."""

    source_archive = FileField(
        "Source archive",
        id="snapshot-source-archive",
        validators=[FileRequired(), FileAllowed(["zip"], "Zip archives only")],
    )


class ConfirmForm(FlaskForm):
    """Empty form: its CSRF token protects POST actions (deletions) sent from a page."""


class XLSExportForm(FlaskForm):
    choice = RadioField(
        "Filter findings to export",
        choices=[
            SelectChoice("only_confirmed", "Export only Confirmed vulnerabilities"),
            SelectChoice(
                "confirmed_and_undefined",
                "Export Confirmed and To review vulnerabilities",
            ),
            SelectChoice("all", "Export all vulnerabilities"),
        ],
        default="all",
    )
    submit = SubmitField("Submit")

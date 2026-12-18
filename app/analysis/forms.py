"""
Copyright (c) 2021 - present Orange Cyberdefense
"""

from flask_wtf import FlaskForm
from wtforms import SelectChoice, SelectField, SelectMultipleField, TextAreaField, widgets
from wtforms.fields.simple import HiddenField
from wtforms.validators import DataRequired, Length, Optional

from app.constants import FINDING_MAX_COMMENT_LENGTH, FINDING_MAX_REASON_LENGTH, IGNORE_LIST, STATUS


class MultiCheckboxField(SelectMultipleField):
    widget = widgets.ListWidget(prefix_label=False)
    option_widget = widgets.CheckboxInput()


class ScanForm(FlaskForm):
    project_id = HiddenField("Project id", id="scan-project-id", validators=[DataRequired()])
    ignore_filenames = TextAreaField("Ignore files", id="scan-ignore-files", default=IGNORE_LIST)
    rule_packs = MultiCheckboxField("Rule packs", coerce=int)
    scans = MultiCheckboxField("Scans", id="scans")
    exports = MultiCheckboxField("Exports", id="exports")


class MarkdownDependenciesForm(FlaskForm):
    analysis_id = HiddenField("Analysis id", id="analysis-id", validators=[DataRequired()])
    dependency_column = SelectMultipleField("Dependency", id="dependency")


class TriageStatusForm(FlaskForm):
    """Triage status of a finding, with an optional reason (app.analysis.triage)."""

    status = SelectField(
        "Status", choices=[SelectChoice(s["id"], s["name"]) for s in STATUS], coerce=int
    )
    reason = TextAreaField("Reason", validators=[Optional(), Length(max=FINDING_MAX_REASON_LENGTH)])


class CommentForm(FlaskForm):
    """Comment on a finding."""

    text = TextAreaField(
        "Comment", validators=[DataRequired(), Length(max=FINDING_MAX_COMMENT_LENGTH)]
    )

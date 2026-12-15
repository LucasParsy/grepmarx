"""
Copyright (c) 2021 - present Orange Cyberdefense
"""

import glob
import json
import os
from datetime import datetime

from flask import (
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_login import current_user, login_required
from wtforms import SelectChoice

from app import db
from app.analysis.models import Analysis
from app.base import util
from app.base.models import Team
from app.constants import LANGUAGES_DEVICONS, STATUS_ANALYZING
from app.projects import blueprint
from app.projects.forms import ConfirmForm, ProjectForm, SnapshotForm, XLSExportForm
from app.projects.models import Project, Snapshot
from app.projects.util import (
    add_snapshot,
    duration_format,
    format_metric_prefix,
    generate_xls,
    get_user_projects_ids,
    has_access,
    remove_project,
    remove_snapshot,
    top_supported_language_lines_counts,
    update_project_summary,
)


@blueprint.route("/projects")
@login_required
def projects_list():
    projects = Project.query.all()
    admin = util.is_admin(current_user.role)
    user_projects_ids = get_user_projects_ids(current_user)

    # setup list
    project_form = ProjectForm()
    teams = Team.query.all()
    team_list = []

    if admin:
        for team in teams:
            team_list.append(SelectChoice(team.name, team.name))
    else:
        for team in teams:
            if current_user.username == team.creator or team.name == "Global":
                team_list.append(SelectChoice(team.name, team.name))

    project_form.team.choices = team_list
    project_form.team.data = "Global"

    return render_template(
        "projects_list.html",
        projects=projects,
        form=project_form,
        user=current_user,
        admin=admin,
        user_projects_ids=user_projects_ids,
        top_supported_language_lines_counts=top_supported_language_lines_counts,
        format_metric_prefix=format_metric_prefix,
        duration_format=duration_format,
        lang_icons=LANGUAGES_DEVICONS,
        segment="projects",
    )


@blueprint.route("/projects/<project_id>", methods=["POST", "GET"])
@login_required
def projects_dashboard(project_id):
    project = Project.query.filter_by(id=project_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, project):
        return render_template("403.html"), 403
    # XLS export button
    form = XLSExportForm()
    if form.validate_on_submit():
        selected_option = form.choice.data
        # Faire quelque chose avec l'option sélectionnée, comme rediriger vers une autre page
        return redirect(
            url_for(
                "projects_blueprint.xls_export",
                project_id=project_id,
                selected_option=selected_option,
            )
        )
    # Get the 5 first inspector matches (none when the scan didn't include AppInspector)
    analysis = project.latest_analysis
    appinspector = analysis.appinspector if analysis else None
    features = appinspector.match[0:5] if appinspector else []
    return render_template(
        "project_dashboard.html",
        project=project,
        user=current_user,
        top_supported_language_lines_counts=top_supported_language_lines_counts,
        lang_icons=LANGUAGES_DEVICONS,
        features=features,
        appinspector=appinspector,
        segment="projects",
        form=form,
        snapshot_form=SnapshotForm(),
        confirm_form=ConfirmForm(),
    )


@blueprint.route("/projects/<project_id>/snapshots/add", methods=["POST"])
@login_required
def snapshots_add(project_id):
    """Store an uploaded archive as a new version of the project, then open the scan form."""
    project = Project.query.filter_by(id=project_id).first_or_404()
    if not has_access(current_user, project):
        return render_template("403.html"), 403
    dashboard = url_for("projects_blueprint.projects_dashboard", project_id=project.id)
    # The running scan would no longer be the project's latest analysis (status, stop button)
    if project.status == STATUS_ANALYZING:
        flash("An analysis of this project is running: wait for it or stop it first.", "error")
        return redirect(dashboard)
    form = SnapshotForm()
    if not form.validate_on_submit():
        flash(util.print_form_erros(form.errors), "error")
        return redirect(dashboard)
    snapshot, msg = add_snapshot(project, form.source_archive.data, current_user)
    if snapshot is None:
        flash(f"Invalid archive: {msg}", "error")
        return redirect(dashboard)
    # The project summary now describes the new, unscanned version
    update_project_summary(project)
    db.session.commit()
    current_app.logger.info(
        "New snapshot uploaded (project.id=%i, snapshot.id=%i)", project.id, snapshot.id
    )
    flash("New version uploaded: choose how to scan it.", "success")
    return redirect(url_for("analysis_blueprint.scans_new", project_id=project.id))


@blueprint.route("/projects/snapshots/<snapshot_id>/remove", methods=["POST"])
@login_required
def snapshots_remove(snapshot_id):
    snapshot = Snapshot.query.filter_by(id=snapshot_id).first_or_404()
    project = snapshot.project
    if not has_access(current_user, project):
        return render_template("403.html"), 403
    if ConfirmForm().validate_on_submit():
        snapshot_id = snapshot.id
        msg = remove_snapshot(snapshot)
        if msg:
            flash(msg, "error")
        else:
            current_app.logger.info(
                "Snapshot deleted (project.id=%i, snapshot.id=%i)", project.id, snapshot_id
            )
            flash("Version successfully deleted", "success")
    else:
        flash("Invalid request, reload the page and try again.", "error")
    return redirect(url_for("projects_blueprint.projects_dashboard", project_id=project.id))


@blueprint.route("/projects/<project_id>/status")
@login_required
def projects_status(project_id):
    project = Project.query.filter_by(id=project_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, project):
        return render_template("403.html"), 403
    return str(project.status), 200


@blueprint.route("/projects/<project_id>/progress")
@login_required
def projects_progress(project_id):
    project = Project.query.filter_by(id=project_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, project):
        return render_template("403.html"), 403
    # Calculate current analysis progress in %
    progress = project.latest_analysis.progress
    delta = datetime.now() - project.latest_analysis.progress_updated_on
    if progress < 100 and progress > -1:
        progress = int(progress + delta.seconds / 60)
        if progress > 100:
            progress = 99
    return str(progress), 200


@blueprint.route("/projects/remove/<project_id>")
@login_required
def projects_remove(project_id):
    project = Project.query.filter_by(id=project_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, project):
        return render_template("403.html"), 403
    remove_project(project)
    current_app.logger.info("Project deleted (project.id=%i)", project.id)
    flash("Project successfully deleted", "success")
    return redirect(url_for("projects_blueprint.projects_list"))


@blueprint.route("/projects/create", methods=["POST"])
@login_required
def projects_create():
    project_form = ProjectForm()
    # get team choices
    teams = Team.query.all()
    team_list = []

    for team in teams:
        team_list.append(SelectChoice(team.name, team.name))

    project_form.team.choices = team_list
    # Form is valid
    if project_form.validate_on_submit():
        # Create a new project
        project = Project(name=project_form.name.data, creator=current_user)
        db.session.add(project)
        db.session.commit()
        # The uploaded archive becomes the project's first snapshot
        snapshot, msg = add_snapshot(project, project_form.source_archive.data, current_user)
        if snapshot is None:
            remove_project(project)
            return msg, 403
        current_app.logger.info("New project created (project.id=%i)", project.id)
        # Add the project to the selected team
        Selected_team = Team.query.filter_by(name=project_form.team.data).first()
        Selected_team_project_ids = [project.id for project in Selected_team.projects]
        Selected_team_project_ids.append(project.id)
        Selected_team.projects = Project.query.filter(
            Project.id.in_(Selected_team_project_ids)
        ).all()
        db.session.commit()
        return str(project.id), 200
    # Form is invalid
    else:
        current_app.logger.warning(
            "Project add form invalid entries: %s", json.dumps(project_form.errors)
        )
        return json.dumps(project_form.errors), 403


@blueprint.route("/projects/xls_export/<project_id>")
@login_required
def xls_export(project_id):
    project = Project.query.filter_by(id=project_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, project):
        return render_template("403.html"), 403
    # Generate XLS file
    selected_option = request.args.get("selected_option")
    xls_path = generate_xls(project, selected_option)
    # Return generated file to the browser
    return send_file(xls_path, as_attachment=True)


@blueprint.route("/projects/<project_id>/download_sources")
@login_required
def download_sources(project_id):
    """Source archive of the project's latest snapshot."""
    project = Project.query.filter_by(id=project_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, project):
        return render_template("403.html"), 403
    return send_snapshot_archive(project.latest_snapshot)


@blueprint.route("/projects/snapshots/<snapshot_id>/download_sources")
@login_required
def download_snapshot_sources(snapshot_id):
    """Source archive of one snapshot."""
    snapshot = Snapshot.query.filter_by(id=snapshot_id).first_or_404()
    if not has_access(current_user, snapshot.project):
        return render_template("403.html"), 403
    return send_snapshot_archive(snapshot)


def send_snapshot_archive(snapshot: Snapshot | None):
    """Send the snapshot's uploaded archive, or go back to the projects list with an error."""
    source_archive = os.path.abspath(snapshot.archive_path) if snapshot else ""
    if not os.path.isfile(source_archive):
        flash("Source code archive not found for this project.", "error")
        return redirect(url_for("projects_blueprint.projects_list"))
    # Return generated file to the browser
    return send_file(source_archive, as_attachment=True)


@blueprint.route("/projects/<project_id>/download_analysis_logs")
@login_required
def download_analysis_logs(project_id):
    """Scan log of the project's latest analysis."""
    project = Project.query.filter_by(id=project_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, project):
        return render_template("403.html"), 403
    return send_analysis_log(project.latest_analysis)


@blueprint.route("/projects/analyses/<analysis_id>/download_logs")
@login_required
def download_one_analysis_logs(analysis_id):
    """Scan log of one analysis."""
    analysis = Analysis.query.filter_by(id=analysis_id).first_or_404()
    if not has_access(current_user, analysis.project):
        return render_template("403.html"), 403
    return send_analysis_log(analysis)


def send_analysis_log(analysis: Analysis | None):
    """Send the analysis' scan log, or go back to the projects list with an error."""
    log_file = os.path.abspath(analysis.log_path) if analysis else ""
    if not os.path.isfile(log_file):
        flash("No log file found for this project.", "error")
        return redirect(url_for("projects_blueprint.projects_list"))
    # Return generated file to the browser
    return send_file(log_file, as_attachment=True)


@blueprint.route("/projects/<project_id>/download_sarif_export")
@login_required
def download_analysis_sarif_export(project_id):
    """SARIF reports of the project's latest analysis, merged in one file."""
    project = Project.query.filter_by(id=project_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, project):
        return render_template("403.html"), 403
    return send_merged_sarif(project.latest_analysis)


@blueprint.route("/projects/analyses/<analysis_id>/download_sarif_export")
@login_required
def download_one_analysis_sarif_export(analysis_id):
    """SARIF reports of one analysis, merged in one file."""
    analysis = Analysis.query.filter_by(id=analysis_id).first_or_404()
    if not has_access(current_user, analysis.project):
        return render_template("403.html"), 403
    return send_merged_sarif(analysis)


def send_merged_sarif(analysis: Analysis | None):
    """Merge the analysis' SARIF reports (one per opengrep chunk) into one file and send it,
    or go back to the projects list with an error when there is no analysis."""
    merged_files = []
    version = None
    schema = None
    export_file_path = os.path.abspath(analysis.reports_path) if analysis else ""
    file_paths = glob.glob(export_file_path + "/sast_report_*.sarif") if analysis else None

    if file_paths == None:
        flash("No sarif export files found for this project.", "error")
        return redirect(url_for("projects_blueprint.projects_list"))

    for file_path in file_paths:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if not version:
                version = data.get("version", "2.1.0")
            if not schema:
                schema = data.get(
                    "$schema", "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json"
                )
        merged_files.extend(data["runs"])

    merged_sarif = {
        "version": version,
        "$schema": schema,
        "runs": merged_files,
    }
    merge_path = os.path.join(export_file_path, "merged_sast_report.sarif")
    with open(merge_path, "w", encoding="utf-8") as f:
        json.dump(merged_sarif, f, indent=2)

    flash("SARIF files found and merged.", "success")
    return send_file(merge_path, as_attachment=True)

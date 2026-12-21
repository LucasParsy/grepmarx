"""
Copyright (c) 2021 - present Orange Cyberdefense
"""

import csv
import functools
import io
import json
import os

import chardet
from flask import (
    current_app,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user, login_required
from flask_wtf.csrf import validate_csrf
from pygments.lexers import guess_lexer_for_filename
from pygments.util import ClassNotFound
from wtforms import SelectChoice, ValidationError

from app import db
from app.analysis import blueprint, findings_query
from app.analysis.forms import (
    CommentForm,
    MarkdownDependenciesForm,
    ScanForm,
    TriageStatusForm,
)
from app.analysis.models import (
    Analysis,
    AppInspector,
    Detection,
    InspectorTag,
    Match,
    Vulnerability,
    VulnerableDependency,
)
from app.analysis.triage import add_comment, set_status, set_status_bulk
from app.analysis.util import (
    async_scan,
    create_different_dep_dict,
    get_all_dep_keys,
    md2html,
    progress,
    remove_analysis,
    sort_md_options,
    stop_analysis,
    vulnerabilities_sorted_by_severity,
)
from app.base import util
from app.constants import (
    FINDING_MAX_COMMENT_LENGTH,
    FINDING_MAX_REASON_LENGTH,
    INSIGHTS_COLORS,
    INSIGHTS_ICONS,
    INSIGHTS_MAPPING,
    OWASP_TOP10_LINKS,
    STATUS,
    STATUS_ANALYZING,
    STATUS_NAMES,
)
from app.projects.forms import ConfirmForm
from app.projects.models import Project
from app.projects.util import has_access, top_language_lines_counts
from app.rules.models import RulePack


@blueprint.route("/analysis/scans/new/<project_id>")
@login_required
def scans_new(project_id, scan_form=None):
    project = Project.query.filter_by(id=project_id).first_or_404()
    if not has_access(current_user, project):
        return render_template("403.html"), 403
    if scan_form is None:
        scan_form = ScanForm(project_id=project.id)
    # Dynamically adds choices for multiple selection fields
    scan_form.rule_packs.choices = [SelectChoice(rp.id, rp.name) for rp in RulePack.query.all()]
    # Rule packs preselection depending on the project's detected languages
    scan_form.scans.choices = [
        SelectChoice("SAST"),
        SelectChoice("SCA"),
        SelectChoice("Appinspector"),
    ]
    scan_form.scans.data = ["SAST", "SCA", "Appinspector"]
    scan_form.exports.choices = [SelectChoice("SARIF")]
    scan_form.exports.data = []
    project_languages = [
        llc.language for llc in project.latest_snapshot.lines_count.language_lines_counts
    ]
    all_rules_packs = RulePack.query.all()
    selected_rule_packs = []
    for rule_pack in all_rules_packs:
        for supported_language in rule_pack.languages:
            if any(s.casefold() == supported_language.name.casefold() for s in project_languages):
                selected_rule_packs.append(rule_pack.id)
    return render_template(
        "analysis_scans_new.html",
        project=project,
        form=scan_form,
        user=current_user,
        top_language_lines_counts=top_language_lines_counts,
        selected_rule_packs=selected_rule_packs,
        segment="projects",
    )


@blueprint.route("/analysis/scans/launch", methods=["POST"])
@login_required
def scans_launch():
    scan_form = ScanForm()
    project = Project.query.filter_by(id=scan_form.project_id.data).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, project):
        return render_template("403.html"), 403
    # Dynamically adds choices for multiple selection fields
    scan_form.rule_packs.choices = [SelectChoice(rp.id, rp.name) for rp in RulePack.query.all()]
    scan_form.scans.choices = [
        SelectChoice("SAST"),
        SelectChoice("SCA"),
        SelectChoice("Appinspector"),
    ]
    scan_form.exports.choices = [SelectChoice("SARIF"), SelectChoice("TEXT")]
    # One analysis at a time per project (a second click on "Launch scan", two users)
    if project.status == STATUS_ANALYZING:
        flash("An analysis of this project is already running.", "error")
        return redirect(url_for("projects_blueprint.projects_list"))
    # Form is valid
    if scan_form.validate_on_submit():
        # Need at least one rule pack
        if len(scan_form.rule_packs.data) <= 0:
            flash("At least one rule pack should be selected", "error")
            return scans_new(project_id=project.id, scan_form=scan_form)
        # Get applicable rule packs
        selected_rule_packs = RulePack.query.filter(
            RulePack.id.in_(scan_form.rule_packs.data)
        ).all()
        # Create a new analysis of the latest snapshot
        analysis = Analysis(
            snapshot=project.latest_snapshot,
            rule_packs=selected_rule_packs,
            ignore_filenames=scan_form.ignore_filenames.data,
        )
        db.session.add(analysis)
        db.session.flush()  # assigns analysis.id, used in its path
        os.makedirs(analysis.reports_path, exist_ok=True)
        # Start celery asynchronous scan (the worker copies the rules: seconds for large packs)
        analysis.status = STATUS_ANALYZING
        progress(analysis, -1)  # -1 is pending state
        current_app.logger.info("New analysis queued (project.id=%i)", project.id)
        async_scan.delay(
            analysis_id=analysis.id, scans=scan_form.scans.data, exports=scan_form.exports.data
        )
        flash("Analysis successfully launched", "success")
        return redirect(url_for("projects_blueprint.projects_list"))
    # Form is not valid, form.error is populated
    else:
        current_app.logger.warning(
            "Analysis launch form invalid entries: %s", json.dumps(scan_form.errors)
        )
        flash(util.print_form_erros(scan_form.errors), "error")
        return scans_new(project_id=project.id, scan_form=scan_form)


@blueprint.route("/analysis/scans/stop/<analysis_id>")
@login_required
def scans_stop(analysis_id):
    analysis = Analysis.query.filter_by(id=analysis_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, analysis.project):
        return render_template("403.html"), 403
    stop_analysis(analysis)
    flash("Analysis has successfully been stopped.", "success")
    return redirect(url_for("projects_blueprint.projects_list"))


@blueprint.route("/analysis/<analysis_id>/remove", methods=["POST"])
@login_required
def analysis_remove(analysis_id):
    analysis = Analysis.query.filter_by(id=analysis_id).first_or_404()
    project = analysis.project
    if not has_access(current_user, project):
        return render_template("403.html"), 403
    if ConfirmForm().validate_on_submit():
        analysis_id = analysis.id
        msg = remove_analysis(analysis)
        if msg:
            flash(msg, "error")
        else:
            current_app.logger.info(
                "Analysis deleted (project.id=%i, analysis.id=%i)", project.id, analysis_id
            )
            flash("Analysis successfully deleted", "success")
    else:
        flash("Invalid request, reload the page and try again.", "error")
    return redirect(url_for("projects_blueprint.projects_dashboard", project_id=project.id))


#
# Workbench
#


@blueprint.route("/analysis/workbench/<analysis_id>")
@login_required
def analysis_workbench(analysis_id):
    analysis = Analysis.query.filter_by(id=analysis_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, analysis.project):
        return render_template("403.html"), 403
    if len(analysis.vulnerabilities) <= 0:
        flash("No findings were found for this project during the last analysis", "error")
        return redirect(
            url_for("projects_blueprint.projects_dashboard", project_id=analysis.project.id)
        )
    vulnerabilities = vulnerabilities_sorted_by_severity(analysis)
    return render_template(
        "analysis_workbench.html",
        user=current_user,
        vulnerabilities=vulnerabilities,
        # Its CSRF token is sent with the status changes of the findings table
        triage_form=TriageStatusForm(),
        segment="",
    )


@blueprint.route("/analysis/codeview/<detection_id>")
@login_required
def analysis_codeview(detection_id):
    detection = Detection.query.filter_by(id=detection_id).first_or_404()
    analysis = detection.vulnerability.analysis
    # Check if the user has access to the project
    if not has_access(current_user, analysis.project):
        return render_template("403.html"), 403
    # Get the source code file, in the scanned snapshot
    source_path = analysis.snapshot.extract_path
    file = os.path.join(source_path, detection.file_path)
    # Mitigate path traversal risk: the resolved file must be inside the extract folder.
    # commonpath compares path components (commonprefix compared characters, so a sibling
    # folder such as "extract_x/" passed the check; it is also deprecated in Python 3.15).
    real_source_path = os.path.realpath(source_path)
    if os.path.commonpath((os.path.realpath(file), real_source_path)) != real_source_path:
        return "", 403
    # Detect file encoding
    with open(file, "rb") as f:
        raw_data = f.read()
        encoding = chardet.detect(raw_data)["encoding"]
    # Open the file with detected encoding
    with open(file, encoding=encoding, errors="replace") as f:
        code = f.read()
    # Try to guess file language for syntax highlighting
    try:
        language = guess_lexer_for_filename(file, code).name
    except ClassNotFound:
        language = "generic"
    # Define lines to be highlighted
    hl_lines = (
        f"{detection.line_start}-{detection.line_end}"
        if detection.line_end > detection.line_start
        else str(detection.line_start)
    )
    return render_template(
        "analysis_occurence_codeview.html",
        code=code,
        language=language,
        hl_lines=hl_lines,
        user=current_user,
        project_id=analysis.project.id,
        detection=detection,
    )


def render_occurence_details(
    detection: Detection, comment_form: CommentForm | None = None, status: int = 200
):
    """Details modal of a detection: rule, location, triage status, history and comments."""
    finding = detection.finding
    status_form = TriageStatusForm(formdata=None, status=finding.status)
    return render_template(
        "analysis_occurence_details.html",
        detection=detection,
        finding=finding,
        owasp_links=OWASP_TOP10_LINKS,
        status_names=STATUS_NAMES,
        status_form=status_form,
        comment_form=comment_form or CommentForm(formdata=None),
    ), status


@blueprint.route("/analysis/occurence_details/<detection_id>")
@login_required
def analysis_occurence_details(detection_id):
    detection = Detection.query.filter_by(id=detection_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, detection.vulnerability.analysis.project):
        return render_template("403.html"), 403
    return render_occurence_details(detection)


@blueprint.route("/analysis/occurence_details/<detection_id>/comment", methods=["POST"])
@login_required
def add_occurence_comment(detection_id):
    """Comment on a detection's finding; returns the details modal, with the new comment
    (or the form's errors, status 400)."""
    detection = Detection.query.filter_by(id=detection_id).first_or_404()
    if not has_access(current_user, detection.vulnerability.analysis.project):
        return render_template("403.html"), 403
    form = CommentForm()
    if not form.validate_on_submit():
        return render_occurence_details(detection, comment_form=form, status=400)
    add_comment(detection.finding, form.text.data, current_user)
    db.session.commit()
    return render_occurence_details(detection)


@blueprint.route("/analysis/occurences_table/<detection_id>/save_status", methods=["POST"])
@login_required
def save_status(detection_id):
    """Set the triage status of a detection's finding, with an optional reason"""
    detection = Detection.query.filter_by(id=detection_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, detection.vulnerability.analysis.project):
        return render_template("403.html"), 403
    form = TriageStatusForm()
    if not form.validate_on_submit():
        return jsonify({"error": "Invalid status", "details": form.errors}), 400
    set_status(detection.finding, form.status.data, current_user, reason=form.reason.data)
    db.session.commit()
    message = f"Occurence {detection_id} status updated successfully."
    flash(message, "success")
    return jsonify({"message": message}), 200


#
# Workbench results: JSON endpoints of the grouped table (app.analysis.findings_query)
#
# Bodies are JSON objects; errors are {"error": message} with status 400, 403 or 404. The
# read endpoints are POST for their nested filters.


class BadRequest(Exception):
    """Invalid request to a results endpoint, answered with a 400 and the message."""


def _results_request(analysis_id, *, write: bool = False) -> tuple[Analysis, dict]:
    """The analysis (access checked) and the JSON body of a results request.

    Raises:
        BadRequest: the body isn't a JSON object, or the CSRF token is invalid (``write``).
        werkzeug.exceptions.NotFound: unknown analysis.
    """
    analysis = Analysis.query.filter_by(id=analysis_id).first_or_404()
    if not has_access(current_user, analysis.project):
        raise PermissionError
    if write and current_app.config.get("WTF_CSRF_ENABLED", True):
        try:
            validate_csrf(request.headers.get("X-CSRFToken"))
        except ValidationError as error:
            raise BadRequest(f"CSRF: {error}") from None
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise BadRequest("the body is a JSON object")
    return analysis, body


def _results_endpoint(handler):
    """Answer the errors of a results endpoint as JSON."""

    @functools.wraps(handler)
    def wrapper(analysis_id):
        try:
            return handler(analysis_id)
        except PermissionError:
            return jsonify({"error": "Forbidden"}), 403
        except (BadRequest, findings_query.QueryError) as error:
            return jsonify({"error": str(error)}), 400

    return wrapper


def _text(body: dict, key: str, max_length: int, *, required: bool) -> str | None:
    """extract a string member of a JSON body, check and strip it."""
    value = body.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or (required and not value.strip()):
        raise BadRequest(f"{key} is a non-empty string" if required else f"{key} is a string")
    if len(value) > max_length:
        raise BadRequest(f"{key} is at most {max_length} characters")
    return value


@blueprint.route("/analysis/<analysis_id>/results/groups", methods=["POST"])
@login_required
@_results_endpoint
def results_groups(analysis_id):
    """Groups of the filtered rows with their counts. Body: {by: [fields], filters?, within?}.
    Returns {groups: [{values: {field: value}, count}]}."""
    analysis, body = _results_request(analysis_id)
    by = body.get("by")
    if not isinstance(by, list):
        raise BadRequest("by is a list of fields")
    groups = findings_query.group_counts(analysis.id, by, body.get("filters"), body.get("within"))
    return jsonify({"groups": groups})


@blueprint.route("/analysis/<analysis_id>/results/rows", methods=["POST"])
@login_required
@_results_endpoint
def results_rows(analysis_id):
    """One page of the filtered rows. Body: {filters?, within?, offset?, limit?}.
    Returns {total, rows: [row]} (row: findings_query.row_dict())."""
    analysis, body = _results_request(analysis_id)
    offset, limit = body.get("offset", 0), body.get("limit", 50)
    if not all(isinstance(n, int) and not isinstance(n, bool) for n in (offset, limit)):
        raise BadRequest("offset and limit are integers")
    total, detections = findings_query.rows(
        analysis.id, body.get("filters"), body.get("within"), offset, limit
    )
    return jsonify({"total": total, "rows": [findings_query.row_dict(d) for d in detections]})


@blueprint.route("/analysis/<analysis_id>/results/status", methods=["POST"])
@login_required
@_results_endpoint
def results_status(analysis_id):
    """Set the triage status of the findings of some rows, as one batch.
    Body: {ids: [detection ids], status, reason?}. Returns {batch_id, changed}."""
    analysis, body = _results_request(analysis_id, write=True)
    status = body.get("status")
    if status not in STATUS_NAMES or isinstance(status, bool):
        raise BadRequest(f"status is one of {sorted(STATUS_NAMES)}")
    reason = _text(body, "reason", FINDING_MAX_REASON_LENGTH, required=False)
    findings = findings_query.detection_findings(analysis.id, body.get("ids"))
    batch_id, events = set_status_bulk(findings, status, current_user, reason=reason)
    db.session.commit()
    return jsonify({"batch_id": batch_id, "changed": len(events)})


@blueprint.route("/analysis/<analysis_id>/results/comment", methods=["POST"])
@login_required
@_results_endpoint
def results_comment(analysis_id):
    """Add the same comment to the findings of some rows. Body: {ids: [detection ids], text}.
    Returns {commented}."""
    analysis, body = _results_request(analysis_id, write=True)
    text = _text(body, "text", FINDING_MAX_COMMENT_LENGTH, required=True)
    findings = findings_query.detection_findings(analysis.id, body.get("ids"))
    for finding in findings:
        add_comment(finding, text, current_user)
    db.session.commit()
    return jsonify({"commented": len(findings)})


@blueprint.route("/analysis/occurences_table/<vulnerability_id>", methods=["POST", "GET"])
@login_required
def analysis_occurences_table(vulnerability_id):
    vulnerability = Vulnerability.query.filter_by(id=vulnerability_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, vulnerability.analysis.project):
        return render_template("403.html"), 403
    return render_template(
        "analysis_occurences_table.html", vulnerability=vulnerability, status=STATUS
    )


#
# Dependency scan
#


@blueprint.route("/analysis/dependencies/<analysis_id>", methods=["GET", "POST"])
@login_required
def analysis_dependencies(analysis_id):
    analysis = Analysis.query.filter_by(id=analysis_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, analysis.project):
        return render_template("403.html"), 403
    types = list({vuln.pkg_type for vuln in analysis.vulnerable_dependencies})

    if not getattr(analysis, "vulnerable_dependencies", None):
        keys = []
        flash("No dependencies data were found for this project during the last analysis", "error")
    else:
        ## get keys
        keys = get_all_dep_keys(analysis)

    choices = []
    for key in keys:
        choices.append(SelectChoice(key))

    form = MarkdownDependenciesForm(request.form, analysis_id=analysis_id)
    form.dependency_column.choices = choices
    form.dependency_column.data = [
        "common_id",
        "pkg_ref",
        "version",
        "fix_version",
        "severity",
        "cvss_score",
        "source_files",
    ]
    return render_template(
        "dependencies.html",
        form=form,
        user=current_user,
        analysis=analysis,
        types=types,
        insights_mapping=INSIGHTS_MAPPING,
        insights_icons=INSIGHTS_ICONS,
        insights_colors=INSIGHTS_COLORS,
    )


@blueprint.route("/analysis/dependencies/details/<vuln_dep_id>")
@login_required
def analysis_dependencies_details(vuln_dep_id):
    vulnerableDependency = VulnerableDependency.query.filter_by(id=vuln_dep_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, vulnerableDependency.analysis.project):
        return render_template("403.html"), 403
    # Quick and dirty management of markdown descriptions
    vulnerableDependency.description = md2html(vulnerableDependency.description)
    return render_template(
        "dependencies_details.html",
        vulnerableDependency=vulnerableDependency,
        insights_mapping=INSIGHTS_MAPPING,
        insights_icons=INSIGHTS_ICONS,
        insights_colors=INSIGHTS_COLORS,
    )


@blueprint.route("/analysis/<analysis_id>/dependencies/export/csv")
@login_required
def analysis_dependencies_export_csv(analysis_id):
    analysis = Analysis.query.filter_by(id=analysis_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, analysis.project):
        return render_template("403.html"), 403
    data = [
        [
            "Id",
            "Package",
            "Type",
            "Version",
            "Fix version",
            "Severity",
            "CVSS",
            "Source files",
            "Prioritized",
            "Malicious",
            "Vendor confirmed",
            "Direct usage",
            "Distro specific",
            "Direct dependency",
            "Indirect dependency",
            "Has PoC",
            "Reachable",
            "Reachable and exploitable",
            "Reachable bounty target",
            "Bug bounty target",
            "Known exploit",
            "Exploitable",
            "Flagged weakness",
            "Suppress for containers",
            "Uninstall candidate",
            "Local install,Reference",
        ]
    ]
    for vuln_dep in analysis.vulnerable_dependencies:
        data.append(
            [
                vuln_dep.common_id,
                vuln_dep.pkg_ref,
                vuln_dep.pkg_type,
                vuln_dep.version,
                vuln_dep.fix_version,
                vuln_dep.severity,
                vuln_dep.cvss_score,
                vuln_dep.source_files.replace(",", "\r\n"),
                vuln_dep.prioritized,
                vuln_dep.malicious,
                vuln_dep.vendor_confirmed,
                vuln_dep.direct_usage,
                vuln_dep.distro_specific,
                vuln_dep.direct_dep,
                vuln_dep.indirect_dependency,
                vuln_dep.has_PoC,
                vuln_dep.reachable,
                vuln_dep.reachable_and_Exploitable,
                vuln_dep.reachable_Bounty_target,
                vuln_dep.bug_Bounty_target,
                vuln_dep.known_exploit,
                vuln_dep.exploitable,
                vuln_dep.flagged_weakness,
                vuln_dep.suppress_for_containers,
                vuln_dep.uninstall_candidate,
                vuln_dep.local_install,
                vuln_dep.source,
            ]
        )
    si = io.StringIO()
    cw = csv.writer(si)
    cw.writerows(data)
    output = make_response(si.getvalue())
    filename = f"{analysis.id}-Vulnerable Dependencies-{analysis.project.name}.csv"
    output.headers["Content-Disposition"] = "attachment; filename=" + filename
    output.headers["Content-type"] = "text/csv"
    return output


## MD dl function


@blueprint.route("/analysis/<analysis_id>/dependencies/export/md", methods=["GET", "POST"])
@login_required
def analysis_dependencies_export_md(analysis_id):
    analysis = Analysis.query.filter_by(id=analysis_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, analysis.project):
        return render_template("403.html"), 403
    types = list({vuln.pkg_type for vuln in analysis.vulnerable_dependencies})
    markdown_content = ""
    if not getattr(analysis, "vulnerable_dependencies", None):
        keys = []
        flash("No dependencies data were found for this project during the last analysis", "error")
    else:
        ## get keys
        keys = get_all_dep_keys(analysis)

    choices = []
    for key in keys:
        choices.append(SelectChoice(key))

    form = MarkdownDependenciesForm(request.form, analysis_id=analysis_id)
    export_mode = request.form.get("export_mode")
    form.dependency_column.choices = choices
    if form.validate_on_submit():
        dep_dict = create_different_dep_dict(analysis.vulnerable_dependencies)
        selected_options = sort_md_options(form.dependency_column.data)

        for pkg_type, dep_array in dep_dict.items():
            array_first_line = ""
            array_second_line = ""
            markdown_array = ""
            line = ""
            markdown_content += "\n## " + str(pkg_type) + "\n"
            for option in selected_options:
                # remove "_" from column
                colunm = option.replace("_", " ")
                array_first_line += f"{colunm} | "
                array_second_line += "|----"
            array_first_line += "\n"
            array_second_line += "|\n"
            markdown_array = str(array_first_line) + str(array_second_line)
            sorted_vulnerable_dependencies = sorted(
                dep_array, key=lambda x: float(x.cvss_score), reverse=True
            )
            for vuln_dep in sorted_vulnerable_dependencies:
                # remplace comma
                if getattr(vuln_dep, "pkg_type", None) == pkg_type:
                    # Construct Md table line
                    line = ""
                    for colunm in selected_options:
                        # if Security Reporter select
                        if export_mode == "MDSR" and colunm == "severity":
                            match str(getattr(vuln_dep, colunm, "")):
                                case "low":
                                    line += "| " + '[component="badge" type="severity-8"]' + " "
                                case "medium":
                                    line += "| " + '[component="badge" type="severity-9"]' + " "
                                case "high":
                                    line += "| " + '[component="badge" type="severity-10"]' + " "
                                case "critical":
                                    line += "| " + '[component="badge" type="severity-11"]' + " "
                        else:
                            line += "| " + str(getattr(vuln_dep, colunm, "")) + " "
                    line += "|\n"
                    markdown_array += line
            markdown_content += markdown_array + "\n\n"

        markdown_content += ":Dépendances vulnérables"

        output = make_response(markdown_content)
        filename = f"{analysis.id}-Vulnerable-Dependencies-{analysis.project.name}.md"
        output.headers["Content-Disposition"] = f"attachment; filename={filename}"
        output.headers["Content-type"] = "text/markdown"
        return output
    print("Faild to load the MD")
    return render_template(
        "dependencies.html",
        form=form,
        user=current_user,
        analysis=analysis,
        types=types,
        insights_mapping=INSIGHTS_MAPPING,
        insights_icons=INSIGHTS_ICONS,
        insights_colors=INSIGHTS_COLORS,
    )


#
# Inspector
#


@blueprint.route("/analysis/inspector/<inspector_id>")
@login_required
def analysis_inspector(inspector_id):
    appinspector = AppInspector.query.filter_by(id=inspector_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, appinspector.analysis.project):
        return render_template("403.html"), 403
    # The matches' tags, for the page script (feature icons)
    matches = [{"id": match.id, "tags": match.tags or ""} for match in appinspector.match]
    return render_template(
        "app_inspector.html", user=current_user, appinspector=appinspector, matches=matches
    )


@blueprint.route("/analysis/inspector/excerpt/<tag_id>")
@login_required
def analysis_inspector_excerpt(tag_id):
    """Retrieve the content of an inspectorTag object thanks to an id"""
    inspectortag = InspectorTag.query.filter_by(id=tag_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, inspectortag.match.appinspector.analysis.project):
        return render_template("403.html"), 403
    print(inspectortag.excerpt)
    return render_template("app_inspector_excerpt.html", inspectortag=inspectortag)


@blueprint.route("/analysis/inspector/occurence/<match_id>")
@login_required
def analysis_inspector_occurence(match_id):
    """Retrieve all the filenames associated with a match"""
    match = Match.query.filter_by(id=match_id).first_or_404()
    # Check if the user has access to the project
    if not has_access(current_user, match.appinspector.analysis.project):
        return render_template("403.html"), 403
    inspectortag = InspectorTag.query.filter_by(match_id=match_id).all()
    return render_template(
        "app_inspector_ocuurence_view.html", inspectortag=inspectortag, match=match
    )

# -*- encoding: utf-8 -*-
"""
Copyright (c) 2021 - present Orange Cyberdefense
"""

import html
import json
import logging
import re
import os
import re
from datetime import datetime
from difflib import Match
from glob import glob
from shutil import copyfile, rmtree
import subprocess
import traceback
import redis
from yaml import safe_dump, safe_load
from packageurl import PackageURL

from flask import current_app, make_response


from app import celery, db
from app.analysis.models import (
    Analysis,
    Analysis,
    AppInspector,
    DataflowPosition,
    InspectorTag,
    Match,
    Occurence,
    Position,
    Vulnerability,
    VulnerableDependency,
    VulnerableDependencyReference,
)
from app.constants import (
    APPLICATION_INSPECTOR,
    APPLICATION_INSPECTOR_TIMEOUT,
    DEPSCAN,
    DEPSCAN_DEFAULT_VDB_HOME,
    DEPSCAN_TIMEOUT,
    EXTRACT_FOLDER_NAME,
    PROJECTS_SRC_PATH,
    RULE_EXTENSIONS,
    RULES_PATH,
    SNAPSHOTS_FOLDER,
    OPENGREP,
    OPENGREP_MAX_FILES,
    OPENGREP_TIMEOUT,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    STATUS_ABORTED,
    STATUS_ANALYZING,
    STATUS_ERROR,
    STATUS_FINISHED,
    INSIGHTS_MAPPING,
)
from app.projects.util import update_project_summary
from app.rules.util import generate_severity
from collections import defaultdict

##
## Analysis utils
##


@celery.task(name="grepmarx-scan", bind=True)
def async_scan(self, analysis_id, scans, exports):
    """Launch a new code scan on the project corresponding to the given analysis ID, asynchronously through celery.

    Args:
        analysis_id (int): ID of the analysis to populate with the results
    """
    current_app.logger.info("Entering async scan for analysis with id=%i", analysis_id)
    analysis = Analysis.query.filter_by(id=analysis_id).first()
    # Create a dedicated logging handler for this scan
    analysis_log_to_file(analysis)
    # Status in now Analysing
    analysis.started_on = datetime.now()
    analysis.task_id = self.request.id
    analysis.error_message = None
    db.session.commit()
    current_app.logger.info(
        "[Analysis %i] New analysis started for project '%s' (project id=%i)",
        analysis.id,
        analysis.project.name,
        analysis.project.id,
    )
    warnings: list[str] = []
    try:
        progress(analysis, 0)
    
        # SAST scan: invoke opengrep if scan selected
        if "SAST" in scans :
            current_app.logger.info("[Analysis %i] Copying the rules of the selected rule packs", analysis.id)
            try:
                import_rules(analysis, analysis.rules_path)
            except FileNotFoundError as e:
                raise RuntimeError(
                    f"Rule file not found ({e.filename}): synchronize the rules from the "
                    "'Analysis rules' page"
                ) from e
            files_to_scan, scan_path, project_rules_path, ignore = generate_opengrep_options(analysis)
            progress(analysis, 5)
            warnings += sast_scan(analysis, files_to_scan, scan_path, project_rules_path, ignore, exports)
            progress(analysis, 30)

        # SCA scan: invoke depscan if scan selected
        if "SCA" in scans :
            sca_result, sca_warnings = sca_scan(analysis)
            warnings += sca_warnings
            progress(analysis, 60)
            load_sca_scan_results(analysis, sca_result)
            progress(analysis, 70)

        # Inspector scan: invoke ApplicationInspector if scan selected
        if "Appinspector" in scans :
            inspector_result, inspector_warnings = inspector_scan(analysis)
            warnings += inspector_warnings
            progress(analysis, 80)
            load_inspector_results(analysis, inspector_result)

        progress(analysis, 100)
        analysis.status = STATUS_FINISHED
        if warnings:
            analysis.error_message = "\n".join(warnings)
    except Exception as e:
        current_app.logger.exception(
            "[Analysis %i] Error while scanning project '%s' (project id=%i)",
            analysis.id,
            analysis.project.name,
            analysis.project.id,
        )
        analysis.error_message = repr(e) + "\nCheck scan logs for more details"
        progress(analysis, 100)
        analysis.status = STATUS_ERROR

    # Done
    analysis.finished_on = datetime.now()
    analysis.task_id = ""
    # Update project properties
    update_project_summary(analysis.project)
    db.session.commit()
    current_app.logger.info(
        "[Analysis %i] Analysis ended for project '%s' (project id=%i)",
        analysis.id,
        analysis.project.name,
        analysis.project.id,
    )

def remove_analysis(analysis: Analysis) -> str:
    """Delete an analysis, its results and its files
    Refused (nothing deleted) while the analysis is running.

    Returns:
        "" on success, else the reason of the refusal.
    """
    if analysis.status == STATUS_ANALYZING:
        return "This analysis is running: stop it first."
    project = analysis.project
    if os.path.isdir(analysis.path):
        rmtree(analysis.path)
    analysis.snapshot.analyses.remove(analysis)  # delete-orphan: deletes it
    update_project_summary(project)
    db.session.commit()
    return ""


def stop_analysis(analysis):
    task_id = analysis.task_id
    celery.control.revoke(task_id, terminate=True, signal="SIGKILL")
    analysis.status = STATUS_ABORTED
    analysis.task_id = ""
    db.session.commit()
    current_app.logger.info(
        "Analysis stopped for project with id=%i", analysis.project.id
    )


##
## SAST scan utils
##


def parse_ignore_list(ignore_string):
    if not ignore_string:
        return set()
    return {p.strip() for p in re.split(r"[,\n]", ignore_string) if p.strip()}


def remove_ignored_files(files_paths, ignore, scan_path):
    """Args:
        files_paths (list): on-disk paths of the files to filter
        ignore (set): patterns of paths / filenames / extensions to skip
        scan_path (str): root folder of the project's sources
    """
    if not ignore:
        return files_paths
    result = []
    for path in files_paths:
        rel_path = "/" + os.path.relpath(path, scan_path).replace(os.sep, "/")
        if not any(pattern in rel_path for pattern in ignore):
            result.append(path)
    return result


def sast_scan(
    analysis: Analysis,
    files_to_scan: list[str],
    scan_path: str,
    project_rules_path: str,
    ignore: set[str],
    exports: list[str],
) -> list[str]:
    """Run Opengrep, possibly multiple times if there is a lot of files,
    in order to avoid issues with shell limits. The maximum number of files
    for a specific scan is defined in utils.OPENGREP_MAX_FILES.

    Each opengrep execution produces the JSON report (always, used to load
    results) plus the SARIF / text exports if selected, in a single run.

    Args:
        analysis (Analysis): analysis to populate with opengrep results
        files_to_scan (list): files' paths to be scanned
        scan_path (str): root folder of the project's sources
        project_rules_path (str): path to the folder with opengrep YML rules
        ignore (set): patterns of paths / filenames to skip
        exports (list): additional export formats ("SARIF", "TEXT")

    Returns:
        list[str]: warnings for the user, eg. chunks that timed out.
    """
    current_app.logger.info("[Analysis %i] Starting SAST scan (opengrep)", analysis.id)
    reports_path = analysis.reports_path
    os.makedirs(reports_path, exist_ok=True)
    # Remove reports from a previous scan, which may have had more chunks
    for old_report in glob(os.path.join(reports_path, "sast_report_*")):
        os.remove(old_report)
    nb_files = len(files_to_scan)
    files_to_scan = remove_ignored_files(files_to_scan, ignore, scan_path)
    current_app.logger.info(
        "[Analysis %i] %i files to scan after applying ignore list (%i ignored)",
        analysis.id,
        len(files_to_scan),
        nb_files - len(files_to_scan),
    )
    total_scans = -(-len(files_to_scan) // OPENGREP_MAX_FILES)
    timed_out_chunks = 0
    unscanned_files = 0
    # Run opengrep multiple times if there is a lot of files to avoid issues with shell limits
    for i in range(0, len(files_to_scan), OPENGREP_MAX_FILES):
        current_app.logger.info(
            "[Analysis %i] Opengrep execution %i / %i",
            analysis.id,
            int(i / OPENGREP_MAX_FILES) + 1,
            total_scans,
        )
        files_chunk = files_to_scan[i : i + OPENGREP_MAX_FILES]
        outputs = {"json": os.path.join(reports_path, f"sast_report_{i}.json")}
        if "SARIF" in exports:
            outputs["sarif"] = os.path.join(reports_path, f"sast_report_{i}.sarif")
        if "TEXT" in exports:
            outputs["text"] = os.path.join(reports_path, f"sast_report_{i}.txt")
        res = opengrep_invoke(analysis, files_chunk, project_rules_path, outputs)
        if res is None:
            timed_out_chunks += 1
            unscanned_files += len(files_chunk)
            continue
        # Load results into the analysis object
        load_sast_scan_results(analysis, res)
    current_app.logger.info("[Analysis %i] SAST scan (opengrep) finished", analysis.id)
    if timed_out_chunks:
        return [
            f"SAST (opengrep): {timed_out_chunks}/{total_scans} execution(s) timed out after "
            f"{OPENGREP_TIMEOUT} seconds, {unscanned_files}/{len(files_to_scan)} files were "
            "not scanned: results are incomplete."
        ]
    return []


def opengrep_invoke(
    analysis: Analysis,
    files_to_scan: list[str],
    project_rules_path: str,
    outputs: dict[str, str],
) -> str | None:
    """Launch a opengrep scan.

    Args:
        analysis (Analysis): corresponding analysis (for logging)
        files_to_scan (list): files' paths to be scanned
        project_rules_path (str): path to the folder with opengrep YML rules
        outputs (dict): output format ("json", "sarif", "text") -> destination file path

    Returns:
        str | None: opengrep's JSON output. "" when no file to scan, None when timeout.
    """
    if len(files_to_scan) <= 0:
        return ""
    cmd = [
        OPENGREP,
        "scan",
        "--config",
        project_rules_path,
        "--dataflow-traces",
        "--disable-nosem",
        "--json"
    ]
    cmd += [f"--{fmt}-output={path}" for fmt, path in outputs.items()]
    cmd += files_to_scan
    current_app.logger.info(
        "[Analysis %i] Opengrep outputs: %s", analysis.id, ", ".join(outputs.values())
    )
    result = ""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=OPENGREP_TIMEOUT
        ).stdout
    # Other exceptions will be catched in async_scan()
    except subprocess.TimeoutExpired:
        current_app.logger.warning(
            "[Analysis %i] Opengrep scan of %i files was cancelled because exceeding "
            "defined timeout (%i seconds): these files were not scanned",
            analysis.id,
            len(files_to_scan),
            OPENGREP_TIMEOUT,
        )
        # A killed run may have left truncated reports: don't export them
        for path in outputs.values():
            if os.path.isfile(path):
                os.remove(path)
        return None
    return result


def load_sast_scan_results(analysis, opengrep_output):
    """Populate an Analysis object with the result of a Opengrep scan.

    Args:
        analysis (Analysis): corresponding analysis
        opengrep_output (str): Opengrep JSON output as string
    """
    # vulns = list()
    current_app.logger.info(
        "[Analysis %i] Loading opengrep results in database", analysis.id
    )
    if opengrep_output != "":
        json_result = json.loads(opengrep_output)
        if json_result is not None:
            # Ignore errors, focus on results
            if "results" in json_result:
                results = json_result["results"]
                current_app.logger.info(
                    "[Analysis %i] Found %i opengrep results", analysis.id, len(results)
                )
                for c_result in results:
                    title = c_result["check_id"].split(".")[-1]
                    # Is it a new vulnerability or another occurence of a known one?
                    e_vulns = [v for v in analysis.vulnerabilities if v.title == title]
                    if len(e_vulns) == 0:
                        # Create a new vulnerability
                        n_vuln = load_vulnerability(title, c_result)
                        n_vuln.occurences.append(load_occurence(c_result))
                        analysis.vulnerabilities.append(n_vuln)
                    else:
                        # Add an occurence to an existing vulnerability
                        e_vuln = e_vulns[0]
                        e_vuln.occurences.append(load_occurence(c_result))


def load_vulnerability(title, sast_result):
    """Create a vulnerability object from a 'result' element of opengrep JSON results.

    Args:
        title (string): finding's title
        sast_result (dict): 'result' elements with its properties

    Returns:
        Vulnerability: fully populated vulnerability
    """
    vuln = Vulnerability(title=title)
    extra = sast_result["extra"]
    if "message" in extra:
        vuln.description = extra["message"]
    if "metadata" in extra:
        metadata = extra["metadata"]
        if "cwe" in metadata:
            # There may be multiple CWE ids
            if type(metadata["cwe"]) is list:
                vuln.cwe = str(metadata["cwe"][0])
            else:
                vuln.cwe = str(metadata["cwe"])
        if "owasp" in metadata:
            # There may be multiple OWASP ids (eg. 2017, 2021...)
            if type(metadata["owasp"]) is list:
                vuln.owasp = metadata["owasp"][0]
            else:
                vuln.owasp = metadata["owasp"]
        # Add impact, likelihood and confidence if present
        if "impact" in metadata:
            vuln.impact = metadata["impact"]
        if "likelihood" in metadata:
            vuln.likelihood = metadata["likelihood"]
        if "confidence" in metadata:
            vuln.confidence = metadata["confidence"]
        if "references" in metadata:
            vuln.references = " ".join(metadata["references"])
        # Replace rule level/severity by a calculated one
        vuln.severity = extra["severity"]
        generate_severity(vuln)
    return vuln


def load_occurence(sast_result):
    """Create an occurence object from a 'result' element of opengrep JSON results.

    Args:
        sast_result (dict): 'result' elements with its properties

    Returns:
        Occurence: fully populated occurence
    """
    pattern = (
        PROJECTS_SRC_PATH + r"[\/]?\d+[\/]" + SNAPSHOTS_FOLDER + r"[\/]\d+[\/]"
        + EXTRACT_FOLDER_NAME + "[\\/]?"
    )
    clean_path = re.sub(pattern, "", sast_result["path"])
    occurence = Occurence(
        file_path=clean_path, match_string=sast_result["extra"]["lines"]
    )
    occurence.position = Position(
        line_start=sast_result["start"]["line"],
        line_end=sast_result["end"]["line"],
        column_start=sast_result["start"]["col"],
        column_end=sast_result["end"]["col"],
    )
    # Handle dataflow in case of taint mode rule
    if "extra" in sast_result and "dataflow_trace" in sast_result["extra"]:
        occurence.dataflow = list()
        current_dataflow = sast_result["extra"]["dataflow_trace"]
        # Taint source
        if "taint_source" in current_dataflow:
            taint_source = current_dataflow["taint_source"][1]
            occurence.dataflow.append(
                DataflowPosition(
                    content=taint_source[1],
                    line_start=taint_source[0]["start"]["line"],
                    line_end=taint_source[0]["end"]["line"],
                    column_start=taint_source[0]["start"]["col"],
                    column_end=taint_source[0]["end"]["col"],
                )
            )
        # Intermediate variables
        if "intermediate_vars" in current_dataflow:
            for c_var in current_dataflow["intermediate_vars"]:
                occurence.dataflow.append(
                    DataflowPosition(
                        content=c_var["content"],
                        line_start=c_var["location"]["start"]["line"],
                        line_end=c_var["location"]["end"]["line"],
                        column_start=c_var["location"]["start"]["col"],
                        column_end=c_var["location"]["end"]["col"],
                    )
                )
        # Taint sink
        if "taint_sink" in current_dataflow:
            taint_sink = current_dataflow["taint_sink"][1]
            occurence.dataflow.append(
                DataflowPosition(
                    content=taint_sink[1],
                    line_start=taint_sink[0]["start"]["line"],
                    line_end=taint_sink[0]["end"]["line"],
                    column_start=taint_sink[0]["start"]["col"],
                    column_end=taint_sink[0]["end"]["col"],
                )
            )
    return occurence


def generate_opengrep_options(analysis):
    """Generate opengrep options depending on the attributes of an analysis.

    Args:
        analysis (Analysis): generate options for this analysis and parent project

    Returns:
        files_to_scan (list): files' paths to be scanned
        scan_path (str): root folder of the project's sources
        project_rules_path (str): path to the folder with opengrep YML rules
        ignore (set): patterns of paths / filenames to skip
    """
    current_app.logger.info("[Analysis %i] Setting up opengrep options", analysis.id)
    # Define the scan path
    scan_path = analysis.snapshot.extract_path
    current_app.logger.info("[Analysis %i] Scan path: %s", analysis.id, scan_path)
    # Define rules path
    project_rules_path = analysis.rules_path
    current_app.logger.info(
        "[Analysis %i] Rules path: %s", analysis.id, project_rules_path
    )
    # Consolidate ignore list
    ignore = parse_ignore_list(analysis.ignore_filenames)
    current_app.logger.info("[Analysis %i] Ignore list: %s", analysis.id, str(ignore))
    # Get all files corresponding to target extensions in project's source
    files_to_scan = list()
    for c_rule_pack in analysis.rule_packs:
        for c_language in c_rule_pack.languages:
            # Remove empty elements
            extensions = filter(None, c_language.extensions.split(","))
            for c_ext in extensions:
                files_to_scan += glob(
                    pathname=os.path.join(scan_path, "**", "*" + c_ext), recursive=True
                )
    current_app.logger.info(
        "[Analysis %i] Found %i files to scan", analysis.id, len(files_to_scan)
    )
    return (files_to_scan, scan_path, project_rules_path, ignore)


def import_rules(analysis, rule_folder):
    """Copy all YML files corresponding to rules of an analysis' rule packs into a folder.

    Args:
        analysis (Analysis): analysis whose rule packs' rules are copied
        rule_folder (str): destination folder (usually analysis.rules_path), created if needed
    """
    if os.path.isdir(rule_folder):
        rmtree(rule_folder)
    os.makedirs(rule_folder)
    for c_rule_pack in analysis.rule_packs:
        for c_rule in c_rule_pack.rules:
            src = os.path.join(RULES_PATH, c_rule.file_path)
            # Local custom rule
            if c_rule.repository is None or c_rule.category is None:
                dst = os.path.join(
                    rule_folder,
                    c_rule.title + next(iter(RULE_EXTENSIONS)),
                )
            # Repository rule
            else:
                dst = os.path.join(
                    rule_folder,
                    c_rule.repository.name
                    + "_"
                    + c_rule.category
                    + "."
                    + c_rule.title
                    + next(iter(RULE_EXTENSIONS)),
                )
            copy_rule(src, dst, c_rule.title)
            current_app.logger.debug(
                "Imported rule for project with id=%i: %s",
                analysis.project.id,
                dst,
            )


def copy_rule(src: str, dst: str, rule_id: str) -> None:
    """Copy the rule `rule_id` of the YAML rule file `src` into `dst`.

    A file holding a single rule is copied as is. From a file holding several rules,
    only `rule_id` is written: copying the whole file would run its other rules too
    (even if they are not in the rule pack), once per selected rule of that file.
    """
    with open(src) as f:
        content = safe_load(f)
    rules = content.get("rules") if isinstance(content, dict) else None
    if not isinstance(rules, list) or len(rules) <= 1:
        copyfile(src, dst)
        return
    selected = [r for r in rules if isinstance(r, dict) and r.get("id") == rule_id]
    with open(dst, "w") as f:
        safe_dump({"rules": selected}, f, sort_keys=False, allow_unicode=True)


def vulnerabilities_sorted_by_severity(analysis):
    """Get vulnerabilities of an analysis sorted by their severity level (most critical first).

    Args:
        analysis (Analysis): analysis object populated with vulnerabilities

    Returns:
        list: vulnerability objects sorted by severity
    """
    r_vulns = list()
    for severity in (
        SEVERITY_CRITICAL,
        SEVERITY_HIGH,
        SEVERITY_MEDIUM,
        SEVERITY_LOW,
        SEVERITY_INFO,
    ):
        r_vulns += [
            vuln for vuln in analysis.vulnerabilities if vuln.severity == severity
        ]
    return r_vulns


##
## SCA scan utils
##


def sca_scan(analysis: Analysis) -> tuple[list[dict], list[str]]:
    """Launch a depscan scan. SBOM (Software Bill OfMaterials) generated with cdxgen.
    `--no-install-deps` option for now (no transitive dependencies but no arbitrary code execution)

    Args:
        analysis (Analysis): corresponding analysis

    Returns:
        tuple[list[dict], list[str]]: one VDR (CycloneDX 1.6 JSON);
        warnings for the user when depscan failed.
    """
    current_app.logger.info("[Analysis %i] Starting SCA scan (depscan)", analysis.id)
    source_path = os.path.abspath(analysis.snapshot.extract_path)
    current_app.logger.info(
        "[Analysis %i] Depscan source path: %s", analysis.id, source_path
    )
    output_folder = os.path.abspath(analysis.reports_path)
    current_app.logger.info(
        "[Analysis %i] Depscan output folder: %s", analysis.id, output_folder
    )
    # Clean previous depscan results
    delete_sca_files(output_folder)
    env = depscan_environment()
    warnings: list[str] = []
    current_app.logger.info(
        "[Analysis %i] Depscan execution (vdb: %s)", analysis.id, env["VDB_HOME"]
    )
    try:
        process = subprocess.run(
            cwd=source_path,
            timeout=DEPSCAN_TIMEOUT,
            capture_output=True,
            text=True,
            env=env,
            args=[
                DEPSCAN,
                "--no-banner",
                "--no-vuln-table",
                "--vdb-scope",
                "app",
                # "=" form: argparse refuses a separate value starting with "--"
                "--cdxgen-args=--no-install-deps",
                "--src",
                source_path,
                "--reports-dir",
                output_folder,
            ],
        )
        if process.returncode != 0:
            current_app.logger.error(
                "[Analysis %i] Depscan exited with code %i:\n%s\n%s",
                analysis.id,
                process.returncode,
                process.stdout,
                process.stderr,
            )
            warnings.append(
                f"SCA (depscan): exited with code {process.returncode}, see the scan log: "
                "dependency results are missing or incomplete."
            )
        else:
            current_app.logger.info(process.stdout)
    # Other exceptions will be catched in async_scan()
    except subprocess.TimeoutExpired:
        current_app.logger.warning(
            "[Analysis %i] Depscan scan was cancelled because exceeding defined timeout (%i seconds)",
            analysis.id,
            DEPSCAN_TIMEOUT,
        )
        warnings.append(
            f"SCA (depscan): timed out after {DEPSCAN_TIMEOUT} seconds: dependency "
            "results are missing or incomplete."
        )
    if not warnings and not glob(os.path.join(output_folder, "sbom-*.cdx.json")):
        current_app.logger.error(
            "[Analysis %i] Depscan wrote no SBOM in %s", analysis.id, output_folder
        )
        warnings.append(
            "SCA (depscan): no SBOM was generated, see the scan log: dependency results "
            "are missing."
        )
    # Return depscan JSON results as a list of dicts
    result = list()
    for vdr_file in sorted(glob(pathname=os.path.join(output_folder, "*.vdr.json"))):
        with open(vdr_file) as f:
            vdr = json.load(f)
        sbom_file = vdr_file[: -len(".vdr.json")] + ".cdx.json"
        if os.path.isfile(sbom_file):
            with open(sbom_file) as f:
                merge_sbom_properties(vdr, json.load(f))
        result.append(vdr)
    current_app.logger.info("[Analysis %i] SCA scan (depscan) finished", analysis.id)
    return result, warnings


def depscan_environment() -> dict[str, str]:
    """remove VIRTUAL_ENV, CONDA_PREFIX, so cdxgen does not read grepmarx venv
    set VDB_HOME for vuln db path"""
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("VIRTUAL_ENV", "CONDA_PREFIX")
    }
    env.setdefault("VDB_HOME", os.path.join(os.getcwd(), DEPSCAN_DEFAULT_VDB_HOME))
    return env


def merge_sbom_properties(vdr: dict, sbom: dict) -> None:
    """Copy the component properties of an SBOM into the matching (same bom-ref)
    components of its VDR"""
    properties = {
        c["bom-ref"]: c["properties"]
        for c in sbom.get("components", [])
        if "bom-ref" in c and "properties" in c
    }
    for component in vdr.get("components", []):
        if "properties" not in component and component.get("bom-ref") in properties:
            component["properties"] = properties[component["bom-ref"]]


def delete_sca_files(folder: str) -> None:
    for filename in os.listdir(folder):
        if "depscan" in filename or "sbom" in filename:
            file_path = os.path.join(folder, filename)
            if os.path.isfile(file_path) or os.path.islink(file_path):
                try:
                    os.unlink(file_path)
                except Exception as e:
                    current_app.logger.error("Failed to delete %s: %s" % (file_path, e))


def parse_insights(value: str) -> dict[str, bool]:
    """Map the ``depscan:insights`` property of a depscan VDR to the insight columns of
    VulnerableDependency (keys of INSIGHTS_MAPPING). depscan 6 parsing.

    """
    labels = {label: key for key, label in INSIGHTS_MAPPING.items()}
    insights = dict.fromkeys(INSIGHTS_MAPPING, False)
    for insight in re.split(r"\\n|\n", value):
        insight = insight.strip()
        if insight.startswith("Endpoint-"):
            insight = insight.removeprefix("Endpoint-")
            insight = insight[:1].upper() + insight[1:]
        if re.fullmatch(r"Used in \d+ locations?", insight):
            insight = INSIGHTS_MAPPING["direct_usage"]
        if insight in labels:
            insights[labels[insight]] = True
    return insights


def load_sca_scan_results(analysis: Analysis, dict_sca_results: list[dict]) -> None:
    """Populate an Analysis object with the result of an SCA (depscan) scan.

    Args:
        analysis (Analysis): corresponding analysis
        dict_sca_results (list[dict]): depscan VDRs (CycloneDX 1.6 JSON)
    """
    vuln_deps = list()
    current_app.logger.info(
        "[Analysis %i] Loading depscan results in database", analysis.id
    )
    # Prepare regex pattern to remove absolute path from filenames
    pattern = f".*/{re.escape(analysis.snapshot.extract_path)}/"
    for sca_results in dict_sca_results:
        vulnerabilities = sca_results.get("vulnerabilities", [])
        current_app.logger.info(
            "[Analysis %i] Found %i depscan results", analysis.id, len(vulnerabilities)
        )
        components = {
            c["bom-ref"]: c for c in sca_results.get("components", []) if "bom-ref" in c
        }
        for c_vuln in vulnerabilities:
            # Identify the affected dependency from its package URL
            # (eg. pkg:npm/%40babel/core@7.0.0 -> type npm, ref @babel/core, name core)
            affects = c_vuln.get("affects") or [{}]
            purl_str = affects[0].get("ref") or c_vuln["bom-ref"].split("/", 1)[-1]
            try:
                purl = PackageURL.from_string(purl_str)
                pkg_type = purl.type
                pkg_name = purl.name
                pkg_ref = f"{purl.namespace}/{purl.name}" if purl.namespace else purl.name
                purl_version = purl.version or ""
            except ValueError:
                current_app.logger.warning(
                    "[Analysis %i] Invalid package URL in depscan results: %s",
                    analysis.id,
                    purl_str,
                )
                pkg_type = pkg_ref = pkg_name = purl_str
                purl_version = ""
            # Get the source URL
            source = "N/A"
            if "url" in c_vuln.get("source", {}):
                source = c_vuln["source"]["url"]
            elif "url" in c_vuln:
                source = c_vuln["url"]
            # Retrieve ratings information
            severity = cvss_score = cvss_version = "N/A"
            if c_vuln.get("ratings"):
                rating = c_vuln["ratings"][0]
                severity = rating.get("severity", severity)
                cvss_score = rating.get("score", cvss_score)
                cvss_version = rating.get("method", cvss_version)
            # Affected version: the one in the package URL (depscan 6 gives a version
            # range in the "affected" entry), fixed version: the "unaffected" entry
            version = purl_version
            fix_version = ""
            for v in affects[0].get("versions", []):
                if v.get("status") == "affected" and not version and v.get("version"):
                    version = v["version"]
                elif v.get("status") == "unaffected" and v.get("version"):
                    fix_version = v["version"]
            # Priority and insights
            prioritized = False
            insights = dict.fromkeys(INSIGHTS_MAPPING, False)
            for v in c_vuln.get("properties", []):
                if v.get("name") == "depscan:prioritized" and v.get("value") == "true":
                    prioritized = True
                elif v.get("name") == "depscan:insights":
                    insights = parse_insights(v.get("value", ""))
            # Register CWEs if any
            cwes = ",".join(str(c) for c in c_vuln.get("cwes", []))
            # Get advisories
            advisories = [
                VulnerableDependencyReference(title=adv.get("title"), url=adv.get("url"))
                for adv in c_vuln.get("advisories", [])
                if adv.get("url")
            ]
            # Gets dependency tree (package URLs, kept as name@version)
            dep_str = None
            detail = c_vuln.get("analysis", {}).get("detail", "")
            if detail.startswith("Dependency Tree: "):
                try:
                    dep_lst = json.loads(detail.removeprefix("Dependency Tree: "))
                    dep_str = ",".join(dep.split("/")[-1] for dep in dep_lst)
                except ValueError:
                    pass
            # Gets the dependency's sources from the components (properties merged
            # from the SBOM by sca_scan())
            comp_src = ""
            for c_comp_property in components.get(affects[0].get("ref"), {}).get(
                "properties", []
            ):
                if c_comp_property.get("name") == "SrcFile":
                    new_src = re.sub(pattern, "", c_comp_property["value"])
                    comp_src = f"{comp_src}{new_src},"
            # Populate VulnerableDependency object
            vuln_dep = VulnerableDependency(
                common_id=c_vuln["id"],
                bom_ref=c_vuln["bom-ref"],
                pkg_type=pkg_type,
                pkg_ref=pkg_ref,
                pkg_name=pkg_name,
                dependency_tree=dep_str,
                source=source,
                severity=severity,
                cvss_score=cvss_score,
                cvss_version=cvss_version,
                cwes=cwes,
                description=c_vuln.get("detail") or c_vuln.get("description", ""),
                recommendation=c_vuln.get("recommendation", ""),
                version=version,
                fix_version=fix_version,
                prioritized=prioritized,
                source_files=comp_src,
            )
            vuln_dep.advisories = advisories
            # Add insights
            for key, value in insights.items():
                setattr(vuln_dep, key, value)
            vuln_deps.append(vuln_dep)
    # Add the VulnerableDependency objects into the analysis
    analysis.vulnerable_dependencies = vuln_deps


def md2html(string):
    """A very quick and dirty way to make markdown descriptions a bit more presentable
    in HTML. The goal is not to have full markdown support, but only to handle
    most commonly used syntax in CVE descriptions: titles, code, line breaks...

    Args:
        string (String): markdown string to convert to HTML
    """
    # Encode any HTML present in the original description to avoid XSS
    string = html.escape(string)
    # Place titles in <strong>
    string = re.sub(r"^#+\s*(.*)", r"<strong>\1</strong>", string, flags=re.MULTILINE)
    # Place code samples in <pre>
    string = re.sub(
        r"```(.*?)```",
        r'<pre class="modal-code text-monospace">\1</pre>',
        string,
        flags=re.DOTALL,
    )
    # Place backticks terms in <code>
    string = re.sub(r"`(.*?)`", r"<code>\1</code>", string)
    # Replace line breaks with <br />
    string = re.sub(r"\n", "<br />", string)
    # Allow maximum 2 consecutive <br />
    string = re.sub(r"(<br\s*/?>\s*){3,}", "<br /><br />", string)
    return string


def get_all_dep_keys(analysis):
    keys = list(analysis.vulnerable_dependencies[0].__dict__.keys())

    ## Remove bad keys
    sorted_keys = list(x for x in keys if not x.startswith("_"))
    return sorted_keys

def create_different_dep_dict(deps):
    dep_dict = defaultdict(list)
    for dep in deps:
        pkg_type = getattr(dep, "pkg_type", "unknown")
        dep_dict[pkg_type].append(dep)
    dep_dict = dict(dep_dict)
    return dep_dict
##
## Inspector scan utils
##


def inspector_scan(analysis: Analysis) -> tuple[dict | str, list[str]]:
    """Microsoft Application Inspector is a software source code characterization tool
    that helps identify coding features of first or third party software components based
    on well-known library/API calls and is helpful in security and non-security use cases.

    Args:
        analysis (Analysis): corresponding analysis

    Returns:
        tuple[dict | str, list[str]]: the JSON report. ""  when none.
        warnings when scan fails.
    """
    current_app.logger.info(
        "[Analysis %i] Starting Inspector scan (ApplicationInspector)", analysis.id
    )
    source_path = analysis.snapshot.extract_path
    output_file = os.path.join(os.path.abspath(analysis.reports_path), "inspector_report.json")
    # delete previous report
    if os.path.exists(output_file):
        os.remove(output_file)
    failure = "see the scan log: detected features are missing."
    try:
        # Call to external binary: ApplicationInspector.CLI
        process = subprocess.run(
            [
                APPLICATION_INSPECTOR,
                "analyze",
                "--no-show-progress",
                "--console-verbosity",
                "Information",
                "--source-path",
                f"{source_path}/",
                "--output-file-format",
                "json",
                "--output-file-path",
                output_file,
            ],
            capture_output=True,
            text=True,
            timeout=APPLICATION_INSPECTOR_TIMEOUT,
        )
        current_app.logger.info(process.stdout)
        if process.returncode != 0:
            current_app.logger.warning(
                "[Analysis %i] ApplicationInspector exited with code %i:\n%s",
                analysis.id,
                process.returncode,
                process.stderr,
            )
    # Other exceptions will be catched in async_scan()
    except subprocess.TimeoutExpired:
        current_app.logger.warning(
            "[Analysis %i] ApplicationInspector scan was cancelled because exceeding defined timeout (%i seconds)",
            analysis.id,
            APPLICATION_INSPECTOR_TIMEOUT,
        )
        # A killed run may have left a truncated report
        if os.path.exists(output_file):
            os.remove(output_file)
        return "", [
            f"Inspector (ApplicationInspector): timed out after "
            f"{APPLICATION_INSPECTOR_TIMEOUT} seconds, {failure}"
        ]
    if not os.path.exists(output_file):
        current_app.logger.error(
            "[Analysis %i] Application Inspector output file not found: %s",
            analysis.id,
            output_file,
        )
        return "", [f"Inspector (ApplicationInspector): no report was written, {failure}"]
    try:
        with open(output_file) as f:
            json_result = json.load(f)
    except json.JSONDecodeError:
        current_app.logger.error(
            "[Analysis %i] Error when gathering results file for Application Inspector scan (file is probably empty)",
            analysis.id,
        )
        return "", [f"Inspector (ApplicationInspector): the report is unreadable, {failure}"]
    current_app.logger.info(
        "[Analysis %i] Inspector scan (ApplicationInspector) finished", analysis.id
    )
    return json_result, []


def load_inspector_results(analysis, inspector_result):
    """Populate an AppInspector object with the result of a Application Inspector scan.

    Args:
        inspector_result (str): Application Inspector JSON output
        Analysis (Analysis): Corresponding analysis
    """
    current_app.logger.info(
        "[Analysis %i] Loading AppInspector results in database", analysis.id
    )
    match = list()
    # create a new app inspector
    analysis.appinspector = AppInspector()
    if inspector_result != "":
        if "metaData" in inspector_result:
            data = inspector_result["metaData"]
            if "detailedMatchList" in data:
                detailed = data["detailedMatchList"]
                current_app.logger.info(
                    "[Analysis %i] Found %i AppInspector results",
                    analysis.id,
                    len(detailed),
                )
                # we go through the dictionary again and again
                for data_in_detailed in detailed:
                    title = data_in_detailed["ruleName"]
                    e_match = [m for m in match if m.title == title]
                    if len(e_match) == 0:
                        # Creation of a match and an associated tag
                        n_match = load_match(title, data_in_detailed)
                        n_match.tag.append(load_tags(data_in_detailed))
                        match.append(n_match)
                    else:
                        e_matchs = e_match[0]
                        e_matchs.tag.append(load_tags(data_in_detailed))
                        analysis.appinspector.match = match


def load_match(title, detailed):
    """Create a match object from a 'result' element of app_inspector JSON results.

    Args:
        title (string): finding's title
        inspector_result (dict): 'result' elements with its properties

    Returns:
        Match: fully populated match
    """

    match = Match(title=title)
    if detailed != "":
        if "ruleDescription" in detailed:
            match.description = detailed["ruleDescription"]
        if "pattern" in detailed:
            match.pattern = detailed["pattern"]
        if "fileName" in detailed:
            match.filename = detailed["fileName"]
        if "tags" in detailed and len(detailed["tags"]):
            match.tags = detailed["tags"][0]

    return match


def load_tags(data_in_detailed):
    """Create an tags and occurencde object from a 'data' element of application inspector JSON results.

    Args:
        data_in_detailed (dict): 'data' elements with its properties

    Returns:
        Occurence: fully populated occurence
    """
    tags = InspectorTag(
        start_line=data_in_detailed["startLocationLine"],
        start_column=data_in_detailed["startLocationColumn"],
        end_column=data_in_detailed["endLocationColumn"],
        end_line=data_in_detailed["endLocationLine"],
        excerpt=data_in_detailed["excerpt"],
        filename=data_in_detailed["fileName"],
    )
    if "severity" in data_in_detailed:
        tags.severity = data_in_detailed["severity"]
    return tags


def analysis_log_to_file(analysis):
    """Add to the current logger a handler in order to log analysis events into a local file.

    Args:
        analysis (Analysis): corresponding analysis
    """
    # Remove remaining handlers from other scans
    current_app.logger.handlers.clear()
    # Add a new handler to write in the current analysis local logs
    os.makedirs(analysis.path, exist_ok=True)
    handler = logging.FileHandler(os.path.abspath(analysis.log_path))
    formatter = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )
    handler.setFormatter(formatter)
    current_app.logger.addHandler(handler)


def progress(analysis, progress):
    analysis.progress = progress
    analysis.progress_updated_on = datetime.now()
    db.session.commit()

# Export MD Functions

def sort_md_options(md_options):

    sorted_options = []

    if "common_id" in md_options:
        sorted_options.append("common_id")
        md_options.remove("common_id")
    if "version" in md_options:
        sorted_options.append("version")
        md_options.remove("version")
    if "fix_version" in md_options:
        sorted_options.append("fix_version")
        md_options.remove("fix_version")
    if "severity" in md_options:
        sorted_options.append("severity")
        md_options.remove("severity")
    if "cvss_score" in md_options:
        sorted_options.append("cvss_score")
        md_options.remove("cvss_score")

    for option in md_options:
        sorted_options.append(option)

    return sorted_options

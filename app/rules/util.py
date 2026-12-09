# -*- encoding: utf-8 -*-
"""
Copyright (c) 2021 - present Orange Cyberdefense
"""

import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from glob import glob
from datetime import datetime
from shutil import rmtree
from urllib.parse import urlparse, urlunparse

import git
from flask import current_app
from app import db
from app.constants import (
    LOCAL_RULES,
    RULE_EXTENSIONS,
    RULES_PATH,
    LOCAL_RULES_PATH,
    OPENGREP,
    OPENGREP_VALIDATE_TIMEOUT,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
)
from app.rules.models import Rule, RuleRepository, SupportedLanguage
from yaml import YAMLError, safe_load

##
## Rule utils
##


def get_languages_names():
    supported_languages = SupportedLanguage.query.all()
    language_names = []

    for language in supported_languages:
        language_names.append(language.name)

    return language_names


def sync_db(rules_folder: str) -> list[str]:
    """Parse all opengrep YAML rule files in the given folder, and for each
    rule create new a Rule object and persist it in the database. Existing rules ID
    are kept to preserve rule packs consistency.

    Args:
        rules_folder (str): path of the folder containing opengrep YAML rule files

    Returns:
        list[str]: problems for the user (skipped folders, invalid files)
    """
    problems: list[str] = []
    registered = {repo.name for repo in RuleRepository.query.all()} | {LOCAL_RULES}
    skipped_folders = set()
    # Get all YML files in the folder
    rules_filenames = list()
    for c_ext in RULE_EXTENSIONS:
        rules_filenames += glob(
            pathname=os.path.join(rules_folder, "**", "*" + c_ext), recursive=True
        )
    # Group files by top-level folder (one validation per repository)
    by_folder: dict[str, list[str]] = {}
    for c_filename in sorted(rules_filenames):
        folder = os.path.relpath(c_filename, rules_folder).split(os.path.sep)[0]
        if folder not in registered:
            skipped_folders.add(folder)
        else:
            by_folder.setdefault(folder, []).append(c_filename)
    for folder, filenames in by_folder.items():
        validation = validate_rules(os.path.join(rules_folder, folder))
        if validation is None:
            problems.append(f"{folder}/: opengrep could not run, rules were not validated")
        for c_filename in filenames:
            try:
                problems += save_rule_in_db(c_filename, validation)[1]
            # Unexpected content: skip the file, keep syncing the others
            except Exception as e:
                current_app.logger.exception("Rule file skipped: %s", c_filename)
                problems.append(f"{os.path.relpath(c_filename, rules_folder)}: skipped ({e!r})")
    for folder in sorted(skipped_folders):
        current_app.logger.warning(
            "Folder `%s' doesn't match a registered rule repository: its rules were not imported",
            folder,
        )
        problems.insert(
            0,
            f"{folder}/: not a registered rule repository, its rules were not imported "
            f"(add the repository in Administration, or move the rules to {LOCAL_RULES}/)",
        )
    db.session.commit()
    # Research & destroy rules in DB which doesn't exist on the FS (or in a skipped folder)
    all_rules = Rule.query.all()
    for rule in all_rules:
        if not os.path.isfile(os.path.join(rules_folder, rule.file_path)) or (
            rule.file_path.split(os.path.sep)[0] in skipped_folders
        ):
            current_app.logger.info(
                "Delete from DB rule which isn't in repos anymore: %s", rule.file_path + " / " + rule.title
            )
            db.session.delete(rule)
    db.session.commit()
    return problems


@dataclass
class RuleValidation:
    """Errors reported by `opengrep --validate`. Most errors name their file; rule parse
    errors (eg. an invalid pattern) only name the rule, as
    "<folder of the file, relative to the current directory, dotted>.<rule id>"."""

    by_file: dict[str, list[str]] = field(default_factory=dict)  # normalized path -> messages
    by_rule_id: dict[str, str] = field(default_factory=dict)  # dotted rule id -> message

    def errors_for(self, filename: str, rule_ids: list[str] | None = None) -> list[str]:
        """Messages for a rule file and rule_ids"""
        errors = list(self.by_file.get(os.path.normpath(filename), []))
        prefix = os.path.dirname(os.path.relpath(filename)).replace(os.path.sep, ".")
        for rule_id in rule_ids or []:
            message = self.by_rule_id.get(f"{prefix}.{rule_id}" if prefix else rule_id)
            if message:
                errors.append(f"rule '{rule_id}': {message}")
        return errors


def validate_rules(path: str) -> RuleValidation | None:
    """Validate a rule file or folder with `opengrep scan --validate`.
    Args:
        path (str): rule file or folder.

    Returns:
        RuleValidation | None: the errors, or None if opengrep could not run
    """
    try:
        process = subprocess.run(
            [OPENGREP, "scan", "--validate", "--config", path, "--json", "--quiet"],
            capture_output=True,
            text=True,
            timeout=OPENGREP_VALIDATE_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        current_app.logger.error("opengrep --validate failed on %s: %r", path, e)
        return None
    # A valid configuration gives exit code 0 and no output at all
    if process.returncode == 0 and not process.stdout.strip():
        return RuleValidation()
    try:
        output = json.loads(process.stdout)
    except ValueError:
        current_app.logger.error(
            "opengrep --validate on %s exited with code %i without JSON output:\n%s",
            path,
            process.returncode,
            process.stderr,
        )
        return None
    validation = RuleValidation()
    for error in output.get("errors", []):
        # Lint advice on a valid rule (eg. "Two identical pattern clauses were
        # detected"): the rule runs, don't reject it
        if error.get("type") == "Semgrep match found":
            continue
        # Short text: "long_msg", or the line after "Rule parse error in rule <id>:"
        message = error.get("message", "")
        text = error.get("long_msg") or (message.splitlines()[1:2] or [message])[0].strip()
        # First sentence only (some messages go on with advice)
        text = text.split(". ")[0].rstrip(".")
        if not error.get("long_msg") and error.get("type"):
            text = f"{error['type']}: {text}"  # eg. "Invalid YAML: ...", "Rule parse error: ..."
        line = (error.get("spans") or [{}])[0].get("start", {}).get("line")
        if line:
            text = f"line {line}: {text}"
        if error.get("path"):
            validation.by_file.setdefault(os.path.normpath(error["path"]), []).append(text)
        elif error.get("rule_id"):
            validation.by_rule_id[error["rule_id"]] = text
        else:
            current_app.logger.warning("opengrep --validate on %s: %s", path, message)
    return validation


def save_rule_in_db(
    filename: str, validation: RuleValidation | None = None
) -> tuple[int, list[str]]:
    """Add (or update) in the database opengrep rule file.

    Args:
        filename (str): path of the rule file, under RULES_PATH
        validation (RuleValidation | None): opengrep's validation. None: not validated

    Returns:
        tuple[int, list[str]]: number of rules imported, problems for the user
    """
    imported = 0
    file_path = filename.replace(RULES_PATH, "")
    # Repository name is the folder name of the rule file
    repository = file_path.split(os.path.sep)[0]
    try:
        with open(filename, "r") as yml_stream:
            yml_rules = safe_load(yml_stream)
    except (YAMLError, UnicodeDecodeError) as e:
        current_app.logger.info("Rule YAML file was skipped because not parseable: %s", filename)
        current_app.logger.debug(e)
        errors = validation.errors_for(filename) if validation else []
        return 0, [f"{file_path}: {'; '.join(errors or ['not parseable YAML'])}"]
    if not isinstance(yml_rules, dict) or "rules" not in yml_rules or file_path.endswith(".test.yaml"):
        return 0, []
    if not isinstance(yml_rules["rules"], list):
        return 0, [f"{file_path}: 'rules' is not a list"]
    if validation:
        rule_ids = [r["id"] for r in yml_rules["rules"] if isinstance(r, dict) and isinstance(r.get("id"), str)]
        errors = validation.errors_for(filename, rule_ids)
        if errors:
            current_app.logger.info("Rule file rejected by opengrep: %s: %s", filename, errors)
            return 0, [f"{file_path}: {'; '.join(errors)}"]
    category = ".".join(file_path.split(os.path.sep)[1:][:-1])
    rule_repository = RuleRepository.query.filter_by(name=repository).first()
    supported_languages = SupportedLanguage.query.all()
    # Rule ids found in the file, to delete rules removed from it
    rule_ids = set()
    for c_rule in yml_rules["rules"]:
        metadata = c_rule.get("metadata") if isinstance(c_rule.get("metadata"), dict) else {}
        # Skip deprecated rules
        if metadata.get("deprecated"):
            continue
        rule_ids.add(c_rule["id"])
        # A file may hold several rules: look a rule up by file and id
        rule = Rule.query.filter_by(file_path=file_path, title=c_rule["id"]).first()
        # Create a new rule only if it doesn't correspond to an existing
        # rule, in order to keep ids and not break RulePacks
        if rule is None:
            rule = Rule()
            db.session.add(rule)
        # Basic rule information
        rule.title = c_rule["id"]
        rule.file_path = file_path
        rule.repository = rule_repository
        rule.category = category
        # Associate the rule with a known, supported language
        if "languages" in c_rule:
            # reset to avoid duplicates in RuleToSupportedLanguageAssociation!
            rule.languages = list()
            for c_language in c_rule["languages"]:
                for c_sl in supported_languages:
                    # Check if the SupportedLanguage's name or shortname matches with the rule's language
                    if c_sl.name.lower() == c_language.lower() or (
                        c_sl.shortname is not None
                        and c_sl.shortname.lower() == c_language.lower()
                    ):
                        rule.languages.append(c_sl)
        # Add metadata: OWASP and CWE ids
        if "cwe" in metadata:
            # There may be multiple CWE ids
            if type(metadata["cwe"]) is list:
                rule.cwe = metadata["cwe"][0]
            else:
                rule.cwe = metadata["cwe"]
        if "owasp" in metadata:
            # There may be multiple OWASP ids (eg. 2017, 2021...)
            if type(metadata["owasp"]) is list:
                rule.owasp = metadata["owasp"][0]
            else:
                rule.owasp = metadata["owasp"]
        # Add impact, likelihood and confidence if present
        if "impact" in metadata:
            rule.impact = metadata["impact"]
        if "likelihood" in metadata:
            rule.likelihood = metadata["likelihood"]
        if "confidence" in metadata:
            rule.confidence = metadata["confidence"]
        # Replace rule level/severity by a calculated one
        rule.severity = c_rule["severity"]
        generate_severity(rule)
        current_app.logger.debug(
            "Rule imported in DB: %s",
            repository + "/" + rule.category + "/" + rule.title,
        )
        imported += 1
    # Rules removed from the file (or now deprecated)
    for stale in Rule.query.filter_by(file_path=file_path).all():
        if stale.title not in rule_ids:
            current_app.logger.info(
                "Delete from DB rule which isn't in %s anymore: %s", file_path, stale.title
            )
            db.session.delete(stale)
    return imported, []


def local_rule_path(name: str) -> str:
    """normalized path of the local rule file """
    return os.path.join(LOCAL_RULES_PATH, name.replace(" ", "_").lower() + ".yml")


def local_rule_conflicts(name: str, code: str) -> list[str]:
    """eorror on duplicate rule name or id"""
    conflicts = []
    base = local_rule_path(name)[: -len(".yml")]
    for ext in RULE_EXTENSIONS:
        if os.path.exists(base + ext):
            conflicts.append(
                f"a local rule file named '{os.path.basename(base + ext)}' already exists: "
                "choose another name"
            )
    try:
        content = safe_load(code)
    except YAMLError:
        return conflicts  # reported by the validation
    rules = content.get("rules") if isinstance(content, dict) else None
    ids = {r["id"] for r in rules or [] if isinstance(r, dict) and isinstance(r.get("id"), str)}
    if ids:
        for rule in Rule.query.filter(Rule.repository_id.is_(None), Rule.title.in_(ids)):
            conflicts.append(f"rule id '{rule.title}' is already used by local rule {rule.file_path}")
    return conflicts


def add_new_rule(name: str, code: str) -> str:
    """Write a new local rule file and return its path"""
    # Make sure the local rule directory exists
    os.makedirs(LOCAL_RULES_PATH, exist_ok=True)
    rule_path = local_rule_path(name)
    # Save the rule file
    with open(rule_path, "x") as new_rule:
        new_rule.write(code)
    return rule_path


def generate_severity(roc):
    """Generates a severity level (critical, high, medium, low, info) calculated from a
    rule's/vulnerability's impact, likelihood and confidence levels.

    If these levels are not present, original severity level will be transformed such as:
    - INFO => SEVERITY_INFO
    - WARNING => SEVERITY_LOW
    - ERROR => SEVERITY_MEDIUM

    Args:
        roc (Rule/Vulnerability): rule/vulnerability object already populated with at least the original severity level
    """
    if (
        roc.impact is not None
        and roc.likelihood is not None
        and roc.confidence is not None
    ):
        total = 0
        for level in (roc.impact, roc.likelihood, roc.confidence):
            if level == "HIGH":
                total += 3
            elif level == "MEDIUM":
                total += 2
            else:
                total += 1
        if total > 7:
            roc.severity = SEVERITY_CRITICAL
        elif total > 5:
            roc.severity = SEVERITY_HIGH
        elif total > 3:
            roc.severity = SEVERITY_MEDIUM
        else:
            roc.severity = SEVERITY_LOW
    else:
        if roc.severity == "ERROR":
            roc.severity = SEVERITY_MEDIUM
        elif roc.severity == "WARNING":
            roc.severity = SEVERITY_LOW
        else:
            roc.severity = SEVERITY_INFO


##
## RulePack utils
##


def validate_languages_rules(form):
    """Check that the 'languages' and 'rules' fields of a rule pack form are valid.

    Args:
        form (dict): form to validate (request.form)

    Returns:
        str: None if the fields are valid, a short error message otherwise
    """
    err = None
    # Need at least one language
    if len(form.languages.data) <= 0:
        err = "Please define at least one associated language for the rule pack"
    # Check the given rule list (comma separated integers)
    if not re.search(r"(\d+,)*\d+", form.rules.data, re.IGNORECASE):
        err = "Please define at least one rule for the rule pack"
    return err


def comma_separated_to_list(comma_separated):
    """Convert a string of comma separated IDs to a list of integers.
    Empty and duplicated elements are omitted.

    Args:
        comma_separated (str): string of comma separated IDs

    Returns:
        list: a list of integers
    """
    # Split the string into a list, then remove empty and duplicate elements
    r_list = list(dict.fromkeys(filter(None, comma_separated.split(","))))
    # Convert elements to integers
    for i in range(0, len(r_list)):
        r_list[i] = int(r_list[i])
    return r_list


##
## RuleRepository utils
##


def clone_rule_repo(repo):
    """Perform a 'clone' operation on the rule repository.
    The rule repository's 'last_update_on' attribute will be updated.

    Args:
        repo (RuleRepository): rule repository to clone
    """
    repo_path = os.path.join(RULES_PATH, repo.name)
    if repo.username is None or repo.token is None:
        clone_uri = repo.uri
    else:
        parsed = urlparse(repo.uri)
        netloc = f"{repo.username}:{repo.token}@{parsed.netloc}"
        clone_uri = urlunparse((
            parsed.scheme,
            netloc,
            parsed.path,
            parsed.params,
            parsed.query,
            parsed.fragment
        ))
    git.Repo.clone_from(clone_uri, repo_path)
    repo.last_update_on = datetime.now()
    db.session.commit()


def pull_rule_repo(repo):
    """Perform a 'pull' operation on the rule repository.
    The rule repository's 'last_update_on' attribute will be updated.

    Args:
        repo (RuleRepository): rule repository to pull
    """
    repo_path = os.path.join(RULES_PATH, repo.name)
    git.cmd.Git(repo_path).pull()
    repo.last_update_on = datetime.now()
    db.session.commit()


def remove_rule_repo(repo):
    """Delete the rule repository from the database (along with all its
    associated rules), and remove its folder from disk.

    Args:
        repo (RuleRepository): rule repository to remove
    """
    # Remove repository folder on disk
    repo_path = os.path.join(RULES_PATH, repo.name)
    if os.path.isdir(repo_path):
        rmtree(repo_path)
    db.session.delete(repo)
    db.session.commit()

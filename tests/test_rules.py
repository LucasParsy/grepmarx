"""Rules: sync from the rules folder, rule packs, local rules."""

from __future__ import annotations

import pytest
from sample_data import SAMPLE_RULE_ID


def opengrep_runs() -> bool:
    import os

    from app.constants import OPENGREP

    return os.access(OPENGREP, os.X_OK)


def test_rules_sync_imports_sample_rule(sample_rule_ids, db_context) -> None:
    from app import db
    from app.rules.models import Rule

    with db_context():
        rule = db.session.get(Rule, sample_rule_ids[0])
        assert rule.file_path == "local_rules/python/test-eval.yaml"
        assert rule.category == "python"
        assert [language.name for language in rule.languages] == ["Python"]
        assert rule.cwe.startswith("CWE-95")


def test_rules_pages_list_sample_rule(client, sample_rule_ids) -> None:
    assert client.get("/rules/sync_success", follow_redirects=True).status_code == 200
    response = client.get(f"/rules/details/{sample_rule_ids[0]}")
    assert response.status_code == 200
    assert SAMPLE_RULE_ID in response.get_data(as_text=True)


def test_rule_pack_contains_sample_rule(rule_pack_id, sample_rule_ids, db_context) -> None:
    from app import db
    from app.rules.models import RulePack

    with db_context():
        pack = db.session.get(RulePack, rule_pack_id)
        assert sorted(rule.id for rule in pack.rules) == sorted(sample_rule_ids)
        assert [language.name for language in pack.languages] == ["Python"]


def test_rule_pack_pages(client, rule_pack_id) -> None:
    assert "test pack" in client.get("/rules/packs").get_data(as_text=True)
    assert client.get(f"/rules/packs/edit/{rule_pack_id}").status_code == 200


def test_rule_pack_without_name_is_rejected(client, db_context) -> None:
    from app.rules.models import RulePack

    with db_context():
        count = RulePack.query.count()
    response = client.post(
        "/rules/packs/create", data={"save-rule-pack": "1", "id": "", "name": "", "rules": ""}
    )
    assert response.status_code == 200  # form shown again with errors
    with db_context():
        assert RulePack.query.count() == count


def test_add_local_rule(client, workdir, db_context) -> None:
    from app.rules.models import Rule

    response = client.post(
        "/rules/add",
        data={
            "save-local-rule": "1",
            "name": "my rule",
            "rule": "rules:\n  - id: my-rule\n    languages: [python]\n    message: m\n"
            "    severity: INFO\n    pattern: exec(...)\n",
        },
    )
    assert response.status_code == 200
    assert (workdir / "data" / "rules" / "local_rules" / "my_rule.yml").is_file()
    with db_context():
        assert Rule.query.filter_by(title="my-rule").count() == 1


@pytest.mark.parametrize(
    "name, code, problem",
    [
        ("broken yaml", "rules:\n  - id: [unclosed\n", "Invalid YAML"),
        ("no rules", "foo: bar\n", "list with at least one rule found"),
        ("empty", "# only a comment\n", "list with at least one rule found"),
        (
            "no message",
            (
                "rules:\n  - id: no-message\n    languages: [python]\n    severity: INFO\n"
                "    pattern: exec(...)\n"
            ),
            "Missing required field message",
        ),
        (
            "bad pattern",
            (
                "rules:\n  - id: bad-pattern\n    languages: [python]\n    message: m\n"
                "    severity: INFO\n    pattern: exec((\n"
            ),
            "Rule parse error: Invalid pattern for Python",
        ),
    ],
)
def test_add_invalid_local_rule(
    client, workdir, db_context, name: str, code: str, problem: str
) -> None:
    """An invalid rule (checked by opengrep --validate) is refused with opengrep's message,
    and its file is not kept."""
    if not opengrep_runs():
        pytest.skip("opengrep not runnable: rules are not validated")
    from app.rules.models import Rule

    response = client.post("/rules/add", data={"save-local-rule": "1", "name": name, "rule": code})
    assert response.status_code == 200
    assert "The rule was not added" in response.get_data(as_text=True)
    assert problem in response.get_data(as_text=True)  # warning toast (JSON-escaped quotes)
    assert not (
        workdir / "data" / "rules" / "local_rules" / f"{name.replace(' ', '_')}.yml"
    ).exists()
    with db_context():
        assert Rule.query.filter(Rule.title.in_(["no-message", "bad-pattern"])).count() == 0


MULTI_RULES = """rules:
  - id: multi-exec
    languages: [python]
    message: exec call
    severity: WARNING
    pattern: exec(...)
  - id: multi-compile
    languages: [python]
    message: compile call
    severity: INFO
    pattern: compile(...)
"""


def test_sync_file_with_several_rules(client, workdir, db_context) -> None:
    """Each rule of a multi-rule file gets its own Rule (they all used to share one row, the
    last rule overwriting the others); a rule removed from the file is deleted, the others
    keep their id (rule packs reference them)."""
    from app.rules.models import Rule

    rule_file = workdir / "data" / "rules" / "local_rules" / "python" / "multi.yaml"
    rule_file.parent.mkdir(parents=True, exist_ok=True)
    rule_file.write_text(MULTI_RULES)
    assert client.get("/rules/sync").status_code == 200
    with db_context():
        rules = {
            r.title: r.id for r in Rule.query.filter_by(file_path="local_rules/python/multi.yaml")
        }
    assert set(rules) == {"multi-exec", "multi-compile"}

    rule_file.write_text(MULTI_RULES.split("  - id: multi-compile")[0])
    assert client.get("/rules/sync").status_code == 200
    with db_context():
        after = {
            r.title: r.id for r in Rule.query.filter_by(file_path="local_rules/python/multi.yaml")
        }
    assert after == {"multi-exec": rules["multi-exec"]}


def test_copy_rules_keeps_only_the_selected_rule(tmp_path) -> None:
    import yaml

    from app.analysis.util import copy_rules

    multi = tmp_path / "multi.yaml"
    multi.write_text(MULTI_RULES)
    copy_rules(
        str(multi),
        {str(tmp_path / "out.yaml"): "multi-compile", str(tmp_path / "out1.yaml"): "multi-exec"},
    )
    rules = yaml.safe_load((tmp_path / "out.yaml").read_text())["rules"]
    assert [r["id"] for r in rules] == ["multi-compile"]
    assert rules[0]["pattern"] == "compile(...)"
    assert [r["id"] for r in yaml.safe_load((tmp_path / "out1.yaml").read_text())["rules"]] == [
        "multi-exec"
    ]
    # A single-rule file is copied byte for byte
    single = tmp_path / "single.yaml"
    single.write_text("# comment kept\n" + MULTI_RULES.split("  - id: multi-compile")[0])
    copy_rules(str(single), {str(tmp_path / "out2.yaml"): "multi-exec"})
    assert (tmp_path / "out2.yaml").read_text() == single.read_text()


def test_sync_skips_invalid_files_and_unregistered_folders(client, workdir, db_context) -> None:
    """A file opengrep --validate rejects no longer aborts the sync: it is skipped as a
    whole and listed in a warning with opengrep's messages; the other files are imported.
    YAML files that are not rule files are ignored silently. Folders that are not a
    registered repository (nor local_rules) are skipped as a whole."""
    if not opengrep_runs():
        pytest.skip("opengrep not runnable: rules are not validated")
    from app.rules.models import Rule

    rules = workdir / "data" / "rules"
    files = {
        rules / "local_rules" / "bad" / "broken.yaml": "rules:\n  - id: [unclosed\n",
        rules / "local_rules" / "bad" / "partly.yaml": (
            "rules:\n  - id: partly-good\n    languages: [python]\n    message: m\n"
            "    severity: INFO\n    pattern: exec(...)\n  - id: partly-bad\n    pattern: eval(...)\n"
        ),
        rules / "local_rules" / "bad" / "workflow.yml": "on: push\njobs: {}\n",
        rules / "stray" / "python" / "stray.yaml": (
            "rules:\n  - id: stray-rule\n    languages: [python]\n    message: m\n"
            "    severity: INFO\n    pattern: exec(...)\n"
        ),
    }
    for path, content in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    try:
        assert client.get("/rules/sync").status_code == 200
        page = client.get("/rules/sync_success", follow_redirects=True).get_data(as_text=True)
        assert "Rules were successfully synced" in page
        assert "Rules sync: 3 problem(s)" in page
        assert "stray/: not a registered rule repository" in page
        assert "local_rules/bad/broken.yaml: Invalid YAML" in page
        assert "local_rules/bad/partly.yaml: line 7: missing languages" in page
        assert "workflow.yml" not in page
        with db_context():
            titles = {r.title for r in Rule.query.all()}
        assert SAMPLE_RULE_ID in titles  # valid files still imported
        assert not {"partly-good", "partly-bad", "stray-rule"} & titles
    finally:
        for path in files:
            path.unlink()
        assert client.get("/rules/sync").status_code == 200
        client.get("/rules/sync_success")  # consume the flashed messages


def test_sync_without_opengrep_imports_unvalidated(client, db_context, monkeypatch) -> None:
    """If opengrep can't run, the sync still imports the rules, with a warning that they
    were not validated."""
    import app.rules.util as rules_util
    from app.rules.models import Rule

    monkeypatch.setattr(rules_util, "OPENGREP", "/nonexistent/opengrep")
    assert client.get("/rules/sync").status_code == 200
    page = client.get("/rules/sync_success", follow_redirects=True).get_data(as_text=True)
    assert "local_rules/: opengrep could not run, rules were not validated" in page
    with db_context():
        assert Rule.query.filter_by(title=SAMPLE_RULE_ID).count() >= 1


def test_add_local_rule_refuses_existing_name_or_id(client, workdir, db_context) -> None:
    """/rules/add no longer overwrites a local rule with the same name, nor accepts a rule
    id already used by another local rule (their copies in a project are named after the
    id alone)."""
    from app.rules.models import Rule

    rule = (
        "rules:\n  - id: dup-rule\n    languages: [python]\n    message: m\n"
        "    severity: INFO\n    pattern: exec(...)\n"
    )
    add = lambda name, code: client.post(
        "/rules/add", data={"save-local-rule": "1", "name": name, "rule": code}
    )
    assert "successfully added" in add("Dup Rule", rule).get_data(as_text=True)
    rule_file = workdir / "data" / "rules" / "local_rules" / "dup_rule.yml"
    original = rule_file.read_text()

    # Same name (normalized: "dup rule" -> dup_rule.yml), other content
    page = add("dup rule", rule.replace("dup-rule", "other-id")).get_data(as_text=True)
    assert "The rule was not added" in page and "dup_rule.yml" in page and "already exists" in page
    assert rule_file.read_text() == original
    # Other name, same rule id
    page = add("dup rule 2", rule).get_data(as_text=True)
    assert "already used by local rule local_rules/dup_rule.yml" in page
    assert not (rule_file.parent / "dup_rule_2.yml").exists()
    with db_context():
        assert Rule.query.filter_by(title="dup-rule").count() == 1
        assert Rule.query.filter_by(title="other-id").count() == 0

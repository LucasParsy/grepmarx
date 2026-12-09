"""Rules: sync from the rules folder, rule packs, local rules."""
from __future__ import annotations

import pytest

from sample_data import SAMPLE_RULE_ID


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
    "name, code",
    [
        ("broken yaml", "rules:\n  - id: [unclosed\n"),
        ("no rules", "foo: bar\n"),
        ("empty", "# only a comment\n"),
        ("no severity", "rules:\n  - id: no-severity\n    languages: [python]\n    pattern: exec(...)\n"),
    ],
)
def test_add_invalid_local_rule(client, workdir, db_context, name: str, code: str) -> None:
    """An invalid rule is refused with an error message, and its file is not kept."""
    from app.rules.models import Rule

    response = client.post("/rules/add", data={"save-local-rule": "1", "name": name, "rule": code})
    assert response.status_code == 200
    assert "No valid rule found" in response.get_data(as_text=True)
    assert not (workdir / "data" / "rules" / "local_rules" / f"{name.replace(' ', '_')}.yml").exists()
    with db_context():
        assert Rule.query.filter_by(title="no-severity").count() == 0

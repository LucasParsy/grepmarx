"""Administration: users, teams, LDAP configuration and login, rule repositories."""

from __future__ import annotations

import pytest
from sample_data import ADMIN_PASSWORD

LDAP_SETTINGS = {
    "save-ldap-config": "1",
    "ldap_activated": "y",
    # Nothing listens on port 1: authentication must fail cleanly, without a crash
    "server_host": "127.0.0.1",
    "server_port": "1",
    "bind_dn": "cn=admin,dc=example,dc=org",
    "bind_password": "secret",
    "base_dn": "dc=example,dc=org",
    "users_dn": "ou=users",
    "groups_dn": "ou=groups",
    "user_rdn_attr": "uid",
    "user_login_attr": "uid",
    "user_object_filter": "(objectclass=person)",
    "group_object_filter": "(objectclass=group)",
}


def _add_user(client, username: str) -> None:
    response = client.post(
        "/users/add",
        data={
            "save-user": "1",
            "id": "",  # hidden field, always sent by the form
            "username": username,
            "first_name": "Test",
            "last_name": "User",
            "email": f"{username}@example.com",
            "password": ADMIN_PASSWORD,
            "password_confirm": ADMIN_PASSWORD,
            "role": "0",
        },
    )
    assert response.status_code == 302, response.get_data(as_text=True)[:2000]


def test_add_user(client, db_context) -> None:
    from app.base.models import User

    _add_user(client, "bob")
    with db_context():
        user = User.query.filter_by(username="bob").one()
        assert user.role == "0"  # the role column is a string
        user_id = user.id
    assert "bob" in client.get("/users").get_data(as_text=True)
    assert client.get(f"/users/edit/{user_id}").status_code == 200


def test_new_user_can_log_in(client, anonymous_client, login) -> None:
    _add_user(client, "carol")
    assert login(anonymous_client, "carol", ADMIN_PASSWORD).status_code == 302


def test_add_team(client, db_context) -> None:
    from app.base.models import Team, User

    _add_user(client, "dave")
    with db_context():
        members = User.query.filter(User.username.in_(["admin", "dave"]))
        member_ids = [str(u.id) for u in members]
    response = client.post("/teams_setting/add", data={"name": "team one", "members": member_ids})
    assert response.status_code == 302, response.get_data(as_text=True)[:2000]
    with db_context():
        team = Team.query.filter_by(name="team one").one()
        assert sorted(u.username for u in team.members) == ["admin", "dave"]
        team_id = team.id
    assert "team one" in client.get("/teams_setting").get_data(as_text=True)
    assert client.get(f"/teams_setting/edit/{team_id}").status_code == 200


def test_repository_form_rejects_empty_values(client, db_context) -> None:
    from app.rules.models import RuleRepository

    with db_context():
        count = RuleRepository.query.count()
    response = client.post("/repos/add", data={"save-repo": "1", "id": "", "name": "", "uri": ""})
    assert response.status_code == 200  # form shown again with errors
    with db_context():
        assert RuleRepository.query.count() == count


@pytest.mark.network
def test_ldap_configuration_and_failed_login(client, anonymous_client, db_context) -> None:
    from app.administration.models import LdapConfiguration

    response = client.post("/ldap/configuration", data=LDAP_SETTINGS)
    assert response.status_code == 302, response.get_data(as_text=True)[:2000]
    with db_context():
        config = LdapConfiguration.query.one()
        assert config.ldap_activated and config.server_host == "127.0.0.1"
    assert client.get("/ldap/configuration").status_code == 200

    # Twice: the LDAP settings are loaded on each login
    for _ in range(2):
        response = anonymous_client.post(
            "/login", data={"login": "1", "ldap": "1", "username": "alice", "password": "x"}
        )
        assert response.status_code == 200
        assert "LDAP authentication failed" in response.get_data(as_text=True)
    # Local accounts still work while LDAP is enabled
    response = anonymous_client.post(
        "/login", data={"login": "1", "username": "admin", "password": ADMIN_PASSWORD}
    )
    assert response.status_code == 302


@pytest.mark.network
def test_rule_repository_clone_pull_remove(client, workdir, db_context) -> None:
    from app.rules.models import RuleRepository

    response = client.post(
        "/repos/add",
        data={
            "save-repo": "1",
            "id": "",
            "name": "hello",
            "description": "tiny public repository",
            "uri": "https://github.com/octocat/Hello-World.git",
        },
    )
    assert response.status_code == 302, response.get_data(as_text=True)[:2000]
    clone = workdir / "data" / "rules" / "hello"
    assert (clone / ".git").is_dir()
    with db_context():
        repo_id = RuleRepository.query.filter_by(name="hello").one().id
    assert "hello" in client.get("/repos").get_data(as_text=True)
    assert client.get(f"/repos/pull/{repo_id}").status_code == 302
    assert client.get(f"/repos/edit/{repo_id}").status_code == 200
    assert client.get(f"/repos/remove/{repo_id}").status_code == 302
    assert not clone.exists()

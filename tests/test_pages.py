"""Authentication and page rendering (the first-run flow is checked by the ``admin`` fixture)."""
from __future__ import annotations

import pytest

# Pages reachable with GET by a logged-in admin, without any existing object
PAGES = [
    "/dashboard",
    "/projects",
    "/rules",
    "/rules/packs",
    "/rules/packs/create",
    "/rules/add",
    "/repos",
    "/repos/add",
    "/users",
    "/users/add",
    "/teams_setting",
    "/teams_setting/add",
    "/user_edit",
    "/ldap/configuration",
]


@pytest.mark.parametrize("url", PAGES)
def test_page_renders(client, url: str) -> None:
    response = client.get(url)
    assert response.status_code == 200
    assert response.content_type.startswith("text/html")


def test_static_files_are_served(client) -> None:
    response = client.get("/static/assets/css/adminlte.min.css")
    assert response.status_code == 200
    assert response.content_type.startswith("text/css")


def test_login_page_renders(anonymous_client) -> None:
    assert anonymous_client.get("/login").status_code == 200


def test_pages_require_login(anonymous_client) -> None:
    # The application answers 403 (not a redirect to the login page)
    assert anonymous_client.get("/projects").status_code == 403


def test_login_with_wrong_password_fails(anonymous_client, login) -> None:
    response = login(anonymous_client, password="wrong password")
    assert response.status_code == 200  # login page shown again, no redirect
    assert anonymous_client.get("/dashboard").status_code == 403


def test_login_and_logout(anonymous_client, login) -> None:
    assert login(anonymous_client).status_code == 302
    assert anonymous_client.get("/dashboard").status_code == 200
    assert anonymous_client.get("/logout").status_code == 302
    assert anonymous_client.get("/dashboard").status_code == 403


def test_switch_theme(client) -> None:
    assert client.get("/switch-theme").status_code == 302

"""Triage of findings (app.analysis.triage): status changes recorded in the finding's
history, agent flag, comments, and their workbench routes.

The route tests use the session's scanned project (``vulnerability`` fixture) and leave its
finding's status as they found it; history and comments accumulate, so they compare counts.
"""

from __future__ import annotations

import re

import pytest
from sample_data import ADMIN_USERNAME

# --- set_status() / add_comment(), on in-memory objects ----------------------


@pytest.fixture
def finding(app):
    from app.analysis.models import Finding
    from app.base.models import User
    from app.constants import TO_REVIEW

    return Finding(status=TO_REVIEW["id"], agent_triaged=False), User(username="alice")


def test_status_change_is_recorded(finding) -> None:
    from app.analysis.triage import set_status
    from app.constants import CONFIRMED, TO_REVIEW

    f, alice = finding
    event = set_status(f, CONFIRMED["id"], alice, reason="  exploitable  ", batch_id="b1")
    assert f.status == CONFIRMED["id"] and f.triage_events == [event]
    assert (event.old_status, event.new_status) == (TO_REVIEW["id"], CONFIRMED["id"])
    assert (event.by_agent, event.author, event.author_name) == (False, alice, "alice")
    assert (event.reason, event.batch_id) == ("exploitable", "b1")
    # Same status again: nothing recorded
    assert set_status(f, CONFIRMED["id"], alice) is None
    assert len(f.triage_events) == 1
    # An empty reason is none
    assert set_status(f, TO_REVIEW["id"], alice, reason="  ").reason is None


def test_agent_flag(finding) -> None:
    """A change by an agent (acting for a user) sets agent_triaged; a change in the UI
    clears it, even when it keeps the agent's status."""
    from app.analysis.triage import set_status
    from app.constants import FALSE_POSITIVE

    f, alice = finding
    event = set_status(f, FALSE_POSITIVE["id"], alice, is_agent=True)
    assert f.agent_triaged
    assert (event.by_agent, event.author, event.author_name) == (True, alice, "alice")
    assert set_status(f, FALSE_POSITIVE["id"], alice) is None
    assert not f.agent_triaged


def test_invalid_calls(finding) -> None:
    from app.analysis.triage import add_comment, set_status

    f, alice = finding
    with pytest.raises(ValueError, match="unknown triage status"):
        set_status(f, 7, alice)
    with pytest.raises(ValueError, match="empty comment"):
        add_comment(f, " \n", alice)


def test_comment(finding) -> None:
    from app.analysis.triage import add_comment

    f, alice = finding
    comment = add_comment(f, "  checked with the team\n", alice)
    bot = add_comment(f, "looks safe", alice, is_agent=True)
    assert f.comments == [comment, bot]
    assert (comment.text, comment.author_name, comment.by_agent) == (
        "checked with the team",
        "alice",
        False,
    )
    assert (bot.author_name, bot.by_agent) == ("alice", True)


# --- workbench routes --------------------------------------------------------


def _events(db_context, finding_id: int) -> list[tuple]:
    from app.analysis.models import TriageEvent

    with db_context():
        return [
            (e.old_status, e.new_status, e.author_name, e.reason)
            for e in TriageEvent.query.filter_by(finding_id=finding_id).order_by(TriageEvent.id)
        ]


def test_save_status(client, vulnerability, db_context) -> None:
    """The status is the finding's; each change is recorded with its author and reason."""
    from app import db
    from app.analysis.models import Finding
    from app.constants import CONFIRMED, TO_REVIEW

    detection = vulnerability["detections"][0]
    url = f"/analysis/occurences_table/{detection['id']}/save_status"
    before = len(_events(db_context, detection["finding_id"]))
    response = client.post(url, data={"status": CONFIRMED["id"], "reason": "reachable"})
    assert response.status_code == 200 and response.is_json
    with db_context():
        assert db.session.get(Finding, detection["finding_id"]).status == CONFIRMED["id"]
    events = _events(db_context, detection["finding_id"])
    assert events[before:] == [(TO_REVIEW["id"], CONFIRMED["id"], ADMIN_USERNAME, "reachable")]
    # Unknown statuses are refused; a GET changes nothing
    for status in ("7", "x", ""):
        assert client.post(url, data={"status": status}).status_code == 400
    assert client.get(f"{url}?status={TO_REVIEW['id']}").status_code == 405
    client.post(url, data={"status": TO_REVIEW["id"]})
    assert len(_events(db_context, detection["finding_id"])) == before + 2


def test_details_show_history_and_comments(client, vulnerability, db_context) -> None:
    from app.analysis.models import FindingComment

    detection = vulnerability["detections"][0]
    url = f"/analysis/occurence_details/{detection['id']}"
    response = client.post(f"{url}/comment", data={"text": "<b>needs</b> a second look"})
    assert response.status_code == 200
    page = response.get_data(as_text=True)
    # The new comment is in the returned modal, escaped
    assert "&lt;b&gt;needs&lt;/b&gt; a second look" in page
    assert "Add a comment" in page and "triage-history" in page
    with db_context():
        comment = FindingComment.query.filter_by(finding_id=detection["finding_id"]).all()[-1]
        assert (comment.author_name, comment.text) == (ADMIN_USERNAME, "<b>needs</b> a second look")
    # An empty comment is refused, with the form's error
    response = client.post(f"{url}/comment", data={"text": "  "})
    assert response.status_code == 400
    assert "is-invalid" in response.get_data(as_text=True)


def test_triage_needs_csrf_token(app, client, vulnerability, db_context, monkeypatch) -> None:
    """With CSRF protection on (off elsewhere in the suite), status changes and comments are
    refused without the token the workbench page renders, and accepted with it."""
    from app.analysis.models import FindingComment
    from app.constants import TO_REVIEW

    detection = vulnerability["detections"][0]
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
    status_url = f"/analysis/occurences_table/{detection['id']}/save_status"
    comment_url = f"/analysis/occurence_details/{detection['id']}/comment"
    assert client.post(status_url, data={"status": TO_REVIEW["id"]}).status_code == 400
    assert client.post(comment_url, data={"text": "forged"}).status_code == 400
    with db_context():
        assert FindingComment.query.filter_by(text="forged").count() == 0
    with db_context():
        from app import db
        from app.analysis.models import Vulnerability

        analysis_id = db.session.get(Vulnerability, vulnerability["id"]).analysis_id
    page = client.get(f"/analysis/workbench/{analysis_id}").get_data(as_text=True)
    token = re.search(r'id="csrf_token" name="csrf_token" type="hidden" value="([^"]+)"', page)
    data = {"csrf_token": token.group(1)}
    assert client.post(status_url, data={**data, "status": TO_REVIEW["id"]}).status_code == 200
    assert client.post(comment_url, data={**data, "text": "real"}).status_code == 200

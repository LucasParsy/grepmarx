"""
Copyright (c) 2021 - present Orange Cyberdefense

Triage of SAST findings: status changes, recorded in each finding's history, and comments.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING
from uuid import uuid4

from app.analysis.models import Finding, FindingComment, TriageEvent
from app.constants import STATUS_NAMES

if TYPE_CHECKING:
    from app.base.models import User


def set_status(
    finding: Finding,
    status: int,
    user: User,
    *,
    is_agent: bool = False,
    reason: str | None = None,
    batch_id: str | None = None,
) -> TriageEvent | None:
    """Set a finding's triage status and record the change in its history.

    Args:
        user: author of the change; an agent acts on behalf of a user (its API token's).
        is_agent: the change comes from an agent, not from the user in the UI.

    Returns:
        The recorded event, or None when the finding already had this status.
    """
    if status not in STATUS_NAMES:
        raise ValueError(f"unknown triage status {status!r}")
    finding.agent_triaged = is_agent
    if status == finding.status:
        return None
    event = TriageEvent(
        old_status=finding.status,
        new_status=status,
        reason=(reason or "").strip() or None,
        batch_id=batch_id,
        author=user,
        author_name=user.username,
        by_agent=is_agent,
    )
    finding.status = status
    # Appended to the finding's collection: setting event.finding alone doesn't add the
    # event to the session (SQLAlchemy 2.0)
    finding.triage_events.append(event)
    return event


def set_status_bulk(
    findings: Iterable[Finding],
    status: int,
    user: User,
    *,
    is_agent: bool = False,
    reason: str | None = None,
) -> tuple[str, list[TriageEvent]]:
    """Set the triage status of several findings as one batch

    Returns:
        The batch id, and the recorded events (none for findings already in this status).
    """
    batch_id = uuid4().hex
    events = [
        event
        for finding in findings
        if (
            event := set_status(
                finding, status, user, is_agent=is_agent, reason=reason, batch_id=batch_id
            )
        )
        is not None
    ]
    return batch_id, events


def add_comment(
    finding: Finding, text: str, user: User, *, is_agent: bool = False
) -> FindingComment:
    """Add a comment to a finding, from a user or from an agent acting on their behalf."""
    text = text.strip()
    if not text:
        raise ValueError("empty comment")
    comment = FindingComment(text=text, author=user, author_name=user.username, by_agent=is_agent)
    finding.comments.append(comment)  # saved with the finding
    return comment

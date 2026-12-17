"""Unit tests for Phase 84 notification digest compiler."""

from __future__ import annotations

from truthlens.database.models import Notification
from truthlens.notifications.digest import NotificationDigestCompiler


def test_notification_digest_deduplication_and_ordering() -> None:
    notes = [
        Notification(
            user_id=1, title="Flagged article", message="A", level="warning", is_read=False
        ),
        Notification(
            user_id=1, title="Flagged article", message="B", level="warning", is_read=False
        ),
        Notification(
            user_id=1, title="Blocked domain hit", message="C", level="danger", is_read=False
        ),
        Notification(user_id=1, title="Old read item", message="D", level="info", is_read=True),
    ]
    digest = NotificationDigestCompiler().compile(user_id=1, notifications=notes)
    assert digest.total_unread == 3
    assert digest.unique_count == 2
    assert digest.highlights[0].startswith("[DANGER]")
    assert "(x2)" in digest.highlights[1]
    assert digest.to_dict()["total_unread"] == 3

"""Unit tests for Phase 83 moderation triage queue prioritizer."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from truthlens.users.review_queue import ModerationCandidate, ModerationQueuePrioritizer


def test_moderation_queue_prioritizer_ranking() -> None:
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)
    prio = ModerationQueuePrioritizer()
    ranked = prio.rank(
        [
            ModerationCandidate(
                article_id=1,
                title="Low risk article",
                suspicion_score=18.0,
                moderation_status="pending",
                open_feedback_count=0,
                created_at=now - timedelta(hours=2),
            ),
            ModerationCandidate(
                article_id=2,
                title="Flagged hoax",
                suspicion_score=75.0,
                moderation_status="flagged",
                open_feedback_count=2,
                created_at=now - timedelta(hours=30),
                is_blocked_domain=True,
            ),
            ModerationCandidate(
                article_id=3,
                title="Already reviewed",
                suspicion_score=90.0,
                moderation_status="approved",
                open_feedback_count=0,
                created_at=now - timedelta(hours=5),
            ),
        ],
        reference_now=now,
    )
    assert len(ranked) == 2
    assert ranked[0].article_id == 2
    assert ranked[0].priority_tier == "P1_critical"
    assert ranked[0].to_dict()["priority_tier"] == "P1_critical"

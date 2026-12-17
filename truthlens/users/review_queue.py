"""Deterministic moderation triage queue prioritizer."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class ModerationCandidate:
    """Article moderation candidate with suspicion, feedback, and age metrics."""

    article_id: int
    title: str
    suspicion_score: float
    moderation_status: str
    open_feedback_count: int
    created_at: datetime
    is_blocked_domain: bool = False


@dataclass(slots=True)
class PrioritizedQueueItem:
    """Ranked moderation triage queue item."""

    article_id: int
    title: str
    priority_score: float
    priority_tier: str  # P1_critical | P2_high | P3_normal
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "article_id": self.article_id,
            "title": self.title,
            "priority_score": round(self.priority_score, 2),
            "priority_tier": self.priority_tier,
            "reasons": list(self.reasons),
        }


class ModerationQueuePrioritizer:
    """Ranks unreviewed/flagged articles deterministically by risk, feedback, and age."""

    def rank(
        self,
        candidates: list[ModerationCandidate],
        *,
        reference_now: datetime | None = None,
    ) -> list[PrioritizedQueueItem]:
        now = (reference_now or datetime.now(UTC)).astimezone(UTC)
        ranked: list[PrioritizedQueueItem] = []

        for c in candidates:
            if c.moderation_status in {"approved", "rejected"}:
                continue

            score = c.suspicion_score * 0.65
            reasons: list[str] = []
            if c.suspicion_score >= 60.0:
                reasons.append(f"High suspicion score ({c.suspicion_score:.1f}).")
            if c.is_blocked_domain:
                score += 25.0
                reasons.append("Originated from blocked domain.")
            if c.open_feedback_count > 0:
                fb_pts = min(20.0, c.open_feedback_count * 7.0)
                score += fb_pts
                reasons.append(f"{c.open_feedback_count} open user dispute(s).")
            if c.moderation_status == "flagged":
                score += 12.0
                reasons.append("Explicitly flagged for review.")

            ts_utc = (
                c.created_at.replace(tzinfo=UTC)
                if c.created_at.tzinfo is None
                else c.created_at.astimezone(UTC)
            )
            age_hours = max(0.0, (now - ts_utc).total_seconds() / 3600.0)
            age_pts = min(15.0, age_hours * 0.5)
            score += age_pts
            if age_hours >= 24.0:
                reasons.append(f"Pending review for {age_hours:.0f}h.")

            clamped = round(min(100.0, score), 2)
            tier = (
                "P1_critical"
                if clamped >= 70.0
                else ("P2_high" if clamped >= 45.0 else "P3_normal")
            )
            ranked.append(
                PrioritizedQueueItem(
                    article_id=c.article_id,
                    title=c.title,
                    priority_score=clamped,
                    priority_tier=tier,
                    reasons=reasons,
                )
            )

        ranked.sort(key=lambda r: (-r.priority_score, r.article_id))
        return ranked

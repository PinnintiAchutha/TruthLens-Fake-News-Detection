"""User notification digest compiler with deduplication and severity grouping."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from truthlens.database.models import Notification


@dataclass(slots=True)
class NotificationDigest:
    """Compiled unread notification summary grouped by severity."""

    user_id: int
    total_unread: int
    unique_count: int
    by_level: dict[str, int] = field(default_factory=dict)
    highlights: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "user_id": self.user_id,
            "total_unread": self.total_unread,
            "unique_count": self.unique_count,
            "by_level": dict(self.by_level),
            "highlights": list(self.highlights),
        }


class NotificationDigestCompiler:
    """Groups and deduplicates user notifications into a concise briefing."""

    def compile(self, *, user_id: int, notifications: list[Notification]) -> NotificationDigest:
        unread = [n for n in notifications if not n.is_read]
        by_level: dict[str, int] = defaultdict(int)
        grouped_titles: dict[tuple[str, str], int] = defaultdict(int)

        for note in unread:
            lvl = (note.level or "info").lower()
            by_level[lvl] += 1
            grouped_titles[(lvl, note.title)] += 1

        severity_rank = {"danger": 0, "critical": 0, "warning": 1, "info": 2, "success": 3}
        ordered = sorted(
            grouped_titles.items(),
            key=lambda kv: (severity_rank.get(kv[0][0], 5), -kv[1], kv[0][1]),
        )
        highlights = [
            f"[{lvl.upper()}] {title}" + (f" (x{cnt})" if cnt > 1 else "")
            for (lvl, title), cnt in ordered[:10]
        ]

        return NotificationDigest(
            user_id=user_id,
            total_unread=len(unread),
            unique_count=len(grouped_titles),
            by_level=dict(by_level),
            highlights=highlights,
        )

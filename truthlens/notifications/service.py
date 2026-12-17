"""Notification center service for user and moderator alerts."""

from __future__ import annotations

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from truthlens.database.models import Notification
from truthlens.database.repository import BaseRepository, PageResult
from truthlens.monitoring.exceptions import NotFoundError


class NotificationService:
    """Creates, queries, and marks in-app notifications as read."""

    def __init__(self, session: Session | None = None) -> None:
        self.repo = BaseRepository(Notification, session=session)

    def create(
        self,
        *,
        user_id: int,
        title: str,
        message: str,
        level: str = "info",
        link_url: str | None = None,
    ) -> Notification:
        note = Notification(
            user_id=user_id,
            title=title[:160],
            message=message[:2000],
            level=level[:24],
            link_url=link_url[:512] if link_url else None,
        )
        return self.repo.add(note)

    def unread_count(self, user_id: int) -> int:
        stmt = (
            select(func.count())
            .select_from(Notification)
            .where(Notification.user_id == user_id, Notification.is_read.is_(False))
        )
        return int(self.repo.session.scalar(stmt) or 0)

    def list_for_user(
        self, *, user_id: int, unread_only: bool = False, page: int = 1, per_page: int = 20
    ) -> PageResult[Notification]:
        stmt = (
            select(Notification)
            .where(Notification.user_id == user_id)
            .order_by(Notification.created_at.desc(), Notification.id.desc())
        )
        if unread_only:
            stmt = stmt.where(Notification.is_read.is_(False))
        return self.repo.paginate(stmt, page=page, per_page=per_page)

    def mark_read(self, *, notification_id: int, user_id: int) -> Notification:
        note = self.repo.get(notification_id)
        if note is None or note.user_id != user_id:
            raise NotFoundError(f"Notification #{notification_id} not found.")
        note.is_read = True
        self.repo.commit()
        return note

    def mark_all_read(self, user_id: int) -> int:
        stmt = (
            update(Notification)
            .where(Notification.user_id == user_id, Notification.is_read.is_(False))
            .values(is_read=True)
        )
        result = self.repo.session.execute(stmt)
        self.repo.commit()
        return int(result.rowcount or 0)

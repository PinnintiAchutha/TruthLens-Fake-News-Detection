"""Audit logging service for security and administrative accountability."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import AuditLog, User
from truthlens.database.repository import BaseRepository, PageResult


class AuditService:
    """Persists and queries immutable security & operational audit records."""

    def __init__(self, session: Session | None = None) -> None:
        self.repo = BaseRepository(AuditLog, session=session)

    def log(
        self,
        *,
        action: str,
        resource_type: str,
        resource_id: str | int | None = None,
        actor: User | None = None,
        actor_username: str | None = None,
        ip_address: str | None = None,
        details: dict[str, Any] | None = None,
        status: str = "success",
        commit: bool = True,
    ) -> AuditLog:
        resolved_username = (
            actor.username if actor is not None else (actor_username or "system")
        )
        entry = AuditLog(
            actor_user_id=actor.id if actor is not None else None,
            actor_username=resolved_username[:64],
            action=action[:80],
            resource_type=resource_type[:64],
            resource_id=str(resource_id)[:64] if resource_id is not None else None,
            ip_address=ip_address[:64] if ip_address else None,
            details_json=json.dumps(details or {}, default=str, ensure_ascii=False),
            status=status[:24],
        )
        return self.repo.add(entry, commit=commit)

    def list_logs(
        self,
        *,
        action: str | None = None,
        resource_type: str | None = None,
        actor_username: str | None = None,
        page: int = 1,
        per_page: int = 25,
    ) -> PageResult[AuditLog]:
        stmt = select(AuditLog).order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        if action:
            stmt = stmt.where(AuditLog.action.ilike(f"%{action.strip()}%"))
        if resource_type:
            stmt = stmt.where(AuditLog.resource_type == resource_type.strip())
        if actor_username:
            stmt = stmt.where(AuditLog.actor_username.ilike(f"%{actor_username.strip()}%"))
        return self.repo.paginate(stmt, page=page, per_page=per_page)

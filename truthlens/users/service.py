"""User and role management service for profile and admin operations."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import Role, User
from truthlens.database.repository import BaseRepository, PageResult
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import NotFoundError, ValidationError
from truthlens.security.sanitizer import sanitize_plain_text


class UserService:
    """Handles user querying, profile updates, role assignment, and status toggles."""

    def __init__(self, session: Session | None = None) -> None:
        self.repo = BaseRepository(User, session=session)
        self.role_repo = BaseRepository(Role, session=session)
        self.audit = AuditService(session=session)

    def get_user(self, user_id: int) -> User:
        user = self.repo.get(user_id)
        if user is None:
            raise NotFoundError(f"User #{user_id} not found.")
        return user

    def list_users(
        self,
        *,
        search: str | None = None,
        role_name: str | None = None,
        page: int = 1,
        per_page: int = 20,
    ) -> PageResult[User]:
        stmt = select(User).order_by(User.created_at.desc(), User.id.desc())
        if search:
            pattern = f"%{search.strip()}%"
            stmt = stmt.where(
                (User.username.ilike(pattern))
                | (User.email.ilike(pattern))
                | (User.full_name.ilike(pattern))
            )
        if role_name:
            stmt = stmt.join(Role).where(Role.name == role_name.strip().lower())
        return self.repo.paginate(stmt, page=page, per_page=per_page)

    def list_roles(self) -> list[Role]:
        return self.role_repo.list_all(order_by=Role.name.asc())

    def update_profile(
        self,
        *,
        user: User,
        full_name: str,
        email: str,
        ip_address: str | None = None,
    ) -> User:
        clean_name = sanitize_plain_text(full_name, max_length=120)
        clean_email = email.strip().lower()
        if not clean_email or "@" not in clean_email:
            raise ValidationError("Valid email address is required.")

        duplicate = self.repo.session.scalar(
            select(User).where(User.email == clean_email, User.id != user.id)
        )
        if duplicate is not None:
            raise ValidationError("Another account already uses this email address.")

        user.full_name = clean_name or user.username
        user.email = clean_email
        self.repo.commit()
        self.audit.log(
            action="user.profile_updated",
            resource_type="user",
            resource_id=user.id,
            actor=user,
            ip_address=ip_address,
        )
        return user

    def set_user_role(
        self,
        *,
        target_user_id: int,
        role_name: str,
        actor: User | None = None,
        ip_address: str | None = None,
    ) -> User:
        user = self.get_user(target_user_id)
        role = self.repo.session.scalar(select(Role).where(Role.name == role_name.strip().lower()))
        if role is None:
            raise ValidationError(f"Unknown role '{role_name}'.")
        previous = user.role_name
        user.role_id = role.id
        self.repo.commit()
        self.audit.log(
            action="admin.user_role_updated",
            resource_type="user",
            resource_id=user.id,
            actor=actor,
            ip_address=ip_address,
            details={"previous_role": previous, "new_role": role.name},
        )
        return user

    def set_user_active(
        self,
        *,
        target_user_id: int,
        active: bool,
        actor: User | None = None,
        ip_address: str | None = None,
    ) -> User:
        user = self.get_user(target_user_id)
        if actor is not None and actor.id == user.id and not active:
            raise ValidationError("Administrators cannot deactivate their own account.")
        user.is_active_account = active
        if active:
            user.failed_login_attempts = 0
        self.repo.commit()
        self.audit.log(
            action="admin.user_status_updated",
            resource_type="user",
            resource_id=user.id,
            actor=actor,
            ip_address=ip_address,
            details={"is_active": active},
        )
        return user

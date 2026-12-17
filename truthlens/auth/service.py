"""Authentication service handling registration, login, and password updates."""

from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import Role, SystemSetting, User, utc_now
from truthlens.database.repository import BaseRepository
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    ValidationError,
)
from truthlens.security.hashing import hash_password, verify_password
from truthlens.security.sanitizer import sanitize_plain_text

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_FAILED_ATTEMPTS = 5


class AuthService:
    """Business logic for user registration, credential checks, and password rotation."""

    def __init__(self, session: Session | None = None) -> None:
        self.user_repo = BaseRepository(User, session=session)
        self.role_repo = BaseRepository(Role, session=session)
        self.audit = AuditService(session=session)

    def _public_registration_enabled(self) -> bool:
        setting = self.user_repo.session.scalar(
            select(SystemSetting).where(SystemSetting.setting_key == "allow_public_registration")
        )
        if setting is None:
            return True
        return setting.setting_value.strip().lower() in {"1", "true", "yes", "on"}

    def register_user(
        self,
        *,
        username: str,
        email: str,
        password: str,
        full_name: str = "",
        role_name: str = "analyst",
        ip_address: str | None = None,
        bypass_public_check: bool = False,
    ) -> User:
        if not bypass_public_check and not self._public_registration_enabled():
            raise AuthorizationError("Public registration is currently disabled.")

        clean_username = username.strip()
        clean_email = email.strip().lower()
        clean_name = sanitize_plain_text(full_name, max_length=120)

        if not _USERNAME_RE.match(clean_username):
            raise ValidationError(
                "Username must be 3–32 characters using letters, numbers, '.', '_', or '-'."
            )
        if not _EMAIL_RE.match(clean_email):
            raise ValidationError("Please provide a valid email address.")
        if len(password) < 8:
            raise ValidationError("Password must be at least 8 characters long.")

        existing_user = self.user_repo.session.scalar(
            select(User).where(
                (User.username == clean_username) | (User.email == clean_email)
            )
        )
        if existing_user is not None:
            raise ConflictError("Username or email address is already registered.")

        role = self.user_repo.session.scalar(select(Role).where(Role.name == role_name))
        if role is None:
            raise ValidationError(f"Role '{role_name}' does not exist.")

        user = User(
            username=clean_username,
            email=clean_email,
            full_name=clean_name or clean_username,
            password_hash=hash_password(password),
            role_id=role.id,
            is_active_account=True,
        )
        self.user_repo.add(user)
        self.audit.log(
            action="auth.register",
            resource_type="user",
            resource_id=user.id,
            actor=user,
            ip_address=ip_address,
            details={"role": role.name},
        )
        return user

    def authenticate(
        self,
        *,
        identifier: str,
        password: str,
        ip_address: str | None = None,
    ) -> User:
        clean_id = identifier.strip()
        if not clean_id or not password:
            raise AuthenticationError("Username/email and password are required.")

        user = self.user_repo.session.scalar(
            select(User).where((User.username == clean_id) | (User.email == clean_id.lower()))
        )
        if user is None:
            self.audit.log(
                action="auth.login_failed",
                resource_type="user",
                actor_username=clean_id,
                ip_address=ip_address,
                status="failure",
                details={"reason": "unknown_user"},
            )
            raise AuthenticationError("Invalid credentials.")

        if not user.is_active_account:
            raise AuthenticationError("This account has been deactivated by an administrator.")

        if user.failed_login_attempts >= MAX_FAILED_ATTEMPTS:
            raise AuthenticationError(
                "Account temporarily locked due to repeated failed login attempts."
            )

        if not verify_password(password, user.password_hash):
            user.failed_login_attempts += 1
            self.user_repo.commit()
            self.audit.log(
                action="auth.login_failed",
                resource_type="user",
                resource_id=user.id,
                actor=user,
                ip_address=ip_address,
                status="failure",
                details={"failed_attempts": user.failed_login_attempts},
            )
            raise AuthenticationError("Invalid credentials.")

        user.failed_login_attempts = 0
        user.last_login_at = utc_now()
        self.user_repo.commit()
        self.audit.log(
            action="auth.login_success",
            resource_type="user",
            resource_id=user.id,
            actor=user,
            ip_address=ip_address,
        )
        return user

    def change_password(
        self,
        *,
        user: User,
        current_password: str,
        new_password: str,
        ip_address: str | None = None,
    ) -> None:
        if not verify_password(current_password, user.password_hash):
            raise AuthenticationError("Current password is incorrect.")
        if len(new_password) < 8:
            raise ValidationError("New password must be at least 8 characters long.")
        user.password_hash = hash_password(new_password)
        self.user_repo.commit()
        self.audit.log(
            action="auth.password_changed",
            resource_type="user",
            resource_id=user.id,
            actor=user,
            ip_address=ip_address,
        )

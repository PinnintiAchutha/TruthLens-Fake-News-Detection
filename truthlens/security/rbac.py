"""Role-Based Access Control (RBAC) decorators for TruthLens routes."""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import Any

from flask_login import current_user, login_required

from truthlens.monitoring.exceptions import AuthenticationError, AuthorizationError


def permission_required(permission_code: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Require an authenticated active user holding the given permission code."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(func)
        @login_required
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not getattr(current_user, "is_authenticated", False):
                raise AuthenticationError("Authentication required.")
            if not current_user.has_permission(permission_code):
                raise AuthorizationError(
                    f"Missing required permission '{permission_code}'.",
                    details={"required_permission": permission_code},
                )
            return func(*args, **kwargs)

        return wrapper

    return decorator


def role_required(*role_names: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Require an authenticated user whose role matches one of role_names."""
    allowed = {name.strip().lower() for name in role_names}

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(func)
        @login_required
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not getattr(current_user, "is_authenticated", False):
                raise AuthenticationError("Authentication required.")
            current_role = getattr(current_user, "role_name", "").lower()
            if current_role not in allowed:
                raise AuthorizationError(
                    f"Role '{current_role}' is not authorized for this operation.",
                    details={"allowed_roles": sorted(allowed)},
                )
            return func(*args, **kwargs)

        return wrapper

    return decorator


def any_permission_required(
    *permission_codes: str,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Require an authenticated user holding at least one of permission_codes."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(func)
        @login_required
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not getattr(current_user, "is_authenticated", False):
                raise AuthenticationError("Authentication required.")
            if not any(current_user.has_permission(code) for code in permission_codes):
                raise AuthorizationError(
                    f"Requires one of permissions: {list(permission_codes)}.",
                    details={"any_of": list(permission_codes)},
                )
            return func(*args, **kwargs)

        return wrapper

    return decorator

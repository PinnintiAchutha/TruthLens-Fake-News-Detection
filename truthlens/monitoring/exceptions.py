"""Centralized domain and HTTP exception hierarchy for TruthLens."""

from __future__ import annotations

from typing import Any


class TruthLensError(Exception):
    """Base application exception carrying HTTP status and machine-readable code."""

    status_code: int = 500
    error_code: str = "internal_error"

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code
        if error_code is not None:
            self.error_code = error_code
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "error": self.error_code,
            "message": self.message,
            "status_code": self.status_code,
        }
        if self.details:
            payload["details"] = self.details
        return payload


class ValidationError(TruthLensError):
    status_code = 400
    error_code = "validation_error"


class AuthenticationError(TruthLensError):
    status_code = 401
    error_code = "authentication_error"


class AuthorizationError(TruthLensError):
    status_code = 403
    error_code = "authorization_error"


class NotFoundError(TruthLensError):
    status_code = 404
    error_code = "not_found"


class ConflictError(TruthLensError):
    status_code = 409
    error_code = "conflict"


class SSRFBlockedError(TruthLensError):
    status_code = 403
    error_code = "ssrf_blocked"


class RateLimitExceededError(TruthLensError):
    status_code = 429
    error_code = "rate_limit_exceeded"


class ExtractionError(TruthLensError):
    status_code = 422
    error_code = "extraction_error"

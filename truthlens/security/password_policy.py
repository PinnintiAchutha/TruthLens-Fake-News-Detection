"""Configurable password complexity, common-password blocklist, and rotation policy."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

COMMON_WEAK_PASSWORDS: frozenset[str] = frozenset(
    {
        "password",
        "password123",
        "12345678",
        "qwerty123",
        "admin123",
        "letmein123",
        "welcome123",
        "truthlens123",
    }
)


@dataclass(slots=True)
class PasswordCheckResult:
    """Validation result for password strength and rotation age."""

    valid: bool
    score: int  # 0..100
    violations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "score": self.score,
            "violations": list(self.violations),
        }


class PasswordPolicyValidator:
    """Enforces length, character diversity, username exclusion, and rotation age."""

    def __init__(
        self,
        *,
        min_length: int = 12,
        max_age_days: int = 180,
    ) -> None:
        self.min_length = min_length
        self.max_age_days = max_age_days

    def validate(
        self,
        password: str,
        *,
        username: str | None = None,
        email: str | None = None,
    ) -> PasswordCheckResult:
        pw = password or ""
        violations: list[str] = []
        score = 0

        if len(pw) < self.min_length:
            violations.append(f"Password must be at least {self.min_length} characters long.")
        else:
            score += 30

        has_upper = any(c.isupper() for c in pw)
        has_lower = any(c.islower() for c in pw)
        has_digit = any(c.isdigit() for c in pw)
        has_symbol = any(not c.isalnum() for c in pw)

        classes = sum((has_upper, has_lower, has_digit, has_symbol))
        score += classes * 15
        if classes < 3:
            violations.append(
                "Password must include at least 3 of: uppercase, lowercase, digit, symbol."
            )

        low_pw = pw.lower()
        if low_pw in COMMON_WEAK_PASSWORDS:
            violations.append("Password matches a known weak/breached password.")
            score = max(0, score - 40)

        if username and len(username.strip()) >= 3 and username.strip().lower() in low_pw:
            violations.append("Password must not contain your username.")
            score = max(0, score - 20)

        if email and "@" in email:
            local = email.split("@", 1)[0].strip().lower()
            if len(local) >= 3 and local in low_pw:
                violations.append("Password must not contain your email prefix.")
                score = max(0, score - 20)

        if len(set(pw)) >= 8:
            score = min(100, score + 10)

        return PasswordCheckResult(
            valid=len(violations) == 0,
            score=min(100, score),
            violations=violations,
        )

    def needs_rotation(
        self,
        password_changed_at: datetime | None,
        *,
        reference_now: datetime | None = None,
    ) -> bool:
        if password_changed_at is None:
            return True
        now = (reference_now or datetime.now(UTC)).astimezone(UTC)
        changed_utc = (
            password_changed_at.replace(tzinfo=UTC)
            if password_changed_at.tzinfo is None
            else password_changed_at.astimezone(UTC)
        )
        return (now - changed_utc) > timedelta(days=self.max_age_days)

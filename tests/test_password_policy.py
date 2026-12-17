"""Unit tests for Phase 78 password strength and rotation policy validator."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from truthlens.security.password_policy import PasswordPolicyValidator


def test_password_policy_strength_and_rotation() -> None:
    validator = PasswordPolicyValidator(min_length=12, max_age_days=90)
    strong = validator.validate(
        "C1vic!Audit#2026", username="analyst", email="analyst@newsroom.org"
    )
    assert strong.valid is True
    assert strong.score >= 85

    weak = validator.validate("analyst123", username="analyst")
    assert weak.valid is False
    assert len(weak.violations) >= 2
    assert weak.to_dict()["valid"] is False

    now = datetime(2026, 6, 15, tzinfo=UTC)
    assert validator.needs_rotation(now - timedelta(days=100), reference_now=now) is True
    assert validator.needs_rotation(now - timedelta(days=30), reference_now=now) is False

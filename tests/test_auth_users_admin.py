"""Tests for authentication, user management, admin settings, backups, and monitoring."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.admin.service import AdminService
from truthlens.auth.service import AuthService
from truthlens.database.extensions import Base
from truthlens.database.models import TrustedDomain
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.error_tracker import ErrorTrackerService, PerformanceMonitorService
from truthlens.monitoring.exceptions import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    ValidationError,
)
from truthlens.users.service import UserService


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s, create_demo_users=True)
        yield s
    engine.dispose()


def test_register_authenticate_lockout_and_password_change(session: Session) -> None:
    auth = AuthService(session=session)
    user = auth.register_user(
        username="jdoe",
        email="jdoe@example.com",
        password="Password!2026",
        full_name="Jane <b>Doe</b>",
    )
    assert user.full_name == "Jane Doe"
    assert user.role_name == "analyst"

    with pytest.raises(ConflictError):
        auth.register_user(
            username="jdoe",
            email="other@example.com",
            password="Password!2026",
        )

    logged_in = auth.authenticate(identifier="jdoe@example.com", password="Password!2026")
    assert logged_in.id == user.id

    for _ in range(5):
        with pytest.raises(AuthenticationError):
            auth.authenticate(identifier="jdoe", password="WrongPassword!")

    with pytest.raises(AuthenticationError, match="locked"):
        auth.authenticate(identifier="jdoe", password="Password!2026")

    user.failed_login_attempts = 0
    session.commit()
    auth.change_password(
        user=user,
        current_password="Password!2026",
        new_password="NewStrongPass!2026",
    )
    assert auth.authenticate(identifier="jdoe", password="NewStrongPass!2026").id == user.id


def test_user_service_profile_role_and_activation(session: Session) -> None:
    users = UserService(session=session)
    admin = users.list_users(search="admin").items[0]
    analyst = users.list_users(search="analyst").items[0]

    users.update_profile(user=analyst, full_name="Senior Analyst", email="senior@truthlens.local")
    assert analyst.full_name == "Senior Analyst"

    users.set_user_role(target_user_id=analyst.id, role_name="moderator", actor=admin)
    assert analyst.role_name == "moderator"

    with pytest.raises(ValidationError):
        users.set_user_active(target_user_id=admin.id, active=False, actor=admin)

    users.set_user_active(target_user_id=analyst.id, active=False, actor=admin)
    assert analyst.is_active is False


def test_admin_settings_disabled_registration_and_backup_restore(
    session: Session, tmp_path: Path
) -> None:
    admin_svc = AdminService(session=session)
    auth = AuthService(session=session)

    admin_svc.update_setting(key="allow_public_registration", value="false")
    with pytest.raises(AuthorizationError):
        auth.register_user(
            username="blockeduser",
            email="blocked@example.com",
            password="Password!2026",
        )

    backup = admin_svc.create_snapshot_backup(backup_dir=tmp_path, notes="unit test snapshot")
    assert Path(backup.file_path).is_file()

    # Delete a trusted domain and verify restore brings it back
    session.query(TrustedDomain).filter_by(domain="reuters.com").delete()
    session.commit()
    assert session.query(TrustedDomain).filter_by(domain="reuters.com").first() is None

    restored = admin_svc.restore_snapshot_backup(backup_id=backup.id)
    assert restored["trusted_domains"] == 1
    assert session.query(TrustedDomain).filter_by(domain="reuters.com").first() is not None

    # Tamper backup and ensure checksum check fails
    Path(backup.file_path).write_text('{"tampered": true}', encoding="utf-8")
    with pytest.raises(ValidationError, match="checksum"):
        admin_svc.restore_snapshot_backup(backup_id=backup.id)


def test_audit_error_tracker_and_performance_metrics(session: Session) -> None:
    audit = AuditService(session=session)
    audit.log(action="test.event", resource_type="system", details={"ok": True})
    assert audit.list_logs(action="test.event").total == 1

    tracker = ErrorTrackerService(session=session)
    err = tracker.capture(error_code="validation_error", message="Bad input", path="/verify")
    assert tracker.list_errors(resolved=False).total == 1
    tracker.mark_resolved(err.id)
    assert tracker.list_errors(resolved=False).total == 0

    perf = PerformanceMonitorService(session=session)
    perf.record(endpoint="/verify", method="POST", status_code=200, duration_ms=12.5)
    perf.record(endpoint="/verify", method="POST", status_code=500, duration_ms=42.5)
    summary = perf.get_summary()
    assert summary["sample_count"] == 2
    assert summary["error_rate_pct"] == 50.0

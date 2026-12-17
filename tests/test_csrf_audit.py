"""Unit tests for Phase 98 Flask blueprint route security posture auditor."""

from __future__ import annotations

from truthlens.app import create_app
from truthlens.security.csrf_audit import audit_flask_security_posture


def test_flask_blueprint_security_posture_audit() -> None:
    app = create_app("testing", init_db_tables=False)
    report = audit_flask_security_posture(app)
    assert report.total_routes >= 40
    assert report.csrf_enabled is True
    assert report.unprotected_routes == []
    assert report.passed is True
    assert report.to_dict()["passed"] is True

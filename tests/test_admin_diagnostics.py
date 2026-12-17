"""Unit tests for Phase 80 runtime and schema diagnostics service."""

from __future__ import annotations

from truthlens.admin.diagnostics import RuntimeDiagnosticsService
from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.seed import seed_defaults


def test_runtime_diagnostics_report() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=False)
        report = RuntimeDiagnosticsService(db.session, app=app).run()
        assert report.overall_status == "ok"
        assert report.table_count >= 35
        assert any(c.name == "database_connectivity" and c.status == "ok" for c in report.checks)
        assert report.to_dict()["overall_status"] == "ok"

        db.session.remove()
        db.drop_all()

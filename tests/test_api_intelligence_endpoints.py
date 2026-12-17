"""Integration tests for Phase 100 intelligence, telemetry, and diagnostics API endpoints."""

from __future__ import annotations

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.seed import seed_defaults


def test_api_intelligence_metrics_and_diagnostics_endpoints() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        client = app.test_client()

        client.post(
            "/api/v1/auth/login",
            json={"identifier": "analyst", "password": "AnalystPass!2026"},
        )
        assert client.get("/api/v1/analytics/leaderboard").status_code == 200
        assert client.get("/api/v1/analytics/executive-digest").status_code == 200
        assert client.get("/api/v1/analytics/cohorts").status_code == 200
        assert client.get("/api/v1/monitoring/metrics").status_code == 403
        assert client.get("/api/v1/admin/diagnostics").status_code == 403

        client.post(
            "/api/v1/auth/login",
            json={"identifier": "admin", "password": "AdminPass!2026"},
        )
        metrics = client.get("/api/v1/monitoring/metrics")
        assert metrics.status_code == 200
        assert b"truthlens_articles_total" in metrics.data

        diag = client.get("/api/v1/admin/diagnostics")
        assert diag.status_code == 200
        assert diag.get_json()["overall_status"] == "ok"

        cov = client.get("/api/v1/verification/rule-coverage")
        assert cov.status_code == 200
        assert cov.get_json()["enabled_rules"] >= 10

        db.session.remove()
        db.drop_all()

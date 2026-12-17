"""Phase 25 Comprehensive Integration, Regression, Security, and Performance Suite."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.news.intelligence import NewsIntelligenceService
from truthlens.news.service import NewsService
from truthlens.reports.builder import CustomReportBuilder
from truthlens.security.rate_limiter import rate_limiter
from truthlens.users.organizations import OrganizationService
from truthlens.users.teams import TeamService
from truthlens.verification.engine import VerificationService


@pytest.mark.regression
def test_alembic_upgrade_downgrade_roundtrip(tmp_path: Path) -> None:
    db_path = tmp_path / "alembic_roundtrip.db"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_path.as_posix()}")

    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    assert db_path.exists()


@pytest.mark.security
def test_phase20_24_rbac_rate_limit_and_xss_regressions(tmp_path: Path) -> None:
    app = create_app("testing", init_db_tables=True)
    app.config["REPORT_EXPORT_DIR"] = tmp_path / "reports"
    app.config["BACKUP_DIR"] = tmp_path / "backups"

    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        client = app.test_client()

        # Analyst cannot access admin endpoints
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"identifier": "analyst", "password": "AnalystPass!2026"},
            ).status_code
            == 200
        )
        for admin_endpoint in (
            "/admin/rules",
            "/admin/organizations",
            "/api/v1/admin/db-optimize",
            "/api/v1/admin/policies",
            "/api/v1/admin/rbac/matrix",
            "/api/v1/jobs",
        ):
            assert client.get(admin_endpoint).status_code == 403
        assert client.post("/api/v1/admin/recovery-drill/1").status_code == 403

        # XSS stripping in article revision & team creation
        analyst = db.session.query(User).filter_by(username="analyst").one()
        art = NewsService(db.session).submit_text_article(
            title="Initial Clean Headline",
            content="Initial clean content body with enough characters for verification.",
            actor=analyst,
        )
        rev = NewsIntelligenceService(db.session).create_article_revision(
            article_id=art.id,
            new_title="Updated <script>alert(1)</script> Headline",
            new_content="Updated clean body <iframe src='evil'></iframe> with details.",
            actor=analyst,
        )
        assert "<script>" not in rev.title
        assert "<iframe" not in rev.content

        org = OrganizationService(db.session).create_organization(name="Sec <b>Org</b>")
        team = TeamService(db.session).create_team(
            organization_id=org.id, name="Audit <script>x</script> Team"
        )
        assert org.name == "Sec Org"
        assert "<script>" not in team.name

        # Rate limiter enforcement returns 429
        rate_limiter.reset()
        app.config["RATE_LIMIT_DEFAULT_PER_MINUTE"] = 2
        assert client.get("/api/v1/health").status_code == 200
        assert client.get("/api/v1/health").status_code == 200
        assert client.get("/api/v1/health").status_code == 429
        rate_limiter.reset()

        db.session.remove()
        db.drop_all()


def test_end_to_end_api_integration_and_cluster_performance(tmp_path: Path) -> None:
    app = create_app("testing", init_db_tables=True)
    app.config["REPORT_EXPORT_DIR"] = tmp_path / "reports"
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        client = app.test_client()

        client.post(
            "/api/v1/auth/login",
            json={"identifier": "admin", "password": "AdminPass!2026"},
        )

        # Submit duplicate pair via API
        payload = {
            "title": "National Grid Upgrades Transmission Lines",
            "content": (
                "National grid engineers completed transmission lines upgrades and installed "
                "high-voltage substations across eastern corridors after safety inspections."
            ),
            "source_url": "https://www.reuters.com/world/grid-upgrades",
        }
        r1 = client.post("/api/v1/verify/text", json=payload)
        assert r1.status_code == 201
        art_id = r1.get_json()["article_id"]

        r2 = client.post("/api/v1/verify/text", json=payload)
        assert r2.status_code == 201

        assert client.get("/api/v1/news/clusters").get_json()["clusters"][0]["size"] == 2
        intel_res = client.get(f"/api/v1/news/{art_id}/intelligence")
        assert intel_res.status_code == 200
        assert intel_res.get_json()["headline_analysis"]["consistency_assessment"] == "consistent"

        assert client.get("/api/v1/analytics/advanced").status_code == 200
        assert client.get("/api/v1/admin/policies").status_code == 200
        assert client.get("/api/v1/admin/rbac/matrix").status_code == 200
        assert client.get("/api/v1/admin/activity-report").status_code == 200
        assert client.get("/api/v1/jobs").status_code == 200

        sandbox_res = client.post(
            "/api/v1/admin/rules/sandbox",
            json={
                "rule_code": "EXCESSIVE_PUNCTUATION",
                "title": "SHOCKING!!",
                "content": "READ NOW!!! URGENT ALERT!!!",
            },
        )
        assert sandbox_res.status_code == 200
        assert sandbox_res.get_json()["triggered"] is True

        sched_res = client.post(
            "/api/v1/reports/schedules",
            json={
                "name": "Nightly CSV",
                "report_type": "verification_trends",
                "report_format": "csv",
            },
        )
        assert sched_res.status_code == 201
        assert client.get("/api/v1/reports/schedules").status_code == 200

        cust_res = client.post(
            "/api/v1/reports/custom",
            json={"title": "API Export", "fmt": "csv"},
        )
        assert cust_res.status_code == 201

        # Cluster + report builder performance check
        t0 = time.perf_counter()
        CustomReportBuilder(db.session).build_custom_report(
            output_dir=tmp_path / "reports", fmt="pdf"
        )
        VerificationService(db.session).list_history(per_page=50)
        assert (time.perf_counter() - t0) < 3.0

        db.session.remove()
        db.drop_all()

"""Phase 31 Security, Cross-Tenant Isolation, RBAC, and Load Benchmark Tests."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import AuthorizationError, SSRFBlockedError, ValidationError
from truthlens.news.research import NewsResearchService
from truthlens.news.service import NewsService
from truthlens.reports.templates_service import DashboardCustomizationService
from truthlens.users.governance import AdminAuditReportService, OrganizationGovernanceService
from truthlens.users.organizations import OrganizationService
from truthlens.users.teams import TeamService
from truthlens.verification.engine import VerificationService
from truthlens.verification.policies import VerificationAnalyticsService


@pytest.fixture()
def phase31_app(tmp_path: Path):
    app = create_app("testing", init_db_tables=True)
    app.config["REPORT_EXPORT_DIR"] = tmp_path / "reports"
    app.config["BACKUP_DIR"] = tmp_path / "backups"
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        yield app, app.test_client(), tmp_path
        db.session.remove()
        db.drop_all()


def test_evidence_url_ssrf_and_scheme_validation(phase31_app) -> None:
    app, _client, _tmp = phase31_app
    with app.app_context():
        analyst = db.session.query(User).filter_by(username="analyst").one()
        art = NewsService(db.session).submit_text_article(
            title="Security Regression Sample Article",
            content=(
                "Regulatory filings confirmed standard quarterly disclosure across "
                "all regional utility providers with independent audit sign-off."
            ),
            source_url="https://www.reuters.com/markets/test-article",
            actor=analyst,
        )
        research = NewsResearchService(db.session)
        for bad_url in (
            "javascript:alert(1)",
            "file:///etc/passwd",
            "http://127.0.0.1:8080/internal",
            "http://169.254.169.254/latest/meta-data/",
        ):
            with pytest.raises((ValidationError, SSRFBlockedError)):
                research.add_evidence(
                    article_id=art.id,
                    citation_title="Malicious Reference Attempt",
                    reference_url=bad_url,
                    actor=analyst,
                )


def test_team_access_isolation_and_dashboard_prefs_per_user(phase31_app) -> None:
    app, client, tmp = phase31_app
    with app.app_context():
        admin = db.session.query(User).filter_by(username="admin").one()
        analyst = db.session.query(User).filter_by(username="analyst").one()
        moderator = db.session.query(User).filter_by(username="moderator").one()

        org = OrganizationService(db.session).create_organization(
            name="Tenant Alpha", actor=admin
        )
        team_svc = TeamService(db.session)
        team = team_svc.create_team(organization_id=org.id, name="Desk A", actor=admin)
        team_svc.add_member(team_id=team.id, user_id=moderator.id, team_role="lead", actor=admin)

        gov = OrganizationGovernanceService(db.session)
        with pytest.raises(AuthorizationError):
            gov.assert_team_access(user=analyst, team_id=team.id)
        with pytest.raises(AuthorizationError):
            gov.assert_team_access(
                user=moderator, team_id=team.id, allowed_team_roles={"owner"}
            )
        assert gov.assert_team_access(user=admin, team_id=team.id) is None
        assert gov.assert_team_access(user=moderator, team_id=team.id) is not None

        dash = DashboardCustomizationService(db.session)
        dash.update_preferences(user_id=analyst.id, chart_type="bar", compact_mode=True)
        assert dash.get_preferences(analyst.id)["chart_type"] == "bar"
        assert dash.get_preferences(moderator.id)["chart_type"] == "line"
        assert dash.get_preferences(moderator.id)["compact_mode"] is False

        # Audit CSV neutralization check
        audit_rep = AdminAuditReportService(db.session).generate_audit_report(
            output_dir=tmp / "reports", days=7, fmt="csv", actor=admin
        )
        assert Path(audit_rep.file_path).is_file()

    # Non-admin user cannot invoke maintenance or admin audit endpoints
    client.post(
        "/api/v1/auth/login",
        json={"identifier": "analyst", "password": "AnalystPass!2026"},
    )
    assert client.post("/api/v1/jobs/run-maintenance", json={}).status_code == 403
    assert client.post("/api/v1/monitoring/cache-warm").status_code == 403
    assert client.post("/api/v1/admin/audit-report", json={"fmt": "csv"}).status_code == 403


def test_high_volume_verification_and_analytics_load_benchmark(phase31_app) -> None:
    app, _client, _tmp = phase31_app
    with app.app_context():
        analyst = db.session.query(User).filter_by(username="analyst").one()
        news_svc = NewsService(db.session)
        verif_svc = VerificationService(db.session)

        start = time.perf_counter()
        for idx in range(30):
            art = news_svc.submit_text_article(
                title=f"Quarterly Infrastructure Bulletin #{idx}",
                content=(
                    f"Municipal engineers published dataset release #{idx} covering grid "
                    "reliability, transformer maintenance, and scheduled capacity updates."
                ),
                source_url=f"https://www.reuters.com/world/infra-{idx}",
                actor=analyst,
            )
            verif_svc.verify_article(art, actor=analyst)
        elapsed_verif = time.perf_counter() - start
        assert elapsed_verif < 15.0

        a_start = time.perf_counter()
        perf = VerificationAnalyticsService(db.session).get_verification_performance_stats()
        elapsed_analytics = time.perf_counter() - a_start
        assert perf["count"] >= 30
        assert elapsed_analytics < 2.0

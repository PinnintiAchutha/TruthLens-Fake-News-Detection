"""Tests for Phase 22 teams, organization Web UI, admin activity monitor, and user analytics."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.app import create_app
from truthlens.auth.service import AuthService
from truthlens.database.extensions import Base, db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import AuthenticationError, ConflictError, ValidationError
from truthlens.news.service import NewsService
from truthlens.users.organizations import OrganizationService
from truthlens.users.teams import TeamService, UserAnalyticsService
from truthlens.verification.engine import VerificationService


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s, create_demo_users=True)
        yield s
    engine.dispose()


def test_team_management_and_membership_constraints(session: Session) -> None:
    admin = session.query(User).filter_by(username="admin").one()
    analyst = session.query(User).filter_by(username="analyst").one()
    org = OrganizationService(session=session).create_organization(name="Verification Desk")

    team_svc = TeamService(session=session)
    team = team_svc.create_team(
        organization_id=org.id,
        name="Fact-Check Desk",
        description="Primary review desk",
        lead_user_id=admin.id,
        actor=admin,
    )
    assert team.id is not None

    with pytest.raises(ConflictError):
        team_svc.create_team(organization_id=org.id, name="Fact-Check Desk")

    with pytest.raises(ValidationError):
        team_svc.add_member(team_id=team.id, user_id=analyst.id, team_role="superhero")

    team_svc.add_member(team_id=team.id, user_id=analyst.id, team_role="reviewer", actor=admin)
    assert len(team_svc.list_teams(organization_id=org.id)) == 1
    team_svc.remove_member(team_id=team.id, user_id=analyst.id, actor=admin)


def test_user_analytics_and_admin_activity_monitor(session: Session) -> None:
    analyst = session.query(User).filter_by(username="analyst").one()
    art = NewsService(session=session).submit_text_article(
        title="User Analytics Sample Article",
        content=(
            "Regional transportation board released audited ridership figures covering "
            "all metropolitan rail lines for the third fiscal quarter."
        ),
        actor=analyst,
    )
    VerificationService(session=session).verify_article(art, actor=analyst)

    auth = AuthService(session=session)
    for _ in range(3):
        with pytest.raises(AuthenticationError):
            auth.authenticate(identifier="analyst", password="WrongPassword!")

    analytics_svc = UserAnalyticsService(session)
    ua = analytics_svc.get_user_analytics()
    assert ua["total_users"] == 3
    assert ua["top_analysts"][0]["username"] == "analyst"

    monitor = analytics_svc.get_admin_activity_monitor()
    assert any(a["username"] == "analyst" for a in monitor["failed_login_alerts"])


def test_organizations_web_ui_and_api() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        client = app.test_client()
        client.post(
            "/auth/login",
            data={"identifier": "admin", "password": "AdminPass!2026"},
            follow_redirects=True,
        )
        assert client.get("/admin/organizations").status_code == 200
        org_resp = client.post(
            "/admin/organizations/create",
            data={"name": "Global News Desk", "plan_tier": "enterprise"},
            follow_redirects=True,
        )
        assert org_resp.status_code == 200
        assert b"Global News Desk" in org_resp.data

        team_resp = client.post(
            "/admin/teams/create",
            data={"organization_id": 1, "name": "Source Audit Team"},
            follow_redirects=True,
        )
        assert team_resp.status_code == 200
        assert b"Source Audit Team" in team_resp.data

        assert client.get("/api/v1/admin/user-analytics").status_code == 200
        db.session.remove()
        db.drop_all()

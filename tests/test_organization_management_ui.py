"""Tests for Phase 34 Organization Management Web UI (members, teams, policies)."""

from __future__ import annotations

import pytest

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import Organization, Team, User
from truthlens.database.seed import seed_defaults


@pytest.fixture()
def org_ui_app():
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        yield app, app.test_client()
        db.session.remove()
        db.drop_all()


def test_organization_management_ui_members_teams_and_policies(org_ui_app) -> None:
    app, client = org_ui_app

    client.post(
        "/api/v1/auth/login",
        json={"identifier": "analyst", "password": "AnalystPass!2026"},
    )
    assert client.get("/admin/organizations").status_code == 403

    client.post(
        "/api/v1/auth/login",
        json={"identifier": "admin", "password": "AdminPass!2026"},
    )
    assert client.get("/admin/organizations").status_code == 200

    c_org = client.post(
        "/admin/organizations/create",
        data={"name": "Civic Newsroom", "plan_tier": "enterprise"},
        follow_redirects=True,
    )
    assert c_org.status_code == 200
    assert b"Civic Newsroom" in c_org.data

    with app.app_context():
        org = db.session.query(Organization).filter_by(name="Civic Newsroom").one()
        analyst = db.session.query(User).filter_by(username="analyst").one()
        org_id = org.id
        analyst_id = analyst.id

    c_team = client.post(
        "/admin/teams/create",
        data={"organization_id": str(org_id), "name": "Verification Desk"},
        follow_redirects=True,
    )
    assert c_team.status_code == 200
    assert b"Verification Desk" in c_team.data

    with app.app_context():
        team = db.session.query(Team).filter_by(name="Verification Desk").one()
        team_id = team.id

    add_om = client.post(
        "/admin/organizations/members/add",
        data={
            "organization_id": str(org_id),
            "user_id": str(analyst_id),
            "org_role": "admin",
        },
        follow_redirects=True,
    )
    assert add_om.status_code == 200
    assert b"User added to organization" in add_om.data

    add_tm = client.post(
        "/admin/teams/members/add",
        data={
            "team_id": str(team_id),
            "user_id": str(analyst_id),
            "team_role": "member",
        },
        follow_redirects=True,
    )
    assert add_tm.status_code == 200
    assert b"User added to team" in add_tm.data

    pol = client.post(
        "/admin/organizations/policy",
        data={
            "organization_id": str(org_id),
            "default_verification_policy_slug": "strict-factcheck",
            "audit_retention_days": "180",
            "allowed_domains": "reuters.com, bbc.com",
            "allow_external_exports": "on",
        },
        follow_redirects=True,
    )
    assert pol.status_code == 200
    assert b"strict-factcheck" in pol.data

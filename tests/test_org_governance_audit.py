"""Tests for Phase 28 organization governance policies, team access, and admin audit reports."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import AuthorizationError, ValidationError
from truthlens.users.governance import AdminAuditReportService, OrganizationGovernanceService
from truthlens.users.organizations import OrganizationService
from truthlens.users.teams import TeamService


@pytest.fixture()
def gov_app(tmp_path: Path):
    app = create_app("testing", init_db_tables=True)
    app.config["REPORT_EXPORT_DIR"] = tmp_path / "reports"
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        yield app, app.test_client(), tmp_path / "reports"
        db.session.remove()
        db.drop_all()


def test_org_governance_policies_team_access_and_audit_reports(gov_app) -> None:
    app, client, out_dir = gov_app
    with app.app_context():
        admin = db.session.query(User).filter_by(username="admin").one()
        analyst = db.session.query(User).filter_by(username="analyst").one()
        mod = db.session.query(User).filter_by(username="moderator").one()

        org = OrganizationService(db.session).create_organization(name="Metro Desk", actor=admin)
        team = TeamService(db.session).create_team(
            organization_id=org.id, name="Verification Desk", actor=admin
        )
        TeamService(db.session).add_member(
            team_id=team.id, user_id=analyst.id, team_role="member", actor=admin
        )

        gov = OrganizationGovernanceService(db.session)
        with pytest.raises(ValidationError):
            gov.set_org_policy(organization_id=org.id, audit_retention_days=5)

        pol = gov.set_org_policy(
            organization_id=org.id,
            default_verification_policy_slug="strict-factcheck",
            require_url_verification=True,
            allow_external_exports=False,
            allowed_domains=["Reuters.com", "APNews.com"],
            actor=admin,
        )
        assert json.loads(pol.allowed_domains_json) == ["apnews.com", "reuters.com"]

        # Team access enforcement
        assert gov.assert_team_access(user=admin, team_id=team.id) is None
        assert gov.assert_team_access(user=analyst, team_id=team.id) is not None
        with pytest.raises(AuthorizationError):
            gov.assert_team_access(
                user=analyst, team_id=team.id, allowed_team_roles={"lead", "reviewer"}
            )
        with pytest.raises(AuthorizationError):
            gov.assert_team_access(user=mod, team_id=team.id)

        # Admin audit reports in CSV, PDF, JSON
        rep_svc = AdminAuditReportService(db.session)
        csv_rep = rep_svc.generate_audit_report(output_dir=out_dir, days=30, fmt="csv", actor=admin)
        assert len(pd.read_csv(csv_rep.file_path)) >= 2

        pdf_rep = rep_svc.generate_audit_report(output_dir=out_dir, days=30, fmt="pdf", actor=admin)
        assert Path(pdf_rep.file_path).read_bytes().startswith(b"%PDF-")

        json_rep = rep_svc.generate_audit_report(
            output_dir=out_dir, days=30, fmt="json", actor=admin
        )
        assert json.loads(Path(json_rep.file_path).read_text(encoding="utf-8"))["rows"]

    client.post(
        "/api/v1/auth/login",
        json={"identifier": "admin", "password": "AdminPass!2026"},
    )
    put_resp = client.put(
        "/api/v1/admin/organizations/1/policy",
        json={
            "default_verification_policy_slug": "balanced-editorial",
            "allow_external_exports": True,
        },
    )
    assert put_resp.status_code == 200
    assert client.get("/api/v1/admin/organizations/1/policy").status_code == 200
    assert (
        client.post("/api/v1/admin/audit-report", json={"days": 30, "fmt": "csv"}).status_code
        == 201
    )

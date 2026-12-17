"""Tests for Phase 16 organizations, advanced RBAC, system policies, and activity reports."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.admin.policies import PolicyService, UserActivityReportService
from truthlens.database.extensions import Base
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import ConflictError, ValidationError
from truthlens.news.service import NewsService
from truthlens.users.organizations import OrganizationService, PermissionMatrixService
from truthlens.verification.engine import VerificationService


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s, create_demo_users=True)
        yield s
    engine.dispose()


def test_organization_lifecycle_and_quota(session: Session) -> None:
    svc = OrganizationService(session=session)
    admin = session.query(User).filter_by(username="admin").one()
    analyst = session.query(User).filter_by(username="analyst").one()

    org = svc.create_organization(name="Civic Newsroom", max_members=1, actor=admin)
    assert org.slug == "civic-newsroom"

    with pytest.raises(ConflictError):
        svc.create_organization(name="Civic Newsroom")

    svc.add_member(organization_id=org.id, user_id=admin.id, org_role="owner", actor=admin)
    with pytest.raises(ValidationError, match="member limit"):
        svc.add_member(organization_id=org.id, user_id=analyst.id, org_role="member")

    orgs = svc.get_user_organizations(admin.id)
    assert len(orgs) == 1
    assert orgs[0]["org_role"] == "owner"

    svc.remove_member(organization_id=org.id, user_id=admin.id, actor=admin)
    assert svc.get_user_organizations(admin.id) == []


def test_dynamic_rbac_matrix_and_policies(session: Session) -> None:
    matrix_svc = PermissionMatrixService(session=session)
    admin = session.query(User).filter_by(username="admin").one()

    matrix_before = matrix_svc.get_matrix()
    assert "manage:sources" not in matrix_before["analyst"]

    matrix_svc.grant_permission(role_name="analyst", permission_code="manage:sources", actor=admin)
    assert "manage:sources" in matrix_svc.get_matrix()["analyst"]

    matrix_svc.revoke_permission(role_name="analyst", permission_code="manage:sources", actor=admin)
    assert "manage:sources" not in matrix_svc.get_matrix()["analyst"]

    with pytest.raises(ValidationError):
        matrix_svc.revoke_permission(role_name="admin", permission_code="manage:system")

    pol_svc = PolicyService(session=session)
    assert pol_svc.ensure_defaults() == 4
    updated = pol_svc.update_policy(
        policy_code="AUTO_QUARANTINE_HIGH",
        enforcement_mode="audit",
        config={"score_threshold": 65.0},
        actor=admin,
    )
    assert updated.enforcement_mode == "audit"


def test_user_activity_and_audit_summary_reports(session: Session) -> None:
    analyst = session.query(User).filter_by(username="analyst").one()
    art = NewsService(session=session).submit_text_article(
        title="Activity Report Sample Article",
        content=(
            "A full sample news article covering regional economic indicators, "
            "employment data, and quarterly manufacturing output across factories."
        ),
        actor=analyst,
    )
    VerificationService(session=session).verify_article(art, actor=analyst)

    rep_svc = UserActivityReportService(session)
    activity = rep_svc.get_user_activity_report()
    analyst_row = next(r for r in activity if r["username"] == "analyst")
    assert analyst_row["articles_submitted"] == 1
    assert analyst_row["verifications_run"] == 1

    audit_summary = rep_svc.get_audit_dashboard_summary()
    assert audit_summary["total_sampled"] >= 2

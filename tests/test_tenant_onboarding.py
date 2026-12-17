"""Unit tests for Phase 82 tenant onboarding checklist evaluator."""

from __future__ import annotations

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.users.governance import OrganizationGovernanceService
from truthlens.users.onboarding import TenantOnboardingService
from truthlens.users.organizations import OrganizationService
from truthlens.users.teams import TeamService


def test_tenant_onboarding_checklist_progression() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        admin = db.session.query(User).filter_by(username="admin").one()

        org = OrganizationService(db.session).create_organization(name="Metro Desk", actor=admin)
        onboard = TenantOnboardingService(db.session)
        initial = onboard.evaluate_organization(org.id)
        assert initial.completion_percent == 25.0
        assert initial.ready_for_production is False

        OrganizationService(db.session).add_member(
            organization_id=org.id, user_id=admin.id, org_role="owner", actor=admin
        )
        TeamService(db.session).create_team(organization_id=org.id, name="Fact Desk", actor=admin)
        OrganizationGovernanceService(db.session).set_org_policy(
            organization_id=org.id, actor=admin
        )

        final = onboard.evaluate_organization(org.id)
        assert final.completion_percent == 100.0
        assert final.ready_for_production is True
        assert final.to_dict()["ready_for_production"] is True

        db.session.remove()
        db.drop_all()

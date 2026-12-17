"""Tenant onboarding checklist and readiness evaluator for enterprise organizations."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    Organization,
    OrganizationMember,
    OrganizationPolicy,
    Team,
)
from truthlens.monitoring.exceptions import NotFoundError


@dataclass(frozen=True, slots=True)
class OnboardingStep:
    """Single tenant readiness milestone."""

    key: str
    title: str
    completed: bool
    detail: str


@dataclass(slots=True)
class OnboardingChecklistReport:
    """Readiness score and actionable checklist for a tenant organization."""

    organization_id: int
    organization_name: str
    completion_percent: float
    ready_for_production: bool
    steps: list[OnboardingStep] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "organization_id": self.organization_id,
            "organization_name": self.organization_name,
            "completion_percent": round(self.completion_percent, 1),
            "ready_for_production": self.ready_for_production,
            "steps": [
                {
                    "key": s.key,
                    "title": s.title,
                    "completed": s.completed,
                    "detail": s.detail,
                }
                for s in self.steps
            ],
        }


class TenantOnboardingService:
    """Evaluates enterprise organization onboarding completeness."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def evaluate_organization(self, organization_id: int) -> OnboardingChecklistReport:
        org = self.session.get(Organization, organization_id)
        if org is None:
            raise NotFoundError(f"Organization #{organization_id} not found.")

        members = list(
            self.session.scalars(
                select(OrganizationMember).where(
                    OrganizationMember.organization_id == organization_id
                )
            ).all()
        )
        teams = list(
            self.session.scalars(
                select(Team).where(Team.organization_id == organization_id)
            ).all()
        )
        policy = self.session.scalar(
            select(OrganizationPolicy).where(
                OrganizationPolicy.organization_id == organization_id
            )
        )

        has_owner_or_admin = any(m.org_role in {"owner", "admin"} for m in members)
        steps = [
            OnboardingStep(
                key="org_active",
                title="Organization Active",
                completed=bool(org.is_active),
                detail=f"Plan tier: {org.plan_tier}",
            ),
            OnboardingStep(
                key="admin_assigned",
                title="Organization Admin Assigned",
                completed=has_owner_or_admin,
                detail=f"{len(members)} total member(s).",
            ),
            OnboardingStep(
                key="team_created",
                title="Editorial/Review Team Created",
                completed=len(teams) >= 1,
                detail=f"{len(teams)} team(s) configured.",
            ),
            OnboardingStep(
                key="governance_policy",
                title="Governance Policy Configured",
                completed=policy is not None and policy.is_active,
                detail=(
                    f"Policy: {policy.default_verification_policy_slug}"
                    if policy
                    else "Not configured yet."
                ),
            ),
        ]

        done = sum(1 for s in steps if s.completed)
        pct = round((done / len(steps)) * 100.0, 1)
        return OnboardingChecklistReport(
            organization_id=org.id,
            organization_name=org.name,
            completion_percent=pct,
            ready_for_production=(done == len(steps)),
            steps=steps,
        )

"""Phase 16 Organization Management and Dynamic Role-Permission Matrix Services."""

from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    Organization,
    OrganizationMember,
    Permission,
    Role,
    User,
)
from truthlens.database.repository import BaseRepository, PageResult
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import ConflictError, NotFoundError, ValidationError
from truthlens.security.sanitizer import sanitize_plain_text

ORG_ROLES = {"owner", "admin", "editor", "member"}


class OrganizationService:
    """Manages enterprise tenant organizations and member quotas/roles."""

    def __init__(self, session: Session | None = None) -> None:
        self.org_repo = BaseRepository(Organization, session=session)
        self.member_repo = BaseRepository(OrganizationMember, session=session)
        self.audit = AuditService(session=session)

    def create_organization(
        self,
        *,
        name: str,
        plan_tier: str = "enterprise",
        max_members: int = 50,
        notes: str = "",
        actor: User | None = None,
    ) -> Organization:
        clean_name = sanitize_plain_text(name, max_length=140)
        if len(clean_name) < 2:
            raise ValidationError("Organization name must be at least 2 characters.")
        if max_members < 1:
            raise ValidationError("max_members must be at least 1.")

        slug = re.sub(r"[^a-z0-9]+", "-", clean_name.lower()).strip("-")
        existing = self.org_repo.session.scalar(
            select(Organization).where(
                (Organization.name == clean_name) | (Organization.slug == slug)
            )
        )
        if existing is not None:
            raise ConflictError(f"Organization '{clean_name}' already exists.")

        org = Organization(
            name=clean_name,
            slug=slug,
            plan_tier=sanitize_plain_text(plan_tier, max_length=40) or "enterprise",
            max_members=max_members,
            notes=sanitize_plain_text(notes, max_length=2000),
        )
        self.org_repo.add(org)
        self.audit.log(
            action="org.created",
            resource_type="organization",
            resource_id=org.id,
            actor=actor,
            details={"name": clean_name, "plan_tier": org.plan_tier},
        )
        return org

    def list_organizations(
        self, *, page: int = 1, per_page: int = 20
    ) -> PageResult[Organization]:
        stmt = select(Organization).order_by(Organization.name.asc())
        return self.org_repo.paginate(stmt, page=page, per_page=per_page)

    def add_member(
        self,
        *,
        organization_id: int,
        user_id: int,
        org_role: str = "member",
        actor: User | None = None,
    ) -> OrganizationMember:
        org = self.org_repo.get(organization_id)
        if org is None:
            raise NotFoundError(f"Organization #{organization_id} not found.")
        if not org.is_active:
            raise ValidationError("Cannot add members to an inactive organization.")
        if org_role not in ORG_ROLES:
            raise ValidationError(f"Invalid org_role '{org_role}'. Allowed: {sorted(ORG_ROLES)}")

        user = self.org_repo.session.get(User, user_id)
        if user is None:
            raise NotFoundError(f"User #{user_id} not found.")

        existing = self.org_repo.session.scalar(
            select(OrganizationMember).where(
                OrganizationMember.organization_id == organization_id,
                OrganizationMember.user_id == user_id,
            )
        )
        if existing is not None:
            raise ConflictError("User is already a member of this organization.")

        if len(org.members) >= org.max_members:
            raise ValidationError(
                f"Organization '{org.name}' reached its member limit ({org.max_members})."
            )

        member = OrganizationMember(
            organization_id=organization_id,
            user_id=user_id,
            org_role=org_role,
        )
        self.member_repo.add(member)
        self.audit.log(
            action="org.member_added",
            resource_type="organization",
            resource_id=organization_id,
            actor=actor,
            details={"user_id": user_id, "org_role": org_role},
        )
        return member

    def remove_member(
        self, *, organization_id: int, user_id: int, actor: User | None = None
    ) -> None:
        member = self.org_repo.session.scalar(
            select(OrganizationMember).where(
                OrganizationMember.organization_id == organization_id,
                OrganizationMember.user_id == user_id,
            )
        )
        if member is None:
            raise NotFoundError("Organization membership not found.")
        self.member_repo.delete(member)
        self.audit.log(
            action="org.member_removed",
            resource_type="organization",
            resource_id=organization_id,
            actor=actor,
            details={"user_id": user_id},
        )

    def get_user_organizations(self, user_id: int) -> list[dict[str, str | int]]:
        rows = self.org_repo.session.execute(
            select(Organization, OrganizationMember.org_role)
            .join(OrganizationMember, Organization.id == OrganizationMember.organization_id)
            .where(OrganizationMember.user_id == user_id)
        ).all()
        return [
            {
                "organization_id": org.id,
                "name": org.name,
                "slug": org.slug,
                "plan_tier": org.plan_tier,
                "org_role": role,
            }
            for org, role in rows
        ]


class PermissionMatrixService:
    """Dynamic RBAC permission matrix inspection and role-permission updates."""

    def __init__(self, session: Session | None = None) -> None:
        self.role_repo = BaseRepository(Role, session=session)
        self.audit = AuditService(session=session)

    def get_matrix(self) -> dict[str, list[str]]:
        roles = self.role_repo.list_all(order_by=Role.name.asc())
        return {r.name: sorted(p.code for p in r.permissions) for r in roles}

    def grant_permission(
        self, *, role_name: str, permission_code: str, actor: User | None = None
    ) -> Role:
        session = self.role_repo.session
        role = session.scalar(select(Role).where(Role.name == role_name.strip().lower()))
        if role is None:
            raise NotFoundError(f"Role '{role_name}' not found.")
        perm = session.scalar(select(Permission).where(Permission.code == permission_code.strip()))
        if perm is None:
            raise NotFoundError(f"Permission '{permission_code}' not found.")
        if perm not in role.permissions:
            role.permissions.append(perm)
            session.commit()
            self.audit.log(
                action="rbac.permission_granted",
                resource_type="role",
                resource_id=role.name,
                actor=actor,
                details={"permission": perm.code},
            )
        return role

    def revoke_permission(
        self, *, role_name: str, permission_code: str, actor: User | None = None
    ) -> Role:
        session = self.role_repo.session
        role = session.scalar(select(Role).where(Role.name == role_name.strip().lower()))
        if role is None:
            raise NotFoundError(f"Role '{role_name}' not found.")
        if role.name == "admin":
            raise ValidationError("Cannot revoke permissions from system admin role.")
        role.permissions = [p for p in role.permissions if p.code != permission_code.strip()]
        session.commit()
        self.audit.log(
            action="rbac.permission_revoked",
            resource_type="role",
            resource_id=role.name,
            actor=actor,
            details={"permission": permission_code},
        )
        return role

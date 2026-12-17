"""Phase 22 Team Management, Admin Activity Monitoring, and User Activity Analytics."""

from __future__ import annotations

from collections import Counter
from typing import Any

import numpy as np
import pandas as pd
from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.admin.policies import UserActivityReportService
from truthlens.database.models import AuditLog, Organization, Team, TeamMember, User
from truthlens.database.repository import BaseRepository
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import ConflictError, NotFoundError, ValidationError
from truthlens.security.sanitizer import sanitize_plain_text

TEAM_ROLES = {"lead", "reviewer", "member"}
PRIVILEGED_AUDIT_ACTIONS = frozenset(
    {
        "admin.user_role_updated",
        "admin.user_status_updated",
        "rbac.permission_granted",
        "rbac.permission_revoked",
        "admin.backup_restored",
        "policy.updated",
    }
)


class TeamService:
    """Manages functional teams and team memberships within organizations."""

    def __init__(self, session: Session | None = None) -> None:
        self.team_repo = BaseRepository(Team, session=session)
        self.member_repo = BaseRepository(TeamMember, session=session)
        self.audit = AuditService(session=session)

    def create_team(
        self,
        *,
        organization_id: int,
        name: str,
        description: str = "",
        lead_user_id: int | None = None,
        actor: User | None = None,
    ) -> Team:
        session = self.team_repo.session
        org = session.get(Organization, organization_id)
        if org is None:
            raise NotFoundError(f"Organization #{organization_id} not found.")

        clean_name = sanitize_plain_text(name, max_length=120)
        if len(clean_name) < 2:
            raise ValidationError("Team name must be at least 2 characters.")

        existing = session.scalar(
            select(Team).where(Team.organization_id == organization_id, Team.name == clean_name)
        )
        if existing is not None:
            raise ConflictError(f"Team '{clean_name}' already exists in this organization.")

        team = Team(
            organization_id=organization_id,
            name=clean_name,
            description=sanitize_plain_text(description, max_length=255),
            lead_user_id=lead_user_id,
        )
        self.team_repo.add(team)
        self.audit.log(
            action="team.created",
            resource_type="team",
            resource_id=team.id,
            actor=actor,
            details={"organization_id": organization_id, "name": clean_name},
        )
        return team

    def list_teams(self, *, organization_id: int | None = None) -> list[Team]:
        stmt = select(Team).order_by(Team.name.asc())
        if organization_id is not None:
            stmt = stmt.where(Team.organization_id == organization_id)
        return list(self.team_repo.session.scalars(stmt).all())

    def add_member(
        self,
        *,
        team_id: int,
        user_id: int,
        team_role: str = "member",
        actor: User | None = None,
    ) -> TeamMember:
        if team_role not in TEAM_ROLES:
            raise ValidationError(f"Invalid team_role '{team_role}'. Allowed: {sorted(TEAM_ROLES)}")
        session = self.team_repo.session
        if session.get(Team, team_id) is None:
            raise NotFoundError(f"Team #{team_id} not found.")
        if session.get(User, user_id) is None:
            raise NotFoundError(f"User #{user_id} not found.")

        existing = session.scalar(
            select(TeamMember).where(TeamMember.team_id == team_id, TeamMember.user_id == user_id)
        )
        if existing is not None:
            raise ConflictError("User is already assigned to this team.")

        member = TeamMember(team_id=team_id, user_id=user_id, team_role=team_role)
        self.member_repo.add(member)
        self.audit.log(
            action="team.member_added",
            resource_type="team",
            resource_id=team_id,
            actor=actor,
            details={"user_id": user_id, "team_role": team_role},
        )
        return member

    def remove_member(self, *, team_id: int, user_id: int, actor: User | None = None) -> None:
        member = self.member_repo.session.scalar(
            select(TeamMember).where(TeamMember.team_id == team_id, TeamMember.user_id == user_id)
        )
        if member is None:
            raise NotFoundError("Team membership not found.")
        self.member_repo.delete(member)
        self.audit.log(
            action="team.member_removed",
            resource_type="team",
            resource_id=team_id,
            actor=actor,
            details={"user_id": user_id},
        )


class UserAnalyticsService:
    """Computes user engagement metrics and admin security activity alerts."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def get_user_analytics(self) -> dict[str, Any]:
        rows = UserActivityReportService(self.session).get_user_activity_report()
        if not rows:
            return {
                "total_users": 0,
                "active_users": 0,
                "locked_users": 0,
                "role_counts": {},
                "avg_verifications_per_user": 0.0,
                "top_analysts": [],
            }

        df = pd.DataFrame(rows)
        locked = int((df["failed_login_attempts"] >= 5).sum())
        active = int(df["is_active"].sum())
        role_counts = {str(k): int(v) for k, v in df["role"].value_counts().to_dict().items()}
        avg_ver = round(float(np.mean(df["verifications_run"].to_numpy(dtype=float))), 2)

        top_df = df.sort_values(
            by=["verifications_run", "articles_submitted"], ascending=[False, False]
        ).head(5)
        top_analysts = [
            {
                "username": r["username"],
                "role": r["role"],
                "articles_submitted": int(r["articles_submitted"]),
                "verifications_run": int(r["verifications_run"]),
            }
            for _, r in top_df.iterrows()
        ]
        return {
            "total_users": len(df),
            "active_users": active,
            "locked_users": locked,
            "role_counts": role_counts,
            "avg_verifications_per_user": avg_ver,
            "top_analysts": top_analysts,
        }

    def get_admin_activity_monitor(self, *, limit: int = 200) -> dict[str, Any]:
        logs = list(
            self.session.scalars(
                select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
            ).all()
        )
        privileged_events = [
            {
                "id": log.id,
                "actor": log.actor_username,
                "action": log.action,
                "resource": f"{log.resource_type}#{log.resource_id or '-'}",
                "status": log.status,
                "created_at": log.created_at.isoformat() if log.created_at else None,
            }
            for log in logs
            if log.action in PRIVILEGED_AUDIT_ACTIONS
        ]
        failed_logins = Counter(
            log.actor_username for log in logs if log.action == "auth.login_failed"
        )
        suspicious_login_actors = [
            {"username": name, "failed_count": cnt}
            for name, cnt in failed_logins.items()
            if cnt >= 3
        ]
        return {
            "sampled_events": len(logs),
            "privileged_event_count": len(privileged_events),
            "privileged_events": privileged_events[:25],
            "failed_login_alerts": suspicious_login_actors,
        }

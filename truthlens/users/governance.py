"""Phase 28 Organization Governance Policies, Team Access Control & Admin Audit Reports."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    AuditLog,
    Organization,
    OrganizationPolicy,
    Report,
    TeamMember,
    User,
)
from truthlens.database.repository import BaseRepository
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import AuthorizationError, NotFoundError, ValidationError
from truthlens.security.sanitizer import escape_html, sanitize_csv_cell


class OrganizationGovernanceService:
    """Manages per-organization policies and team-based access checks."""

    def __init__(self, session: Session | None = None) -> None:
        self.policy_repo = BaseRepository(OrganizationPolicy, session=session)
        self.audit = AuditService(session=session)

    def set_org_policy(
        self,
        *,
        organization_id: int,
        default_verification_policy_slug: str = "balanced-editorial",
        require_url_verification: bool = False,
        allow_external_exports: bool = True,
        audit_retention_days: int = 365,
        allowed_domains: list[str] | None = None,
        actor: User | None = None,
    ) -> OrganizationPolicy:
        session = self.policy_repo.session
        if session.get(Organization, organization_id) is None:
            raise NotFoundError(f"Organization #{organization_id} not found.")
        if audit_retention_days < 30:
            raise ValidationError("audit_retention_days must be at least 30.")

        policy = session.scalar(
            select(OrganizationPolicy).where(OrganizationPolicy.organization_id == organization_id)
        )
        clean_domains = sorted({d.strip().lower() for d in (allowed_domains or []) if d.strip()})
        if policy is None:
            policy = OrganizationPolicy(
                organization_id=organization_id,
                default_verification_policy_slug=default_verification_policy_slug.strip().lower(),
                require_url_verification=bool(require_url_verification),
                allow_external_exports=bool(allow_external_exports),
                audit_retention_days=int(audit_retention_days),
                allowed_domains_json=json.dumps(clean_domains),
            )
            self.policy_repo.add(policy)
        else:
            policy.default_verification_policy_slug = (
                default_verification_policy_slug.strip().lower()
            )
            policy.require_url_verification = bool(require_url_verification)
            policy.allow_external_exports = bool(allow_external_exports)
            policy.audit_retention_days = int(audit_retention_days)
            policy.allowed_domains_json = json.dumps(clean_domains)
            self.policy_repo.commit()

        self.audit.log(
            action="org.policy_updated",
            resource_type="organization_policy",
            resource_id=organization_id,
            actor=actor,
            details={
                "default_policy": policy.default_verification_policy_slug,
                "allow_external_exports": policy.allow_external_exports,
            },
        )
        return policy

    def get_org_policy(self, organization_id: int) -> OrganizationPolicy | None:
        return self.policy_repo.session.scalar(
            select(OrganizationPolicy).where(OrganizationPolicy.organization_id == organization_id)
        )

    def assert_team_access(
        self,
        *,
        user: User,
        team_id: int,
        allowed_team_roles: set[str] | None = None,
    ) -> TeamMember | None:
        """Verify global admin or valid team membership with required team role."""
        if user.role_name == "admin":
            return None
        member = self.policy_repo.session.scalar(
            select(TeamMember).where(
                TeamMember.team_id == team_id, TeamMember.user_id == user.id
            )
        )
        if member is None:
            raise AuthorizationError(f"User '{user.username}' is not a member of Team #{team_id}.")
        if allowed_team_roles and member.team_role not in allowed_team_roles:
            raise AuthorizationError(
                f"Team role '{member.team_role}' lacks access; "
                f"requires {sorted(allowed_team_roles)}."
            )
        return member


class AdminAuditReportService:
    """Generates exportable compliance audit reports (CSV, PDF, JSON)."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def generate_audit_report(
        self,
        *,
        output_dir: Path,
        days: int = 30,
        fmt: str = "csv",
        actor: User | None = None,
    ) -> Report:
        clean_fmt = fmt.strip().lower()
        if clean_fmt not in {"csv", "pdf", "json"}:
            raise ValidationError("Audit report format must be csv, pdf, or json.")

        cutoff = datetime.now(UTC) - timedelta(days=max(1, days))
        logs = list(
            self.session.scalars(
                select(AuditLog)
                .where(AuditLog.created_at >= cutoff)
                .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
                .limit(1000)
            ).all()
        )
        rows = [
            {
                "id": log.id,
                "actor": sanitize_csv_cell(log.actor_username)
                if clean_fmt == "csv"
                else log.actor_username,
                "action": log.action,
                "resource_type": log.resource_type,
                "resource_id": log.resource_id or "",
                "status": log.status,
                "created_at": log.created_at.isoformat() if log.created_at else "",
            }
            for log in logs
        ]

        output_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")
        file_path = output_dir / f"truthlens_audit_report_{days}d_{stamp}.{clean_fmt}"

        if clean_fmt == "csv":
            pd.DataFrame(
                rows,
                columns=[
                    "id",
                    "actor",
                    "action",
                    "resource_type",
                    "resource_id",
                    "status",
                    "created_at",
                ],
            ).to_csv(file_path, index=False, encoding="utf-8")
        elif clean_fmt == "json":
            file_path.write_text(
                json.dumps({"window_days": days, "rows": rows}, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        else:
            doc = SimpleDocTemplate(
                str(file_path),
                pagesize=LETTER,
                leftMargin=0.55 * inch,
                rightMargin=0.55 * inch,
                topMargin=0.6 * inch,
                bottomMargin=0.6 * inch,
            )
            styles = getSampleStyleSheet()
            headers = ["ID", "Actor", "Action", "Resource", "Status", "Timestamp"]
            table_data: list[list[Any]] = [headers] + [
                [
                    str(r["id"]),
                    escape_html(str(r["actor"])),
                    Paragraph(escape_html(str(r["action"])), styles["BodyText"]),
                    f"{escape_html(str(r['resource_type']))}#{escape_html(str(r['resource_id']))}",
                    escape_html(str(r["status"])),
                    escape_html(str(r["created_at"])[:19]),
                ]
                for r in rows[:150]
            ]
            tbl = Table(
                table_data,
                colWidths=[0.5 * inch, 1.0 * inch, 2.0 * inch, 1.5 * inch, 0.8 * inch, 1.5 * inch],
                repeatRows=1,
            )
            tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                        ("PADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            doc.build(
                [
                    Paragraph(
                        f"TruthLens Administrative Audit Report ({days}d)",
                        styles["Heading1"],
                    ),
                    Spacer(1, 8),
                    tbl,
                ]
            )

        rep = Report(
            title=f"Administrative Audit Report ({days}d, {len(rows)} events)",
            report_format=clean_fmt,
            file_path=str(file_path),
            file_size_bytes=file_path.stat().st_size,
            generated_by_id=actor.id if actor else None,
        )
        self.session.add(rep)
        self.session.commit()
        return rep

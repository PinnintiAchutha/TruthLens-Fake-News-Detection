"""Phase 16 Enterprise System Policies, Admin Audit Summary & User Activity Reports."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    AuditLog,
    NewsArticle,
    SystemPolicy,
    User,
    VerificationResult,
)
from truthlens.database.repository import BaseRepository
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import NotFoundError, ValidationError
from truthlens.security.sanitizer import sanitize_plain_text

DEFAULT_POLICIES: list[tuple[str, str, str, str, dict[str, Any]]] = [
    (
        "STRICT_SSRF_GUARD",
        "Strict SSRF Network Isolation",
        "Block private RFC1918, loopback, link-local, and cloud metadata IP targets.",
        "enforce",
        {"allow_private_network": False, "max_redirects": 3},
    ),
    (
        "AUTO_QUARANTINE_HIGH",
        "Auto-Flag High Suspicion Submissions",
        "Automatically queue articles scoring >= 60.0 into moderation review.",
        "enforce",
        {"score_threshold": 60.0},
    ),
    (
        "AUDIT_TRAIL_RETENTION",
        "Security Audit Log Retention",
        "Retain immutable audit events for compliance inspection.",
        "enforce",
        {"retention_days": 365},
    ),
    (
        "ACCOUNT_LOCKOUT_POLICY",
        "Failed Login Lockout Guard",
        "Lock user accounts after repeated failed login attempts.",
        "enforce",
        {"max_failed_attempts": 5},
    ),
]


class PolicyService:
    """Manages configurable enterprise governance policies."""

    def __init__(self, session: Session | None = None) -> None:
        self.repo = BaseRepository(SystemPolicy, session=session)
        self.audit = AuditService(session=session)

    def ensure_defaults(self) -> int:
        added = 0
        for code, name, desc, mode, cfg in DEFAULT_POLICIES:
            exists = self.repo.session.scalar(
                select(SystemPolicy).where(SystemPolicy.policy_code == code)
            )
            if exists is None:
                self.repo.add(
                    SystemPolicy(
                        policy_code=code,
                        name=name,
                        description=desc,
                        enforcement_mode=mode,
                        config_json=json.dumps(cfg),
                    ),
                    commit=False,
                )
                added += 1
        if added:
            self.repo.commit()
        return added

    def list_policies(self) -> list[SystemPolicy]:
        return self.repo.list_all(order_by=SystemPolicy.policy_code.asc())

    def update_policy(
        self,
        *,
        policy_code: str,
        enforcement_mode: str,
        config: dict[str, Any] | None = None,
        is_active: bool = True,
        actor: User | None = None,
    ) -> SystemPolicy:
        if enforcement_mode not in {"enforce", "audit", "disabled"}:
            raise ValidationError("enforcement_mode must be enforce, audit, or disabled.")
        policy = self.repo.session.scalar(
            select(SystemPolicy).where(SystemPolicy.policy_code == policy_code.strip())
        )
        if policy is None:
            raise NotFoundError(f"Policy '{policy_code}' not found.")
        policy.enforcement_mode = enforcement_mode
        policy.is_active = bool(is_active)
        if config is not None:
            policy.config_json = json.dumps(config, ensure_ascii=False)
        self.repo.commit()
        self.audit.log(
            action="policy.updated",
            resource_type="system_policy",
            resource_id=policy.policy_code,
            actor=actor,
            details={"enforcement_mode": enforcement_mode, "is_active": is_active},
        )
        return policy

    def create_policy(
        self,
        *,
        policy_code: str,
        name: str,
        description: str = "",
        enforcement_mode: str = "enforce",
        config: dict[str, Any] | None = None,
        actor: User | None = None,
    ) -> SystemPolicy:
        clean_code = policy_code.strip().upper().replace(" ", "_")
        if len(clean_code) < 3:
            raise ValidationError("policy_code must be at least 3 characters.")
        if enforcement_mode not in {"enforce", "audit", "disabled"}:
            raise ValidationError("Invalid enforcement_mode.")
        policy = SystemPolicy(
            policy_code=clean_code[:80],
            name=sanitize_plain_text(name, max_length=160) or clean_code,
            description=sanitize_plain_text(description, max_length=1000),
            enforcement_mode=enforcement_mode,
            config_json=json.dumps(config or {}),
        )
        self.repo.add(policy)
        self.audit.log(
            action="policy.created",
            resource_type="system_policy",
            resource_id=policy.policy_code,
            actor=actor,
        )
        return policy


class UserActivityReportService:
    """Produces user activity and admin audit analytics reports."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def get_user_activity_report(self) -> list[dict[str, Any]]:
        users = list(self.session.scalars(select(User).order_by(User.id.asc())).all())
        article_counts = dict(
            self.session.execute(
                select(NewsArticle.submitted_by_id, func.count(NewsArticle.id))
                .group_by(NewsArticle.submitted_by_id)
            ).all()
        )
        verification_counts = dict(
            self.session.execute(
                select(VerificationResult.verified_by_id, func.count(VerificationResult.id))
                .group_by(VerificationResult.verified_by_id)
            ).all()
        )
        audit_counts = dict(
            self.session.execute(
                select(AuditLog.actor_user_id, func.count(AuditLog.id))
                .group_by(AuditLog.actor_user_id)
            ).all()
        )
        return [
            {
                "user_id": u.id,
                "username": u.username,
                "role": u.role_name,
                "is_active": u.is_active_account,
                "articles_submitted": int(article_counts.get(u.id, 0)),
                "verifications_run": int(verification_counts.get(u.id, 0)),
                "audit_events": int(audit_counts.get(u.id, 0)),
                "failed_login_attempts": u.failed_login_attempts,
                "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
            }
            for u in users
        ]

    def get_audit_dashboard_summary(self) -> dict[str, Any]:
        logs = list(
            self.session.scalars(
                select(AuditLog).order_by(AuditLog.id.desc()).limit(1000)
            ).all()
        )
        action_counts = Counter(log.action for log in logs)
        actor_counts = Counter(log.actor_username for log in logs)
        failures = sum(1 for log in logs if log.status != "success")
        return {
            "total_sampled": len(logs),
            "failure_count": failures,
            "failure_rate_pct": round((failures / len(logs)) * 100.0, 2) if logs else 0.0,
            "top_actions": [
                {"action": act, "count": cnt} for act, cnt in action_counts.most_common(10)
            ],
            "top_actors": [
                {"actor": actor, "count": cnt} for actor, cnt in actor_counts.most_common(10)
            ],
        }

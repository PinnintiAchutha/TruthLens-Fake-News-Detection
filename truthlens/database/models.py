"""Normalized SQLAlchemy 2.0 ORM models for TruthLens (zero AI/ML)."""

from __future__ import annotations

from datetime import UTC, datetime

from flask_login import UserMixin
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from truthlens.database.extensions import Base


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class TimestampMixin:
    """Reusable created_at / updated_at columns."""

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )


role_permissions = Table(
    "role_permissions",
    Base.metadata,
    Column("role_id", ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True),
    Column("permission_id", ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True),
)


class Role(TimestampMixin, Base):
    """RBAC role entity (admin, moderator, analyst, viewer)."""

    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(50), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    is_system: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    permissions: Mapped[list[Permission]] = relationship(
        secondary=role_permissions, back_populates="roles", lazy="selectin"
    )
    users: Mapped[list[User]] = relationship(back_populates="role")


class Permission(TimestampMixin, Base):
    """Granular capability permission for RBAC."""

    __tablename__ = "permissions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)

    roles: Mapped[list[Role]] = relationship(
        secondary=role_permissions, back_populates="permissions"
    )


class User(UserMixin, TimestampMixin, Base):
    """Application user with role-based permissions and secure password hash."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(160), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active_account: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    role_id: Mapped[int] = mapped_column(
        ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    role: Mapped[Role] = relationship(back_populates="users", lazy="joined")
    articles: Mapped[list[NewsArticle]] = relationship(back_populates="submitted_by_user")
    notifications: Mapped[list[Notification]] = relationship(back_populates="user")

    @property
    def is_active(self) -> bool:
        return self.is_active_account

    @property
    def role_name(self) -> str:
        return self.role.name if self.role else "viewer"

    def has_permission(self, permission_code: str) -> bool:
        if not self.is_active_account or self.role is None:
            return False
        if self.role.name == "admin":
            return True
        return any(perm.code == permission_code for perm in self.role.permissions)


class NewsCategory(TimestampMixin, Base):
    """Categorization taxonomy for submitted news articles."""

    __tablename__ = "news_categories"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    slug: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    articles: Mapped[list[NewsArticle]] = relationship(back_populates="category")


class NewsSource(TimestampMixin, Base):
    """Registered news publisher metadata and deterministic reliability baseline."""

    __tablename__ = "news_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(140), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    country: Mapped[str] = mapped_column(String(64), default="Global", nullable=False)
    editorial_tier: Mapped[str] = mapped_column(String(40), default="unverified", nullable=False)
    reliability_score: Mapped[float] = mapped_column(Float, default=50.0, nullable=False)
    has_editorial_policy: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_contact_info: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)

    __table_args__ = (
        CheckConstraint(
            "reliability_score >= 0.0 AND reliability_score <= 100.0",
            name="ck_news_sources_reliability_range",
        ),
    )


class TrustedDomain(TimestampMixin, Base):
    """Whitelist registry of verified/trusted news and institutional domains."""

    __tablename__ = "trusted_domains"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    organization_name: Mapped[str] = mapped_column(String(160), nullable=False)
    trust_weight: Mapped[float] = mapped_column(Float, default=25.0, nullable=False)
    category: Mapped[str] = mapped_column(String(80), default="Mainstream News", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    added_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class BlockedDomain(TimestampMixin, Base):
    """Blacklist registry of known hoax, satire-spoof, or malicious domains."""

    __tablename__ = "blocked_domains"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="high", nullable=False)
    penalty_weight: Mapped[float] = mapped_column(Float, default=40.0, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    added_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class SuspiciousKeyword(TimestampMixin, Base):
    """Configurable keyword/phrase dictionary for rule-based detection."""

    __tablename__ = "suspicious_keywords"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    phrase: Mapped[str] = mapped_column(String(160), unique=True, nullable=False, index=True)
    category: Mapped[str] = mapped_column(
        String(64), default="clickbait", nullable=False, index=True
    )
    weight: Mapped[float] = mapped_column(Float, default=8.0, nullable=False)
    is_regex: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)


class NewsArticle(TimestampMixin, Base):
    """Submitted news article (via raw text or SSRF-safe URL extraction)."""

    __tablename__ = "news_articles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(400), nullable=False, index=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    source_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    canonical_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    source_domain: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    author: Mapped[str | None] = mapped_column(String(160), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    submission_type: Mapped[str] = mapped_column(String(24), default="text", nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    word_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    moderation_status: Mapped[str] = mapped_column(
        String(32), default="pending_review", nullable=False, index=True
    )
    moderation_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)

    category_id: Mapped[int | None] = mapped_column(
        ForeignKey("news_categories.id", ondelete="SET NULL"), nullable=True, index=True
    )
    submitted_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )

    category: Mapped[NewsCategory | None] = relationship(back_populates="articles", lazy="joined")
    submitted_by_user: Mapped[User | None] = relationship(back_populates="articles")
    verification_results: Mapped[list[VerificationResult]] = relationship(
        back_populates="article", cascade="all, delete-orphan"
    )
    feedback_items: Mapped[list[UserFeedback]] = relationship(
        back_populates="article", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_news_articles_domain_status", "source_domain", "moderation_status"),
    )


class VerificationRule(TimestampMixin, Base):
    """Configurable verification rule parameters stored in the database."""

    __tablename__ = "verification_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule_code: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    weight: Mapped[float] = mapped_column(Float, default=10.0, nullable=False)
    max_impact: Mapped[float] = mapped_column(Float, default=25.0, nullable=False)
    threshold_value: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    config_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)


class VerificationResult(TimestampMixin, Base):
    """Outcome of executing the deterministic verification engine on an article."""

    __tablename__ = "verification_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    article_id: Mapped[int] = mapped_column(
        ForeignKey("news_articles.id", ondelete="CASCADE"), nullable=False, index=True
    )
    verified_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    suspicion_score: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    assessment: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    confidence_note: Mapped[str] = mapped_column(String(255), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    indicators_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    rule_details_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    source_reliability_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    engine_version: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    execution_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    article: Mapped[NewsArticle] = relationship(back_populates="verification_results")
    history_entries: Mapped[list[VerificationHistory]] = relationship(
        back_populates="verification_result", cascade="all, delete-orphan"
    )
    reports: Mapped[list[Report]] = relationship(back_populates="verification_result")

    __table_args__ = (
        CheckConstraint(
            "suspicion_score >= 0.0 AND suspicion_score <= 100.0",
            name="ck_verification_score_range",
        ),
        Index("ix_verif_results_assessment_created", "assessment", "created_at"),
        Index("ix_verif_results_article_created", "article_id", "created_at"),
    )


class VerificationHistory(TimestampMixin, Base):
    """Immutable audit trail of verification runs over time."""

    __tablename__ = "verification_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    article_id: Mapped[int] = mapped_column(
        ForeignKey("news_articles.id", ondelete="CASCADE"), nullable=False, index=True
    )
    verification_result_id: Mapped[int] = mapped_column(
        ForeignKey("verification_results.id", ondelete="CASCADE"), nullable=False, index=True
    )
    performed_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    previous_assessment: Mapped[str | None] = mapped_column(String(48), nullable=True)
    new_assessment: Mapped[str] = mapped_column(String(48), nullable=False)
    suspicion_score: Mapped[float] = mapped_column(Float, nullable=False)
    trigger_reason: Mapped[str] = mapped_column(
        String(120), default="manual_submission", nullable=False
    )

    verification_result: Mapped[VerificationResult] = relationship(back_populates="history_entries")


class DuplicateRecord(TimestampMixin, Base):
    """Tracks exact hash matches and Jaccard n-gram content similarity pairs."""

    __tablename__ = "duplicate_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    article_id: Mapped[int] = mapped_column(
        ForeignKey("news_articles.id", ondelete="CASCADE"), nullable=False, index=True
    )
    matched_article_id: Mapped[int] = mapped_column(
        ForeignKey("news_articles.id", ondelete="CASCADE"), nullable=False, index=True
    )
    match_type: Mapped[str] = mapped_column(String(32), nullable=False)
    similarity_score: Mapped[float] = mapped_column(Float, nullable=False)

    __table_args__ = (
        UniqueConstraint("article_id", "matched_article_id", name="uq_duplicate_pair"),
        CheckConstraint(
            "similarity_score >= 0.0 AND similarity_score <= 1.0",
            name="ck_duplicate_similarity_range",
        ),
    )


class UserFeedback(TimestampMixin, Base):
    """User feedback or flag submitted against a verified article."""

    __tablename__ = "user_feedback"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    article_id: Mapped[int] = mapped_column(
        ForeignKey("news_articles.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    feedback_type: Mapped[str] = mapped_column(String(40), default="accuracy_note", nullable=False)
    rating: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    comment: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False, index=True)
    reviewed_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    article: Mapped[NewsArticle] = relationship(back_populates="feedback_items")

    __table_args__ = (
        CheckConstraint("rating >= 1 AND rating <= 5", name="ck_feedback_rating_range"),
    )


class Notification(TimestampMixin, Base):
    """In-app notification center entries for users and moderators."""

    __tablename__ = "notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    level: Mapped[str] = mapped_column(String(24), default="info", nullable=False)
    link_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)

    user: Mapped[User] = relationship(back_populates="notifications")


class AuditLog(TimestampMixin, Base):
    """Security and operational audit log."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_username: Mapped[str] = mapped_column(String(64), default="system", nullable=False)
    action: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    resource_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="success", nullable=False)


class Report(TimestampMixin, Base):
    """Generated verification reports (PDF via ReportLab or CSV)."""

    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    report_format: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    verification_result_id: Mapped[int | None] = mapped_column(
        ForeignKey("verification_results.id", ondelete="SET NULL"), nullable=True, index=True
    )
    generated_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    verification_result: Mapped[VerificationResult | None] = relationship(back_populates="reports")


class SystemSetting(TimestampMixin, Base):
    """Key-value dynamic runtime configuration stored in DB."""

    __tablename__ = "system_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    setting_key: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    setting_value: Mapped[str] = mapped_column(Text, nullable=False)
    value_type: Mapped[str] = mapped_column(String(24), default="string", nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    is_editable: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class BackupRecord(TimestampMixin, Base):
    """Database backup metadata and integrity checksums."""

    __tablename__ = "backups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    filename: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    backup_type: Mapped[str] = mapped_column(String(32), default="json_snapshot", nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    checksum_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    notes: Mapped[str] = mapped_column(String(255), default="", nullable=False)


class ErrorLog(TimestampMixin, Base):
    """Captured unhandled/domain exceptions for admin error tracking."""

    __tablename__ = "error_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    error_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    method: Mapped[str | None] = mapped_column(String(16), nullable=True)
    traceback_text: Mapped[str] = mapped_column(Text, default="", nullable=False)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    resolved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)


class RequestMetric(TimestampMixin, Base):
    """Lightweight HTTP request latency metrics for performance monitoring."""

    __tablename__ = "request_metrics"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    endpoint: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False)

    __table_args__ = (
        Index("ix_request_metrics_endpoint_created", "endpoint", "created_at"),
    )


class SourceChangeHistory(TimestampMixin, Base):
    """Immutable change log for publisher sources and domain registries."""

    __tablename__ = "source_change_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    entity_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    field_changed: Mapped[str] = mapped_column(String(80), nullable=False)
    old_value: Mapped[str] = mapped_column(Text, default="", nullable=False)
    new_value: Mapped[str] = mapped_column(Text, default="", nullable=False)
    reason: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    changed_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class DomainReputationEvent(TimestampMixin, Base):
    """Historical reputation score adjustments and verification signals per domain."""

    __tablename__ = "domain_reputation_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    previous_score: Mapped[float] = mapped_column(Float, nullable=False)
    new_score: Mapped[float] = mapped_column(Float, nullable=False)
    delta: Mapped[float] = mapped_column(Float, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    actor_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class Organization(TimestampMixin, Base):
    """Enterprise tenant organization grouping users and workspace policies."""

    __tablename__ = "organizations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(140), unique=True, nullable=False, index=True)
    slug: Mapped[str] = mapped_column(String(140), unique=True, nullable=False, index=True)
    plan_tier: Mapped[str] = mapped_column(String(40), default="enterprise", nullable=False)
    max_members: Mapped[int] = mapped_column(Integer, default=50, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)

    members: Mapped[list[OrganizationMember]] = relationship(
        back_populates="organization", cascade="all, delete-orphan"
    )


class OrganizationMember(TimestampMixin, Base):
    """Membership binding users to organizations with organization-scoped roles."""

    __tablename__ = "organization_members"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    org_role: Mapped[str] = mapped_column(String(32), default="member", nullable=False)

    organization: Mapped[Organization] = relationship(back_populates="members")

    __table_args__ = (
        UniqueConstraint("organization_id", "user_id", name="uq_org_member"),
    )


class SystemPolicy(TimestampMixin, Base):
    """Configurable enterprise governance & security policies."""

    __tablename__ = "system_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    policy_code: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    enforcement_mode: Mapped[str] = mapped_column(String(24), default="enforce", nullable=False)
    config_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class RuleVersion(TimestampMixin, Base):
    """Versioned configuration snapshot for a VerificationRule."""

    __tablename__ = "rule_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule_id: Mapped[int] = mapped_column(
        ForeignKey("verification_rules.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    weight: Mapped[float] = mapped_column(Float, nullable=False)
    max_impact: Mapped[float] = mapped_column(Float, nullable=False)
    threshold_value: Mapped[float] = mapped_column(Float, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    config_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    change_note: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    __table_args__ = (
        UniqueConstraint("rule_id", "version_number", name="uq_rule_version_num"),
    )


class RuleDependency(TimestampMixin, Base):
    """Directed dependency edge between two verification rules."""

    __tablename__ = "rule_dependencies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule_code: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    depends_on_code: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    condition_mode: Mapped[str] = mapped_column(String(32), default="always", nullable=False)

    __table_args__ = (
        UniqueConstraint("rule_code", "depends_on_code", name="uq_rule_dependency_edge"),
    )


class RuleExecutionLog(TimestampMixin, Base):
    """Per-rule execution telemetry recorded during article verifications."""

    __tablename__ = "rule_execution_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    verification_result_id: Mapped[int] = mapped_column(
        ForeignKey("verification_results.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_code: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    triggered: Mapped[bool] = mapped_column(Boolean, nullable=False, index=True)
    score_delta: Mapped[float] = mapped_column(Float, nullable=False)
    notes: Mapped[str] = mapped_column(String(255), default="", nullable=False)


class ArticleVersion(TimestampMixin, Base):
    """Tracks revisions and content/headline edits of a NewsArticle over time."""

    __tablename__ = "article_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    article_id: Mapped[int] = mapped_column(
        ForeignKey("news_articles.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    title: Mapped[str] = mapped_column(String(400), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    title_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    word_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    change_summary: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    edited_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    __table_args__ = (
        UniqueConstraint("article_id", "version_number", name="uq_article_version_num"),
    )


class Team(TimestampMixin, Base):
    """Sub-organization functional team (e.g. Fact-Check Desk, Source Audit)."""

    __tablename__ = "teams"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    lead_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    members: Mapped[list[TeamMember]] = relationship(
        back_populates="team", cascade="all, delete-orphan"
    )

    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_org_team_name"),
    )


class TeamMember(TimestampMixin, Base):
    """Assigns users to functional teams with team-level roles."""

    __tablename__ = "team_members"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    team_id: Mapped[int] = mapped_column(
        ForeignKey("teams.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    team_role: Mapped[str] = mapped_column(String(32), default="member", nullable=False)

    team: Mapped[Team] = relationship(back_populates="members")

    __table_args__ = (
        UniqueConstraint("team_id", "user_id", name="uq_team_member"),
    )


class ScheduledReport(TimestampMixin, Base):
    """Local recurring report generation schedule."""

    __tablename__ = "scheduled_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    report_type: Mapped[str] = mapped_column(String(48), nullable=False)
    report_format: Mapped[str] = mapped_column(String(16), default="csv", nullable=False)
    interval_minutes: Mapped[int] = mapped_column(Integer, default=1440, nullable=False)
    filters_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class VerificationPolicy(TimestampMixin, Base):
    """Configurable verification policy profile (thresholds, pipeline, disabled rules)."""

    __tablename__ = "verification_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    slug: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    pipeline_name: Mapped[str] = mapped_column(String(48), default="default", nullable=False)
    low_max: Mapped[float] = mapped_column(Float, default=29.99, nullable=False)
    medium_max: Mapped[float] = mapped_column(Float, default=59.99, nullable=False)
    min_words: Mapped[int] = mapped_column(Integer, default=25, nullable=False)
    auto_flag_threshold: Mapped[float] = mapped_column(Float, default=60.0, nullable=False)
    disabled_rules_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)


class NewsEvent(TimestampMixin, Base):
    """Groups related news articles and duplicates under a tracked real-world event."""

    __tablename__ = "news_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(200), unique=True, nullable=False, index=True)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    event_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False, index=True)
    created_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    article_links: Mapped[list[NewsEventArticle]] = relationship(
        back_populates="event", cascade="all, delete-orphan"
    )


class NewsEventArticle(TimestampMixin, Base):
    """Associates a NewsArticle with a tracked NewsEvent."""

    __tablename__ = "news_event_articles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[int] = mapped_column(
        ForeignKey("news_events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    article_id: Mapped[int] = mapped_column(
        ForeignKey("news_articles.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role_in_event: Mapped[str] = mapped_column(String(32), default="corroborating", nullable=False)

    event: Mapped[NewsEvent] = relationship(back_populates="article_links")

    __table_args__ = (
        UniqueConstraint("event_id", "article_id", name="uq_news_event_article"),
    )


class ArticleEvidence(TimestampMixin, Base):
    """Structured primary-source citations and corroborating/contradicting evidence."""

    __tablename__ = "article_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    article_id: Mapped[int] = mapped_column(
        ForeignKey("news_articles.id", ondelete="CASCADE"), nullable=False, index=True
    )
    reference_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    source_domain: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    citation_title: Mapped[str] = mapped_column(String(240), nullable=False)
    evidence_type: Mapped[str] = mapped_column(
        String(48), default="primary_document", nullable=False
    )
    stance: Mapped[str] = mapped_column(String(24), default="supporting", nullable=False)
    verification_status: Mapped[str] = mapped_column(String(24), default="pending", nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    added_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class OrganizationPolicy(TimestampMixin, Base):
    """Per-organization verification, export, and domain governance policy."""

    __tablename__ = "organization_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    default_verification_policy_slug: Mapped[str] = mapped_column(
        String(120), default="balanced-editorial", nullable=False
    )
    require_url_verification: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    allow_external_exports: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    audit_retention_days: Mapped[int] = mapped_column(Integer, default=365, nullable=False)
    allowed_domains_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class ReportTemplate(TimestampMixin, Base):
    """Reusable custom report template storing selected columns and filters."""

    __tablename__ = "report_templates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(140), unique=True, nullable=False, index=True)
    slug: Mapped[str] = mapped_column(String(140), unique=True, nullable=False, index=True)
    report_format: Mapped[str] = mapped_column(String(16), default="csv", nullable=False)
    columns_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    filters_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class DashboardPreference(TimestampMixin, Base):
    """Per-user customizable dashboard widget layout and display preferences."""

    __tablename__ = "dashboard_preferences"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    default_window_days: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    visible_widgets_json: Mapped[str] = mapped_column(
        Text,
        default='["kpis","trend_chart","assessment_chart","recent_verifications"]',
        nullable=False,
    )
    chart_type: Mapped[str] = mapped_column(String(24), default="line", nullable=False)
    items_per_page: Mapped[int] = mapped_column(Integer, default=15, nullable=False)
    compact_mode: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class FactCheckReference(TimestampMixin, Base):
    """Cross-referenced external fact-check claim entry for deterministic matching."""

    __tablename__ = "fact_check_references"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    claim_text: Mapped[str] = mapped_column(Text, nullable=False)
    claim_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    normalized_verdict: Mapped[str] = mapped_column(
        String(32), default="unproven", nullable=False, index=True
    )
    raw_rating: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    publisher_name: Mapped[str] = mapped_column(String(140), nullable=False, index=True)
    publisher_domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    reference_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    language: Mapped[str] = mapped_column(String(16), default="en", nullable=False)
    severity_weight: Mapped[float] = mapped_column(Float, default=20.0, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    added_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

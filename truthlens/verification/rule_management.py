"""Phase 20 Advanced Rule Management: versioning, dependencies, execution logs, and sandbox."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    BlockedDomain,
    NewsArticle,
    RuleDependency,
    RuleExecutionLog,
    RuleVersion,
    SuspiciousKeyword,
    TrustedDomain,
    User,
    VerificationRule,
)
from truthlens.database.repository import BaseRepository, PageResult
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import ConflictError, NotFoundError, ValidationError
from truthlens.security.hashing import sha256_hexdigest
from truthlens.security.sanitizer import sanitize_plain_text
from truthlens.security.url_guard import validate_url_structure
from truthlens.verification.pipeline import PipelineStage, VerificationPipeline
from truthlens.verification.rules import ALL_VERIFICATION_RULES, RuleEvaluation, VerificationContext


class RuleManagementService:
    """Manages rule versions, dependency DAGs, execution logs, and dry-run testing."""

    def __init__(self, session: Session | None = None) -> None:
        self.rule_repo = BaseRepository(VerificationRule, session=session)
        self.version_repo = BaseRepository(RuleVersion, session=session)
        self.dep_repo = BaseRepository(RuleDependency, session=session)
        self.exec_repo = BaseRepository(RuleExecutionLog, session=session)
        self.audit = AuditService(session=session)

    # --- Versioning & Rollback ---
    def update_rule_versioned(
        self,
        *,
        rule_id: int,
        weight: float,
        max_impact: float,
        threshold_value: float,
        is_enabled: bool,
        change_note: str = "",
        actor: User | None = None,
    ) -> tuple[VerificationRule, RuleVersion]:
        rule = self.rule_repo.get(rule_id)
        if rule is None:
            raise NotFoundError(f"VerificationRule #{rule_id} not found.")
        if weight < 0 or max_impact < 0:
            raise ValidationError("Rule weight and max_impact must be non-negative.")

        session = self.rule_repo.session
        max_ver = session.scalar(
            select(func.max(RuleVersion.version_number)).where(RuleVersion.rule_id == rule.id)
        )
        next_ver = int(max_ver or 0) + 1

        # Snapshot baseline v1 before first mutation if no versions exist yet
        if max_ver is None:
            baseline = RuleVersion(
                rule_id=rule.id,
                version_number=1,
                weight=rule.weight,
                max_impact=rule.max_impact,
                threshold_value=rule.threshold_value,
                is_enabled=rule.is_enabled,
                config_json=rule.config_json,
                change_note="Baseline seeded configuration",
                created_by_id=actor.id if actor else None,
            )
            session.add(baseline)
            next_ver = 2

        rule.weight = float(weight)
        rule.max_impact = float(max_impact)
        rule.threshold_value = float(threshold_value)
        rule.is_enabled = bool(is_enabled)

        new_ver = RuleVersion(
            rule_id=rule.id,
            version_number=next_ver,
            weight=rule.weight,
            max_impact=rule.max_impact,
            threshold_value=rule.threshold_value,
            is_enabled=rule.is_enabled,
            config_json=rule.config_json,
            change_note=sanitize_plain_text(change_note, max_length=255) or "Updated parameters",
            created_by_id=actor.id if actor else None,
        )
        session.add(new_ver)
        session.commit()
        self.audit.log(
            action="rule.version_created",
            resource_type="verification_rule",
            resource_id=rule.rule_code,
            actor=actor,
            details={"version": next_ver, "weight": weight, "is_enabled": is_enabled},
        )
        return rule, new_ver

    def list_versions(self, rule_id: int) -> list[RuleVersion]:
        stmt = (
            select(RuleVersion)
            .where(RuleVersion.rule_id == rule_id)
            .order_by(RuleVersion.version_number.desc())
        )
        return list(self.version_repo.session.scalars(stmt).all())

    def rollback_to_version(
        self, *, rule_id: int, version_number: int, actor: User | None = None
    ) -> tuple[VerificationRule, RuleVersion]:
        target = self.version_repo.session.scalar(
            select(RuleVersion).where(
                RuleVersion.rule_id == rule_id,
                RuleVersion.version_number == version_number,
            )
        )
        if target is None:
            raise NotFoundError(f"RuleVersion v{version_number} for Rule #{rule_id} not found.")
        return self.update_rule_versioned(
            rule_id=rule_id,
            weight=target.weight,
            max_impact=target.max_impact,
            threshold_value=target.threshold_value,
            is_enabled=target.is_enabled,
            change_note=f"Rollback to v{version_number}",
            actor=actor,
        )

    # --- Dependencies ---
    def list_dependencies(self) -> list[RuleDependency]:
        return self.dep_repo.list_all(order_by=RuleDependency.rule_code.asc())

    def add_dependency(
        self,
        *,
        rule_code: str,
        depends_on_code: str,
        condition_mode: str = "always",
        actor: User | None = None,
    ) -> RuleDependency:
        valid_codes = {r.rule_code for r in ALL_VERIFICATION_RULES}
        if rule_code not in valid_codes or depends_on_code not in valid_codes:
            raise ValidationError("Both rule_code and depends_on_code must be registered rules.")
        if rule_code == depends_on_code:
            raise ValidationError("A rule cannot depend on itself.")
        if condition_mode not in {"always", "skip_if_triggered", "require_triggered"}:
            raise ValidationError("Invalid dependency condition_mode.")

        existing = self.dep_repo.session.scalar(
            select(RuleDependency).where(
                RuleDependency.rule_code == rule_code,
                RuleDependency.depends_on_code == depends_on_code,
            )
        )
        if existing is not None:
            raise ConflictError(f"Dependency '{rule_code} -> {depends_on_code}' already exists.")

        # Validate cycle freedom using VerificationPipeline topological resolver
        proposed_edges = self.list_dependencies()
        self._build_pipeline_from_edges(
            name="validation",
            edges=proposed_edges
            + [
                RuleDependency(
                    rule_code=rule_code,
                    depends_on_code=depends_on_code,
                    condition_mode=condition_mode,
                )
            ],
        )

        dep = RuleDependency(
            rule_code=rule_code,
            depends_on_code=depends_on_code,
            condition_mode=condition_mode,
        )
        self.dep_repo.add(dep)
        self.audit.log(
            action="rule.dependency_added",
            resource_type="rule_dependency",
            resource_id=dep.id,
            actor=actor,
            details={"rule_code": rule_code, "depends_on": depends_on_code},
        )
        return dep

    def delete_dependency(self, dep_id: int, *, actor: User | None = None) -> None:
        dep = self.dep_repo.get(dep_id)
        if dep is None:
            raise NotFoundError(f"RuleDependency #{dep_id} not found.")
        self.dep_repo.delete(dep)
        self.audit.log(
            action="rule.dependency_deleted",
            resource_type="rule_dependency",
            resource_id=dep_id,
            actor=actor,
        )

    def _build_pipeline_from_edges(
        self, *, name: str, edges: list[RuleDependency]
    ) -> VerificationPipeline:
        deps_by_rule: dict[str, list[str]] = {r.rule_code: [] for r in ALL_VERIFICATION_RULES}
        modes_by_rule: dict[str, set[str]] = {r.rule_code: set() for r in ALL_VERIFICATION_RULES}
        for edge in edges:
            deps_by_rule.setdefault(edge.rule_code, []).append(edge.depends_on_code)
            modes_by_rule.setdefault(edge.rule_code, set()).add(edge.condition_mode)

        stages = [
            PipelineStage(
                rule_code=r.rule_code,
                priority=(idx + 1) * 10,
                depends_on=tuple(deps_by_rule.get(r.rule_code, ())),
                skip_if_dependency_triggered="skip_if_triggered"
                in modes_by_rule.get(r.rule_code, set()),
                require_dependency_triggered="require_triggered"
                in modes_by_rule.get(r.rule_code, set()),
            )
            for idx, r in enumerate(ALL_VERIFICATION_RULES)
        ]
        return VerificationPipeline(name=name, stages=stages)

    def build_db_pipeline(self, name: str = "configured") -> VerificationPipeline:
        return self._build_pipeline_from_edges(name=name, edges=self.list_dependencies())

    # --- Execution History ---
    def record_execution_logs(
        self, *, verification_result_id: int, rule_details: list[dict[str, Any]]
    ) -> None:
        session = self.exec_repo.session
        for rd in rule_details:
            session.add(
                RuleExecutionLog(
                    verification_result_id=verification_result_id,
                    rule_code=str(rd.get("rule_code", ""))[:80],
                    triggered=bool(rd.get("triggered", False)),
                    score_delta=float(rd.get("score_delta", 0.0)),
                    notes=str(rd.get("explanation", ""))[:255],
                )
            )

    def list_execution_history(
        self, *, rule_code: str | None = None, page: int = 1, per_page: int = 25
    ) -> PageResult[RuleExecutionLog]:
        stmt = select(RuleExecutionLog).order_by(RuleExecutionLog.id.desc())
        if rule_code:
            stmt = stmt.where(RuleExecutionLog.rule_code == rule_code.strip())
        return self.exec_repo.paginate(stmt, page=page, per_page=per_page)

    # --- Sandbox Testing Framework ---
    def run_rule_sandbox(
        self,
        *,
        rule_code: str,
        title: str,
        content: str,
        source_url: str | None = None,
        author: str | None = None,
    ) -> RuleEvaluation:
        """Dry-run a single verification rule against synthetic inputs without DB writes."""
        registry = {r.rule_code: r for r in ALL_VERIFICATION_RULES}
        rule = registry.get(rule_code)
        if rule is None:
            raise NotFoundError(f"Rule '{rule_code}' not registered.")

        domain = None
        normalized_url = None
        if source_url and source_url.strip():
            validated = validate_url_structure(source_url.strip())
            domain = validated.domain
            normalized_url = validated.normalized_url

        synthetic_article = NewsArticle(
            id=-1,
            title=title,
            content=content,
            source_url=normalized_url,
            source_domain=domain,
            author=author,
            published_at=datetime.now(UTC),
            content_hash=sha256_hexdigest(content),
            title_hash=sha256_hexdigest(title),
            word_count=len(content.split()),
        )

        session = self.rule_repo.session
        trusted = (
            session.scalar(
                select(TrustedDomain).where(
                    TrustedDomain.domain == domain, TrustedDomain.is_active.is_(True)
                )
            )
            if domain
            else None
        )
        blocked = (
            session.scalar(
                select(BlockedDomain).where(
                    BlockedDomain.domain == domain, BlockedDomain.is_active.is_(True)
                )
            )
            if domain
            else None
        )
        keywords = list(
            session.scalars(
                select(SuspiciousKeyword).where(SuspiciousKeyword.is_active.is_(True))
            ).all()
        )
        rule_configs = {
            r.rule_code: r for r in session.scalars(select(VerificationRule)).all()
        }
        ctx = VerificationContext(
            article=synthetic_article,
            trusted_domain=trusted,
            blocked_domain=blocked,
            news_source=None,
            active_keywords=keywords,
            prior_articles=[],
            rule_configs=rule_configs,
        )
        ev = rule.evaluate(ctx)
        if ev is None:
            return RuleEvaluation(
                rule_code=rule_code,
                rule_name=rule_code,
                category="disabled",
                triggered=False,
                score_delta=0.0,
                explanation="Rule is currently disabled in configuration.",
            )
        return ev

    def run_builtin_rule_suite(self) -> list[dict[str, Any]]:
        """Execute deterministic built-in verification test fixtures for admin diagnostics."""
        cases = [
            {
                "name": "Trusted Reuters Headline Match",
                "rule_code": "DOMAIN_WHITELIST",
                "title": "Reuters Budget Analysis",
                "content": "Reuters budget analysis covering audited fiscal figures.",
                "source_url": "https://www.reuters.com/world/budget",
                "expect_triggered": True,
                "expect_positive": False,
            },
            {
                "name": "Blocked Clickbait Domain",
                "rule_code": "DOMAIN_BLACKLIST",
                "title": "Viral Hoax",
                "content": "Unverified viral claim circulating online.",
                "source_url": "http://clickbait-alerts.example/post",
                "expect_triggered": True,
                "expect_positive": True,
            },
            {
                "name": "Excessive Shouting Caps & Punctuation",
                "rule_code": "EXCESSIVE_PUNCTUATION",
                "title": "SHOCKING ALERT!!",
                "content": "READ THIS RIGHT NOW!!! BREAKING SECRET EXPOSED!! URGENT ALERT!!",
                "source_url": None,
                "expect_triggered": True,
                "expect_positive": True,
            },
            {
                "name": "Headline Mismatch Detection",
                "rule_code": "HEADLINE_CONSISTENCY",
                "title": "Astronomers Discover Ocean Exoplanet Orbiting Vega",
                "content": "Municipal transit workers repaved downtown bus lanes on Tuesday.",
                "source_url": None,
                "expect_triggered": True,
                "expect_positive": True,
            },
        ]

        results: list[dict[str, Any]] = []
        for case in cases:
            ev = self.run_rule_sandbox(
                rule_code=str(case["rule_code"]),
                title=str(case["title"]),
                content=str(case["content"]),
                source_url=case["source_url"],  # type: ignore[arg-type]
            )
            passed = (
                ev.triggered == case["expect_triggered"]
                and ((ev.score_delta > 0) == case["expect_positive"])
            )
            results.append(
                {
                    "case": case["name"],
                    "rule_code": case["rule_code"],
                    "passed": passed,
                    "score_delta": ev.score_delta,
                    "explanation": ev.explanation,
                }
            )
        return results

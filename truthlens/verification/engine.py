"""Rule-based verification engine and persistence service (zero AI/ML)."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from truthlens.database.models import (
    DuplicateRecord,
    NewsArticle,
    Notification,
    Role,
    RuleExecutionLog,
    SuspiciousKeyword,
    SystemSetting,
    User,
    VerificationHistory,
    VerificationResult,
    VerificationRule,
)
from truthlens.database.repository import BaseRepository, PageResult
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import NotFoundError, ValidationError
from truthlens.sources.service import SourceRegistryService
from truthlens.verification.historical import ExplanationBuilder
from truthlens.verification.pipeline import get_preset_pipeline
from truthlens.verification.rules import (
    ALL_VERIFICATION_RULES,
    BaseVerificationRule,
    RuleEvaluation,
    VerificationContext,
)

EPISTEMIC_DISCLAIMER = (
    "TruthLens uses deterministic rule-based heuristics, keyword dictionaries, and source "
    "registries (zero AI/ML). A suspicion score highlights structural and linguistic risk "
    "indicators only and NEVER proves an article is factually true or false."
)

ASSESSMENT_LOW = "Low suspicion"
ASSESSMENT_MEDIUM = "Medium suspicion"
ASSESSMENT_HIGH = "High suspicion"
ASSESSMENT_INSUFFICIENT = "Insufficient evidence"


@dataclass(slots=True)
class EngineOutput:
    """Complete deterministic output returned by RuleVerificationEngine.evaluate()."""

    suspicion_score: float
    assessment: str
    confidence_note: str
    explanation: str
    indicators: list[str]
    rule_details: list[dict[str, Any]]
    source_reliability: dict[str, Any]
    duplicate_matches: list[dict[str, Any]]
    execution_ms: float


class RuleVerificationEngine:
    """Deterministic weighted rule engine (no ML/AI/LLM)."""

    ENGINE_VERSION = "1.0.0"

    def __init__(
        self,
        rules: tuple[BaseVerificationRule, ...] = ALL_VERIFICATION_RULES,
        *,
        baseline_score: float = 20.0,
        low_max: float = 29.99,
        medium_max: float = 59.99,
        min_words_full_check: int = 25,
    ) -> None:
        self.rules = rules
        self.baseline_score = baseline_score
        self.low_max = low_max
        self.medium_max = medium_max
        self.min_words_full_check = min_words_full_check

    def evaluate(
        self, ctx: VerificationContext, *, pipeline_name: str | None = None
    ) -> EngineOutput:
        started = time.perf_counter()
        evaluations: list[RuleEvaluation] = []
        raw_score = self.baseline_score

        if pipeline_name:
            pipeline = get_preset_pipeline(pipeline_name)
            pipeline_report = pipeline.run(ctx)
            evaluations = pipeline_report.evaluations
            raw_score += pipeline_report.total_delta
        else:
            for rule in self.rules:
                result = rule.evaluate(ctx)
                if result is None:
                    continue
                evaluations.append(result)
                raw_score += result.score_delta

        clamped_score = round(max(0.0, min(100.0, raw_score)), 2)

        indicators: list[str] = []
        duplicate_matches: list[dict[str, Any]] = []
        for ev in evaluations:
            indicators.extend(ev.indicators)
            if ev.rule_code == "DUPLICATE_JACCARD" and ev.triggered:
                duplicate_matches.extend(ev.evidence.get("matches", []))

        has_strong_signal = any(
            ev.triggered
            and ev.rule_code in {"DOMAIN_BLACKLIST", "SUSPICIOUS_KEYWORDS", "DUPLICATE_JACCARD"}
            for ev in evaluations
        )

        if ctx.article.word_count < self.min_words_full_check and not has_strong_signal:
            assessment = ASSESSMENT_INSUFFICIENT
        elif clamped_score <= self.low_max:
            assessment = ASSESSMENT_LOW
        elif clamped_score <= self.medium_max:
            assessment = ASSESSMENT_MEDIUM
        else:
            assessment = ASSESSMENT_HIGH

        source_reliability = {
            "domain": ctx.article.source_domain,
            "is_trusted_whitelisted": ctx.trusted_domain is not None,
            "is_blocked_blacklisted": ctx.blocked_domain is not None,
            "trusted_organization": (
                ctx.trusted_domain.organization_name if ctx.trusted_domain else None
            ),
            "blocked_reason": ctx.blocked_domain.reason if ctx.blocked_domain else None,
            "registered_source_name": ctx.news_source.name if ctx.news_source else None,
            "registered_reliability_score": (
                ctx.news_source.reliability_score if ctx.news_source else None
            ),
        }

        structured = ExplanationBuilder.build(
            assessment=assessment,
            score=clamped_score,
            evaluations=evaluations,
            word_count=ctx.article.word_count,
            disclaimer=EPISTEMIC_DISCLAIMER,
        )
        explanation = structured.narrative
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)

        return EngineOutput(
            suspicion_score=clamped_score,
            assessment=assessment,
            confidence_note=EPISTEMIC_DISCLAIMER,
            explanation=explanation,
            indicators=indicators,
            rule_details=[ev.to_dict() for ev in evaluations],
            source_reliability=source_reliability,
            duplicate_matches=duplicate_matches,
            execution_ms=elapsed_ms,
        )


class VerificationService:
    """Orchestrates article verification, persistence, history, and rule configuration."""

    def __init__(self, session: Session | None = None) -> None:
        self.result_repo = BaseRepository(VerificationResult, session=session)
        self.history_repo = BaseRepository(VerificationHistory, session=session)
        self.rule_repo = BaseRepository(VerificationRule, session=session)
        self.duplicate_repo = BaseRepository(DuplicateRecord, session=session)
        self.source_service = SourceRegistryService(session=session)
        self.audit = AuditService(session=session)

    def _get_float_setting(self, key: str, default: float) -> float:
        row = self.result_repo.session.scalar(
            select(SystemSetting).where(SystemSetting.setting_key == key)
        )
        if row is None:
            return default
        try:
            return float(row.setting_value)
        except ValueError:
            return default

    def _get_int_setting(self, key: str, default: int) -> int:
        row = self.result_repo.session.scalar(
            select(SystemSetting).where(SystemSetting.setting_key == key)
        )
        if row is None:
            return default
        try:
            return int(row.setting_value)
        except ValueError:
            return default

    def verify_article(
        self,
        article: NewsArticle,
        *,
        actor: User | None = None,
        trigger_reason: str = "manual_submission",
        ip_address: str | None = None,
        pipeline_name: str | None = None,
    ) -> VerificationResult:
        """Execute rule-based verification on an article and persist result + history."""
        session = self.result_repo.session
        previous_result = session.scalar(
            select(VerificationResult)
            .where(VerificationResult.article_id == article.id)
            .order_by(VerificationResult.id.desc())
        )

        trusted = self.source_service.find_trusted_match(article.source_domain)
        blocked = self.source_service.find_blocked_match(article.source_domain)
        source = self.source_service.find_source_by_domain(article.source_domain)

        keywords = list(
            session.scalars(
                select(SuspiciousKeyword).where(SuspiciousKeyword.is_active.is_(True))
            ).all()
        )
        prior_articles = list(
            session.scalars(
                select(NewsArticle)
                .where(NewsArticle.id != article.id)
                .order_by(NewsArticle.id.desc())
                .limit(200)
            ).all()
        )
        rule_configs = {
            r.rule_code: r for r in session.scalars(select(VerificationRule)).all()
        }

        engine = RuleVerificationEngine(
            low_max=self._get_float_setting("low_suspicion_max", 29.99),
            medium_max=self._get_float_setting("medium_suspicion_max", 59.99),
            min_words_full_check=self._get_int_setting("min_words_full_check", 25),
        )
        ctx = VerificationContext(
            article=article,
            trusted_domain=trusted,
            blocked_domain=blocked,
            news_source=source,
            active_keywords=keywords,
            prior_articles=prior_articles,
            rule_configs=rule_configs,
        )
        output = engine.evaluate(ctx, pipeline_name=pipeline_name)

        result = VerificationResult(
            article_id=article.id,
            verified_by_id=actor.id if actor else None,
            suspicion_score=output.suspicion_score,
            assessment=output.assessment,
            confidence_note=output.confidence_note,
            explanation=output.explanation,
            indicators_json=json.dumps(output.indicators, ensure_ascii=False),
            rule_details_json=json.dumps(output.rule_details, ensure_ascii=False),
            source_reliability_json=json.dumps(output.source_reliability, ensure_ascii=False),
            engine_version=engine.ENGINE_VERSION,
            execution_ms=output.execution_ms,
        )
        self.result_repo.add(result, commit=False)

        history = VerificationHistory(
            article_id=article.id,
            verification_result_id=result.id,
            performed_by_id=actor.id if actor else None,
            previous_assessment=previous_result.assessment if previous_result else None,
            new_assessment=output.assessment,
            suspicion_score=output.suspicion_score,
            trigger_reason=trigger_reason,
        )
        self.history_repo.add(history, commit=False)

        for rd in output.rule_details:
            session.add(
                RuleExecutionLog(
                    verification_result_id=result.id,
                    rule_code=str(rd.get("rule_code", ""))[:80],
                    triggered=bool(rd.get("triggered", False)),
                    score_delta=float(rd.get("score_delta", 0.0)),
                    notes=str(rd.get("explanation", ""))[:255],
                )
            )

        for match in output.duplicate_matches:
            matched_id = int(match["matched_article_id"])
            existing_dup = session.scalar(
                select(DuplicateRecord).where(
                    DuplicateRecord.article_id == article.id,
                    DuplicateRecord.matched_article_id == matched_id,
                )
            )
            if existing_dup is None:
                session.add(
                    DuplicateRecord(
                        article_id=article.id,
                        matched_article_id=matched_id,
                        match_type=str(match["match_type"]),
                        similarity_score=float(match["similarity_score"]),
                    )
                )

        if output.assessment == ASSESSMENT_HIGH:
            article.moderation_status = "flagged"
            self._notify_moderators(
                session=session,
                article=article,
                score=output.suspicion_score,
            )

        session.commit()
        self.audit.log(
            action="verification.completed",
            resource_type="verification_result",
            resource_id=result.id,
            actor=actor,
            ip_address=ip_address,
            details={
                "article_id": article.id,
                "score": output.suspicion_score,
                "assessment": output.assessment,
            },
        )
        return result

    def _notify_moderators(self, *, session: Session, article: NewsArticle, score: float) -> None:
        mod_users = list(
            session.scalars(
                select(User)
                .join(Role)
                .where(Role.name.in_(["admin", "moderator"]), User.is_active_account.is_(True))
            ).all()
        )
        for mod in mod_users:
            session.add(
                Notification(
                    user_id=mod.id,
                    title=f"High Suspicion Article Flagged (#{article.id})",
                    message=(
                        f"Article '{article.title[:100]}' scored {score:.1f}/100 "
                        "and was automatically queued for moderation review."
                    ),
                    level="warning",
                    link_url=f"/verification/results/{article.id}",
                )
            )

    def get_result(self, result_id: int) -> VerificationResult:
        res = self.result_repo.get(result_id)
        if res is None:
            raise NotFoundError(f"VerificationResult #{result_id} not found.")
        return res

    def list_history(
        self,
        *,
        assessment: str | None = None,
        page: int = 1,
        per_page: int = 20,
    ) -> PageResult[VerificationResult]:
        stmt = (
            select(VerificationResult)
            .options(joinedload(VerificationResult.article))
            .order_by(VerificationResult.created_at.desc(), VerificationResult.id.desc())
        )
        if assessment:
            stmt = stmt.where(VerificationResult.assessment == assessment.strip())
        return self.result_repo.paginate(stmt, page=page, per_page=per_page)

    def list_rules(self) -> list[VerificationRule]:
        return self.rule_repo.list_all(order_by=VerificationRule.category.asc())

    def update_rule(
        self,
        *,
        rule_id: int,
        weight: float,
        max_impact: float,
        threshold_value: float,
        is_enabled: bool,
        actor: User | None = None,
    ) -> VerificationRule:
        rule = self.rule_repo.get(rule_id)
        if rule is None:
            raise NotFoundError(f"VerificationRule #{rule_id} not found.")
        if weight < 0 or max_impact < 0:
            raise ValidationError("Rule weight and max impact must be non-negative.")
        rule.weight = float(weight)
        rule.max_impact = float(max_impact)
        rule.threshold_value = float(threshold_value)
        rule.is_enabled = bool(is_enabled)
        self.rule_repo.commit()
        self.audit.log(
            action="verification.rule_updated",
            resource_type="verification_rule",
            resource_id=rule.rule_code,
            actor=actor,
            details={"weight": weight, "max_impact": max_impact, "is_enabled": is_enabled},
        )
        return rule

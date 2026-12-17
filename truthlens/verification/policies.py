"""Phase 26 Verification Policies, Rule Execution Analytics, Comparisons & Pattern Reports."""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from itertools import combinations
from typing import Any

import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    NewsArticle,
    RuleExecutionLog,
    SuspiciousKeyword,
    User,
    VerificationPolicy,
    VerificationResult,
    VerificationRule,
)
from truthlens.database.repository import BaseRepository
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import ConflictError, NotFoundError, ValidationError
from truthlens.security.sanitizer import sanitize_plain_text
from truthlens.sources.service import SourceRegistryService
from truthlens.verification.engine import EngineOutput, RuleVerificationEngine
from truthlens.verification.rules import VerificationContext

DEFAULT_VERIFICATION_POLICIES: list[dict[str, Any]] = [
    {
        "name": "Balanced Editorial",
        "slug": "balanced-editorial",
        "pipeline_name": "default",
        "low_max": 29.99,
        "medium_max": 59.99,
        "min_words": 25,
        "auto_flag_threshold": 60.0,
        "disabled_rules": [],
        "is_default": True,
        "description": "Standard 11-rule verification profile for general editorial review.",
    },
    {
        "name": "Strict Fact-Check",
        "slug": "strict-factcheck",
        "pipeline_name": "strict_url",
        "low_max": 20.0,
        "medium_max": 49.99,
        "min_words": 40,
        "auto_flag_threshold": 50.0,
        "disabled_rules": [],
        "is_default": False,
        "description": "Tighter suspicion thresholds and elevated URL/domain scrutiny.",
    },
    {
        "name": "Rapid Triage",
        "slug": "rapid-triage",
        "pipeline_name": "fast_triage",
        "low_max": 34.99,
        "medium_max": 64.99,
        "min_words": 15,
        "auto_flag_threshold": 65.0,
        "disabled_rules": ["DUPLICATE_JACCARD"],
        "is_default": False,
        "description": "Fast first-pass screening skipping corpus-wide Jaccard scans.",
    },
]


class VerificationPolicyService:
    """Manages configurable verification policy profiles and policy-driven evaluations."""

    def __init__(self, session: Session | None = None) -> None:
        self.repo = BaseRepository(VerificationPolicy, session=session)
        self.audit = AuditService(session=session)

    def ensure_defaults(self) -> int:
        added = 0
        for item in DEFAULT_VERIFICATION_POLICIES:
            exists = self.repo.session.scalar(
                select(VerificationPolicy).where(VerificationPolicy.slug == item["slug"])
            )
            if exists is None:
                self.repo.add(
                    VerificationPolicy(
                        name=item["name"],
                        slug=item["slug"],
                        pipeline_name=item["pipeline_name"],
                        low_max=item["low_max"],
                        medium_max=item["medium_max"],
                        min_words=item["min_words"],
                        auto_flag_threshold=item["auto_flag_threshold"],
                        disabled_rules_json=json.dumps(item["disabled_rules"]),
                        is_default=item["is_default"],
                        description=item["description"],
                    ),
                    commit=False,
                )
                added += 1
        if added:
            self.repo.commit()
        return added

    def list_policies(self) -> list[VerificationPolicy]:
        return self.repo.list_all(order_by=VerificationPolicy.name.asc())

    def get_by_slug(self, slug: str) -> VerificationPolicy:
        row = self.repo.session.scalar(
            select(VerificationPolicy).where(VerificationPolicy.slug == slug.strip().lower())
        )
        if row is None:
            raise NotFoundError(f"VerificationPolicy '{slug}' not found.")
        return row

    def create_policy(
        self,
        *,
        name: str,
        pipeline_name: str = "default",
        low_max: float = 29.99,
        medium_max: float = 59.99,
        min_words: int = 25,
        auto_flag_threshold: float = 60.0,
        disabled_rules: list[str] | None = None,
        description: str = "",
        actor: User | None = None,
    ) -> VerificationPolicy:
        clean_name = sanitize_plain_text(name, max_length=120)
        if len(clean_name) < 3:
            raise ValidationError("Policy name must be at least 3 characters.")
        if low_max >= medium_max or low_max < 0 or medium_max > 100:
            raise ValidationError("Require 0 <= low_max < medium_max <= 100.")
        if pipeline_name not in {"default", "fast_triage", "strict_url"}:
            raise ValidationError("pipeline_name must be default, fast_triage, or strict_url.")

        slug = re.sub(r"[^a-z0-9]+", "-", clean_name.lower()).strip("-")
        if (
            self.repo.session.scalar(
                select(VerificationPolicy).where(
                    (VerificationPolicy.name == clean_name) | (VerificationPolicy.slug == slug)
                )
            )
            is not None
        ):
            raise ConflictError(f"VerificationPolicy '{clean_name}' already exists.")

        policy = VerificationPolicy(
            name=clean_name,
            slug=slug,
            pipeline_name=pipeline_name,
            low_max=float(low_max),
            medium_max=float(medium_max),
            min_words=max(1, int(min_words)),
            auto_flag_threshold=float(auto_flag_threshold),
            disabled_rules_json=json.dumps(disabled_rules or []),
            description=sanitize_plain_text(description, max_length=255),
        )
        self.repo.add(policy)
        self.audit.log(
            action="verification.policy_created",
            resource_type="verification_policy",
            resource_id=policy.slug,
            actor=actor,
        )
        return policy

    def evaluate_with_policy(
        self, article: NewsArticle, *, policy_slug: str
    ) -> EngineOutput:
        """Evaluate an article under a named policy without mutating stored history."""
        policy = self.get_by_slug(policy_slug)
        session = self.repo.session
        source_svc = SourceRegistryService(session=session)
        disabled = set(json.loads(policy.disabled_rules_json or "[]"))

        rule_configs: dict[str, VerificationRule] = {}
        for r in session.scalars(select(VerificationRule)).all():
            if r.rule_code in disabled:
                # Clone disabled override in-memory without mutating persisted row
                clone = VerificationRule(
                    rule_code=r.rule_code,
                    name=r.name,
                    category=r.category,
                    weight=r.weight,
                    max_impact=r.max_impact,
                    threshold_value=r.threshold_value,
                    is_enabled=False,
                )
                rule_configs[r.rule_code] = clone
            else:
                rule_configs[r.rule_code] = r

        ctx = VerificationContext(
            article=article,
            trusted_domain=source_svc.find_trusted_match(article.source_domain),
            blocked_domain=source_svc.find_blocked_match(article.source_domain),
            news_source=source_svc.find_source_by_domain(article.source_domain),
            active_keywords=list(
                session.scalars(
                    select(SuspiciousKeyword).where(SuspiciousKeyword.is_active.is_(True))
                ).all()
            ),
            prior_articles=list(
                session.scalars(
                    select(NewsArticle).where(NewsArticle.id != article.id).limit(200)
                ).all()
            ),
            rule_configs=rule_configs,
        )
        engine = RuleVerificationEngine(
            low_max=policy.low_max,
            medium_max=policy.medium_max,
            min_words_full_check=policy.min_words,
        )
        return engine.evaluate(ctx, pipeline_name=policy.pipeline_name)


class VerificationAnalyticsService:
    """Rule execution analytics, performance telemetry, comparisons, and pattern reports."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def get_rule_execution_analytics(self) -> list[dict[str, Any]]:
        logs = list(self.session.scalars(select(RuleExecutionLog)).all())
        if not logs:
            return []
        by_rule: dict[str, list[RuleExecutionLog]] = defaultdict(list)
        for log in logs:
            by_rule[log.rule_code].append(log)

        stats: list[dict[str, Any]] = []
        for code, items in by_rule.items():
            triggered = [i for i in items if i.triggered]
            deltas = np.array([i.score_delta for i in items], dtype=float)
            stats.append(
                {
                    "rule_code": code,
                    "executions": len(items),
                    "triggers": len(triggered),
                    "trigger_rate_pct": round((len(triggered) / len(items)) * 100.0, 2),
                    "avg_delta": round(float(np.mean(deltas)), 2),
                    "max_delta": round(float(np.max(deltas)), 2),
                }
            )
        stats.sort(key=lambda r: (r["triggers"], r["executions"]), reverse=True)
        return stats

    def get_verification_performance_stats(self) -> dict[str, float | int]:
        rows = list(
            self.session.scalars(
                select(VerificationResult.execution_ms).order_by(VerificationResult.id.desc()).limit(1000)
            ).all()
        )
        if not rows:
            return {"count": 0, "avg_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0}
        arr = np.array([float(v) for v in rows], dtype=float)
        return {
            "count": len(arr),
            "avg_ms": round(float(np.mean(arr)), 3),
            "p50_ms": round(float(np.percentile(arr, 50)), 3),
            "p95_ms": round(float(np.percentile(arr, 95)), 3),
            "max_ms": round(float(np.max(arr)), 3),
        }

    def compare_verification_runs(self, *, result_a_id: int, result_b_id: int) -> dict[str, Any]:
        ra = self.session.get(VerificationResult, result_a_id)
        rb = self.session.get(VerificationResult, result_b_id)
        if ra is None or rb is None:
            raise NotFoundError("Both VerificationResult IDs must exist for comparison.")

        trig_a = {
            d["rule_code"] for d in json.loads(ra.rule_details_json or "[]") if d.get("triggered")
        }
        trig_b = {
            d["rule_code"] for d in json.loads(rb.rule_details_json or "[]") if d.get("triggered")
        }
        return {
            "result_a_id": ra.id,
            "result_b_id": rb.id,
            "article_a_id": ra.article_id,
            "article_b_id": rb.article_id,
            "score_delta": round(rb.suspicion_score - ra.suspicion_score, 2),
            "assessment_a": ra.assessment,
            "assessment_b": rb.assessment,
            "newly_triggered_rules": sorted(trig_b - trig_a),
            "resolved_rules": sorted(trig_a - trig_b),
            "shared_triggered_rules": sorted(trig_a & trig_b),
        }

    def get_suspicious_pattern_report(self) -> dict[str, Any]:
        """Compute rule co-occurrence pairs and keyword category distributions."""
        results = list(self.session.scalars(select(VerificationResult)).all())
        co_occurrences: Counter[tuple[str, str]] = Counter()
        kw_categories: Counter[str] = Counter()
        high_or_med = 0

        for res in results:
            if res.assessment in {"Medium suspicion", "High suspicion"}:
                high_or_med += 1
            details = json.loads(res.rule_details_json or "[]")
            triggered_codes = sorted(
                {str(d.get("rule_code")) for d in details if d.get("triggered")}
            )
            for a, b in combinations(triggered_codes, 2):
                co_occurrences[(a, b)] += 1
            for d in details:
                if d.get("rule_code") == "SUSPICIOUS_KEYWORDS":
                    for m in d.get("evidence", {}).get("matches", []):
                        kw_categories[str(m.get("category", "unknown"))] += 1

        return {
            "total_verifications": len(results),
            "elevated_suspicion_count": high_or_med,
            "top_rule_pairs": [
                {"pair": [a, b], "count": cnt}
                for (a, b), cnt in co_occurrences.most_common(10)
            ],
            "keyword_category_hits": dict(kw_categories),
        }

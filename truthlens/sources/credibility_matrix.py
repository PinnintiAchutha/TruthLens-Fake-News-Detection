"""Deterministic source credibility matrix and historical tier-drift detector."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    DomainReputationEvent,
    NewsArticle,
    NewsSource,
)
from truthlens.security.url_guard import extract_registered_domain
from truthlens.sources.intelligence import SourceIntelligenceService
from truthlens.verification.domain_health import DomainHealthAnalyzer


def assign_credibility_tier(score: float, *, is_blocked: bool = False) -> str:
    """Map composite credibility score [0..100] to a deterministic editorial tier."""
    if is_blocked or score < 25.0:
        return "blocked_or_critical"
    if score >= 85.0:
        return "tier_1_authoritative"
    if score >= 65.0:
        return "tier_2_reliable"
    if score >= 45.0:
        return "tier_3_mixed"
    return "tier_4_low_trust"


@dataclass(slots=True)
class SourceCredibilityRow:
    """Consolidated publisher credibility evaluation across registry and lexical signals."""

    domain: str
    publisher_name: str
    composite_score: float
    assigned_tier: str
    baseline_score: float
    avg_suspicion_score: float | None
    verified_articles: int
    domain_health_risk: float
    metadata_completeness: float
    reputation_net_delta: float
    tier_drift_detected: bool
    drift_reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "publisher_name": self.publisher_name,
            "composite_score": round(self.composite_score, 2),
            "assigned_tier": self.assigned_tier,
            "baseline_score": round(self.baseline_score, 2),
            "avg_suspicion_score": (
                round(self.avg_suspicion_score, 2)
                if self.avg_suspicion_score is not None
                else None
            ),
            "verified_articles": self.verified_articles,
            "domain_health_risk": round(self.domain_health_risk, 2),
            "metadata_completeness": round(self.metadata_completeness, 2),
            "reputation_net_delta": round(self.reputation_net_delta, 2),
            "tier_drift_detected": self.tier_drift_detected,
            "drift_reasons": list(self.drift_reasons),
        }


class SourceCredibilityMatrixService:
    """Computes publisher credibility matrices and detects historical trust drift."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.intel = SourceIntelligenceService(session)
        self.domain_health = DomainHealthAnalyzer()

    def evaluate_domain(self, domain: str) -> SourceCredibilityRow:
        clean = extract_registered_domain(domain)
        profile = self.intel.get_domain_profile(clean)
        meta = self.intel.validate_source_metadata(domain=clean)
        health = self.domain_health.analyze(clean)

        is_trusted = bool(profile["is_trusted"])
        is_blocked = bool(profile["is_blocked"])
        baseline = float(
            profile["reliability_score"]
            if profile["reliability_score"] is not None
            else (82.0 if is_trusted else (10.0 if is_blocked else 50.0))
        )
        avg_susp = profile["avg_suspicion_score"]
        verified_count = int(profile["verified_article_count"] or 0)

        events = list(
            self.session.scalars(
                select(DomainReputationEvent).where(DomainReputationEvent.domain == clean)
            ).all()
        )
        net_delta = round(sum(float(e.delta) for e in events), 2)

        # Combine baseline reliability (50%), inverted historical suspicion (30%),
        # metadata completeness (20%), minus domain-health penalty, plus trust bonus.
        article_trust = (100.0 - float(avg_susp)) if avg_susp is not None else baseline
        raw_composite = (
            baseline * 0.50
            + article_trust * 0.30
            + meta.completeness_score * 0.20
            - health.risk_score * 0.50
            + (8.0 if is_trusted else 0.0)
            - (45.0 if is_blocked else 0.0)
        )
        composite = round(max(0.0, min(100.0, raw_composite)), 2)
        assigned_tier = assign_credibility_tier(composite, is_blocked=is_blocked)

        drift_reasons: list[str] = []
        if avg_susp is not None and verified_count >= 2:
            if baseline >= 75.0 and avg_susp >= 55.0:
                drift_reasons.append(
                    f"High average suspicion ({avg_susp:.1f}) contradicts "
                    f"baseline ({baseline:.1f})."
                )
            elif baseline <= 35.0 and avg_susp <= 20.0 and not is_blocked:
                drift_reasons.append(
                    f"Consistently low suspicion ({avg_susp:.1f}) exceeds low baseline."
                )

        if abs(net_delta) >= 15.0:
            drift_reasons.append(
                f"Cumulative reputation event delta reached {net_delta:+.1f} points."
            )

        if health.risk_score >= 20.0:
            drift_reasons.append(
                f"Domain lexical risk score elevated ({health.risk_score:.1f})."
            )

        src = self.intel.registry.find_source_by_domain(clean)
        pub_name = (
            src.name
            if src is not None
            else (profile["trusted_org"] or clean)
        )

        return SourceCredibilityRow(
            domain=clean,
            publisher_name=pub_name,
            composite_score=composite,
            assigned_tier=assigned_tier,
            baseline_score=baseline,
            avg_suspicion_score=avg_susp,
            verified_articles=verified_count,
            domain_health_risk=health.risk_score,
            metadata_completeness=meta.completeness_score,
            reputation_net_delta=net_delta,
            tier_drift_detected=bool(drift_reasons),
            drift_reasons=drift_reasons,
        )

    def build_matrix(self, *, limit: int = 50) -> dict[str, Any]:
        """Build a ranked credibility matrix across cataloged and recently seen domains."""
        catalog_domains = list(
            self.session.scalars(select(NewsSource.domain).limit(limit)).all()
        )
        article_domains = list(
            self.session.scalars(
                select(NewsArticle.source_domain)
                .where(NewsArticle.source_domain.is_not(None))
                .group_by(NewsArticle.source_domain)
                .order_by(func.count(NewsArticle.id).desc())
                .limit(limit)
            ).all()
        )
        unique_domains = list(
            dict.fromkeys([d for d in catalog_domains + article_domains if d])
        )[:limit]

        rows = [self.evaluate_domain(d) for d in unique_domains]
        rows.sort(key=lambda r: r.composite_score, reverse=True)
        tier_counts: dict[str, int] = {}
        for row in rows:
            tier_counts[row.assigned_tier] = tier_counts.get(row.assigned_tier, 0) + 1

        return {
            "total_domains": len(rows),
            "tier_distribution": tier_counts,
            "drift_alert_count": sum(1 for r in rows if r.tier_drift_detected),
            "items": [r.to_dict() for r in rows],
        }

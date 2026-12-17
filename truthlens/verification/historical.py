"""Historical content comparison and structured verification explanation builder."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import NewsArticle
from truthlens.verification.normalizer import tokenize_unicode_words
from truthlens.verification.rules import RuleEvaluation
from truthlens.verification.similarity import build_word_ngrams, jaccard_similarity


@dataclass(frozen=True, slots=True)
class HistoricalMatch:
    """Detailed deterministic similarity match against a prior article."""

    article_id: int
    title: str
    source_domain: str | None
    created_at: datetime | None
    match_kind: str  # exact_hash | exact_title | jaccard_3gram | partial_containment
    body_jaccard_3gram: float
    body_containment: float
    title_jaccard_2gram: float


@dataclass(slots=True)
class HistoricalComparisonReport:
    """Aggregated historical corpus comparison and syndication cluster check."""

    compared_count: int
    matches: list[HistoricalMatch]
    distinct_domains_matched: int
    syndication_cluster_detected: bool
    max_similarity: float


def containment_similarity(set_a: set[tuple[str, ...]], set_b: set[tuple[str, ...]]) -> float:
    """Measure |A ∩ B| / min(|A|, |B|) to detect partial excerpt/copy-paste reuse."""
    if not set_a or not set_b:
        return 0.0
    denom = min(len(set_a), len(set_b))
    if denom == 0:
        return 0.0
    return len(set_a & set_b) / denom


class HistoricalComparisonService:
    """Deterministic multi-shingle historical corpus comparator (zero AI/ML)."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def compare_article(
        self,
        article: NewsArticle,
        *,
        lookback_days: int = 90,
        max_candidates: int = 300,
        min_similarity: float = 0.45,
    ) -> HistoricalComparisonReport:
        cutoff = datetime.now(UTC) - timedelta(days=lookback_days)
        stmt = (
            select(NewsArticle)
            .where(NewsArticle.id != article.id, NewsArticle.created_at >= cutoff)
            .order_by(NewsArticle.created_at.desc())
            .limit(max_candidates)
        )
        candidates = list(self.session.scalars(stmt).all())

        body_tokens = tokenize_unicode_words(article.content)
        title_tokens = tokenize_unicode_words(article.title)
        body_3 = build_word_ngrams(body_tokens, n=3)
        title_2 = build_word_ngrams(title_tokens, n=2)

        matches: list[HistoricalMatch] = []
        matched_domains: set[str] = set()

        for cand in candidates:
            if cand.content_hash == article.content_hash:
                matches.append(
                    HistoricalMatch(
                        article_id=cand.id,
                        title=cand.title,
                        source_domain=cand.source_domain,
                        created_at=cand.created_at,
                        match_kind="exact_hash",
                        body_jaccard_3gram=1.0,
                        body_containment=1.0,
                        title_jaccard_2gram=1.0 if cand.title_hash == article.title_hash else 0.0,
                    )
                )
                if cand.source_domain:
                    matched_domains.add(cand.source_domain)
                continue

            cand_body_3 = build_word_ngrams(tokenize_unicode_words(cand.content), n=3)
            cand_title_2 = build_word_ngrams(tokenize_unicode_words(cand.title), n=2)

            j3 = round(jaccard_similarity(body_3, cand_body_3), 4)
            cont = round(containment_similarity(body_3, cand_body_3), 4)
            t2 = round(jaccard_similarity(title_2, cand_title_2), 4)

            if j3 >= min_similarity or cont >= 0.55 or cand.title_hash == article.title_hash:
                if cand.title_hash == article.title_hash and j3 < min_similarity:
                    kind = "exact_title"
                elif j3 >= min_similarity:
                    kind = "jaccard_3gram"
                else:
                    kind = "partial_containment"
                matches.append(
                    HistoricalMatch(
                        article_id=cand.id,
                        title=cand.title,
                        source_domain=cand.source_domain,
                        created_at=cand.created_at,
                        match_kind=kind,
                        body_jaccard_3gram=j3,
                        body_containment=cont,
                        title_jaccard_2gram=t2,
                    )
                )
                if cand.source_domain:
                    matched_domains.add(cand.source_domain)

        matches.sort(
            key=lambda m: max(m.body_jaccard_3gram, m.body_containment), reverse=True
        )
        if article.source_domain:
            distinct_domains = len(matched_domains | {article.source_domain})
        else:
            distinct_domains = len(matched_domains)

        max_sim = max(
            (max(m.body_jaccard_3gram, m.body_containment) for m in matches),
            default=0.0,
        )
        return HistoricalComparisonReport(
            compared_count=len(candidates),
            matches=matches[:20],
            distinct_domains_matched=distinct_domains,
            syndication_cluster_detected=len(matches) >= 2 and distinct_domains >= 2,
            max_similarity=round(max_sim, 4),
        )


@dataclass(slots=True)
class StructuredExplanation:
    """Human-readable and machine-parsable breakdown of a verification score."""

    assessment: str
    score: float
    risk_factors: list[dict[str, Any]] = field(default_factory=list)
    mitigating_factors: list[dict[str, Any]] = field(default_factory=list)
    reviewer_guidance: list[str] = field(default_factory=list)
    narrative: str = ""


class ExplanationBuilder:
    """Builds detailed, non-dogmatic verification explanations from rule outputs."""

    @staticmethod
    def build(
        *,
        assessment: str,
        score: float,
        evaluations: list[RuleEvaluation],
        word_count: int,
        disclaimer: str,
    ) -> StructuredExplanation:
        risk_factors: list[dict[str, Any]] = []
        mitigating_factors: list[dict[str, Any]] = []
        guidance: list[str] = []

        for ev in evaluations:
            entry = {
                "rule_code": ev.rule_code,
                "rule_name": ev.rule_name,
                "score_delta": round(ev.score_delta, 2),
                "explanation": ev.explanation,
            }
            if ev.score_delta > 0:
                risk_factors.append(entry)
            elif ev.score_delta < 0:
                mitigating_factors.append(entry)

        risk_factors.sort(key=lambda r: r["score_delta"], reverse=True)
        mitigating_factors.sort(key=lambda m: m["score_delta"])

        codes_triggered = {ev.rule_code for ev in evaluations if ev.triggered}
        if "DOMAIN_BLACKLIST" in codes_triggered:
            guidance.append("Verify primary evidence independently; domain is blacklisted.")
        if "SUSPICIOUS_KEYWORDS" in codes_triggered:
            guidance.append("Inspect quoted claims and check for corroborating primary sources.")
        if "HEADLINE_CONSISTENCY" in codes_triggered:
            guidance.append("Compare headline assertions against claims supported in body text.")
        if "DUPLICATE_JACCARD" in codes_triggered:
            guidance.append("Review matched prior submissions to identify origin vs. reprint.")
        if word_count < 40:
            guidance.append("Text is short; supply full article text or URL for deeper checks.")
        if not guidance:
            guidance.append("Standard editorial review recommended; no critical rule flags raised.")

        parts = [f"Assessment: {assessment} (suspicion score {score:.1f}/100)."]
        if risk_factors:
            top_risk = "; ".join(
                f"{r['rule_name']} ({r['score_delta']:+.1f})" for r in risk_factors[:4]
            )
            parts.append(f"Primary risk contributors: {top_risk}.")
        if mitigating_factors:
            top_mit = "; ".join(
                f"{m['rule_name']} ({m['score_delta']:+.1f})" for m in mitigating_factors[:3]
            )
            parts.append(f"Mitigating signals: {top_mit}.")
        parts.append(f"Reviewer next steps: {' '.join(guidance)}")
        parts.append(f"Note: {disclaimer}")

        return StructuredExplanation(
            assessment=assessment,
            score=score,
            risk_factors=risk_factors,
            mitigating_factors=mitigating_factors,
            reviewer_guidance=guidance,
            narrative="\n\n".join(parts),
        )

"""Deterministic verification rule definitions (Strategy Pattern, zero AI/ML)."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlparse

from truthlens.database.models import (
    BlockedDomain,
    NewsArticle,
    NewsSource,
    SuspiciousKeyword,
    TrustedDomain,
    VerificationRule,
)
from truthlens.security.url_guard import validate_url_structure
from truthlens.verification.normalizer import normalize_unicode_text
from truthlens.verification.similarity import (
    headline_body_overlap,
    punctuation_and_caps_metrics,
    repeated_phrase_metrics,
    text_jaccard_similarity,
)


@dataclass(slots=True)
class DuplicateMatch:
    """Represents a duplicate or near-duplicate match with an earlier article."""

    matched_article_id: int
    matched_title: str
    match_type: str
    similarity_score: float


@dataclass(slots=True)
class RuleEvaluation:
    """Structured output of executing a single verification rule."""

    rule_code: str
    rule_name: str
    category: str
    triggered: bool
    score_delta: float
    explanation: str
    indicators: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_code": self.rule_code,
            "rule_name": self.rule_name,
            "category": self.category,
            "triggered": self.triggered,
            "score_delta": round(self.score_delta, 2),
            "explanation": self.explanation,
            "indicators": self.indicators,
            "evidence": self.evidence,
        }


@dataclass(slots=True)
class VerificationContext:
    """Pre-loaded deterministic inputs passed to all verification rules."""

    article: NewsArticle
    trusted_domain: TrustedDomain | None
    blocked_domain: BlockedDomain | None
    news_source: NewsSource | None
    active_keywords: list[SuspiciousKeyword]
    prior_articles: list[NewsArticle]
    rule_configs: dict[str, VerificationRule]
    reference_now: datetime = field(default_factory=lambda: datetime.now(UTC))


class BaseVerificationRule(ABC):
    """Abstract base class for deterministic verification rules."""

    rule_code: str

    def evaluate(self, ctx: VerificationContext) -> RuleEvaluation | None:
        cfg = ctx.rule_configs.get(self.rule_code)
        if cfg is not None and not cfg.is_enabled:
            return None
        weight = cfg.weight if cfg is not None else self.default_weight
        max_impact = cfg.max_impact if cfg is not None else self.default_max_impact
        threshold = cfg.threshold_value if cfg is not None else self.default_threshold
        name = cfg.name if cfg is not None else self.default_name
        category = cfg.category if cfg is not None else self.default_category
        return self._run(
            ctx,
            name=name,
            category=category,
            weight=weight,
            max_impact=max_impact,
            threshold=threshold,
        )

    default_name: str = ""
    default_category: str = "general"
    default_weight: float = 10.0
    default_max_impact: float = 25.0
    default_threshold: float = 0.0

    @abstractmethod
    def _run(
        self,
        ctx: VerificationContext,
        *,
        name: str,
        category: str,
        weight: float,
        max_impact: float,
        threshold: float,
    ) -> RuleEvaluation:
        """Execute deterministic rule check."""


class DomainBlacklistRule(BaseVerificationRule):
    rule_code = "DOMAIN_BLACKLIST"
    default_name = "Blocked Domain Check"
    default_category = "source"
    default_weight = 40.0
    default_max_impact = 45.0

    def _run(self, ctx, *, name, category, weight, max_impact, threshold) -> RuleEvaluation:
        if ctx.blocked_domain is None:
            return RuleEvaluation(
                rule_code=self.rule_code,
                rule_name=name,
                category=category,
                triggered=False,
                score_delta=0.0,
                explanation="Source domain is not on the blocked domain registry.",
            )
        delta = min(max_impact, max(weight, ctx.blocked_domain.penalty_weight))
        return RuleEvaluation(
            rule_code=self.rule_code,
            rule_name=name,
            category=category,
            triggered=True,
            score_delta=delta,
            explanation=(
                f"Domain '{ctx.blocked_domain.domain}' is listed in the blocked domain registry "
                f"({ctx.blocked_domain.severity} severity): {ctx.blocked_domain.reason}."
            ),
            indicators=[f"Blocked domain match: {ctx.blocked_domain.domain}"],
            evidence={"domain": ctx.blocked_domain.domain, "severity": ctx.blocked_domain.severity},
        )


class DomainWhitelistRule(BaseVerificationRule):
    rule_code = "DOMAIN_WHITELIST"
    default_name = "Trusted Domain Verification"
    default_category = "source"
    default_weight = 25.0
    default_max_impact = 25.0

    def _run(self, ctx, *, name, category, weight, max_impact, threshold) -> RuleEvaluation:
        if ctx.trusted_domain is None:
            return RuleEvaluation(
                rule_code=self.rule_code,
                rule_name=name,
                category=category,
                triggered=False,
                score_delta=0.0,
                explanation="Source domain is not listed in the trusted domain whitelist.",
            )
        reduction = -min(max_impact, max(weight, ctx.trusted_domain.trust_weight))
        return RuleEvaluation(
            rule_code=self.rule_code,
            rule_name=name,
            category=category,
            triggered=True,
            score_delta=reduction,
            explanation=(
                f"Domain '{ctx.trusted_domain.domain}' matches verified publisher "
                f"'{ctx.trusted_domain.organization_name}', lowering baseline suspicion."
            ),
            evidence={
                "domain": ctx.trusted_domain.domain,
                "organization": ctx.trusted_domain.organization_name,
            },
        )


class SourceReliabilityRule(BaseVerificationRule):
    rule_code = "SOURCE_RELIABILITY"
    default_name = "Source Metadata & Reliability Registry"
    default_category = "source"
    default_weight = 15.0
    default_max_impact = 20.0
    default_threshold = 60.0

    def _run(self, ctx, *, name, category, weight, max_impact, threshold) -> RuleEvaluation:
        src = ctx.news_source
        if src is None:
            if ctx.article.source_domain:
                return RuleEvaluation(
                    rule_code=self.rule_code,
                    rule_name=name,
                    category=category,
                    triggered=True,
                    score_delta=min(max_impact, round(weight * 0.4, 2)),
                    explanation=(
                        f"Publisher '{ctx.article.source_domain}' is not yet cataloged in the "
                        "News Source reliability registry."
                    ),
                    indicators=["Unregistered publisher domain"],
                    evidence={"domain": ctx.article.source_domain},
                )
            return RuleEvaluation(
                rule_code=self.rule_code,
                rule_name=name,
                category=category,
                triggered=False,
                score_delta=0.0,
                explanation="No publisher domain supplied; source registry check skipped.",
            )

        if src.reliability_score < threshold:
            delta = min(max_impact, weight)
            return RuleEvaluation(
                rule_code=self.rule_code,
                rule_name=name,
                category=category,
                triggered=True,
                score_delta=delta,
                explanation=(
                    f"Registered source '{src.name}' has a low baseline reliability score "
                    f"({src.reliability_score:.1f}/100)."
                ),
                indicators=[f"Low publisher reliability ({src.reliability_score:.1f}/100)"],
                evidence={"reliability_score": src.reliability_score, "tier": src.editorial_tier},
            )

        bonus = -min(10.0, round((src.reliability_score - threshold) / 4.0, 2))
        return RuleEvaluation(
            rule_code=self.rule_code,
            rule_name=name,
            category=category,
            triggered=False,
            score_delta=bonus,
            explanation=(
                f"Registered source '{src.name}' has baseline reliability "
                f"{src.reliability_score:.1f}/100 ({src.editorial_tier})."
            ),
            evidence={"reliability_score": src.reliability_score, "tier": src.editorial_tier},
        )


class SuspiciousKeywordRule(BaseVerificationRule):
    rule_code = "SUSPICIOUS_KEYWORDS"
    default_name = "Suspicious Keyword & Phrase Detection"
    default_category = "linguistic"
    default_weight = 10.0
    default_max_impact = 35.0

    def _run(self, ctx, *, name, category, weight, max_impact, threshold) -> RuleEvaluation:
        combined_raw = f"{ctx.article.title}\n{ctx.article.content}"
        norm = normalize_unicode_text(combined_raw)
        combined_lower = norm.folded_text
        matched: list[dict[str, Any]] = []
        raw_score = 0.0

        for kw in ctx.active_keywords:
            if not kw.is_active:
                continue
            hit = False
            if kw.is_regex:
                try:
                    hit = bool(
                        re.search(kw.phrase, norm.normalized_text, flags=re.IGNORECASE)
                        or re.search(kw.phrase, combined_lower, flags=re.IGNORECASE)
                    )
                except re.error:
                    hit = False
            else:
                kw_folded = normalize_unicode_text(kw.phrase).folded_text
                hit = kw_folded in combined_lower

            if hit:
                matched.append({"phrase": kw.phrase, "category": kw.category, "weight": kw.weight})
                raw_score += kw.weight

        indicators: list[str] = []
        if norm.zero_width_removed >= 3 or norm.is_mixed_script_word_present:
            raw_score += 8.0
            indicators.append(
                "Unicode obfuscation detected (zero-width chars or mixed-script homoglyphs)"
            )

        if not matched and not indicators:
            return RuleEvaluation(
                rule_code=self.rule_code,
                rule_name=name,
                category=category,
                triggered=False,
                score_delta=0.0,
                explanation="No suspicious keywords or sensational phrases detected.",
            )

        delta = min(max_impact, raw_score)
        indicators.extend(
            f"Keyword match [{m['category']}]: '{m['phrase']}'" for m in matched[:6]
        )
        return RuleEvaluation(
            rule_code=self.rule_code,
            rule_name=name,
            category=category,
            triggered=True,
            score_delta=delta,
            explanation=(
                f"Detected {len(matched)} suspicious keyword/phrase pattern(s)"
                + (" plus Unicode obfuscation." if norm.is_mixed_script_word_present else ".")
            ),
            indicators=indicators,
            evidence={
                "matches": matched,
                "zero_width_removed": norm.zero_width_removed,
                "homoglyph_replacements": norm.homoglyph_replacements,
            },
        )


class URLStructureRule(BaseVerificationRule):
    rule_code = "URL_STRUCTURE"
    default_name = "URL Structure & Obfuscation Check"
    default_category = "technical"
    default_weight = 15.0
    default_max_impact = 25.0

    def _run(self, ctx, *, name, category, weight, max_impact, threshold) -> RuleEvaluation:
        url = ctx.article.source_url
        if not url:
            return RuleEvaluation(
                rule_code=self.rule_code,
                rule_name=name,
                category=category,
                triggered=False,
                score_delta=0.0,
                explanation="No source URL provided; URL structure check not applicable.",
            )

        indicators: list[str] = []
        penalty = 0.0
        try:
            parsed_info = validate_url_structure(url)
            if parsed_info.scheme != "https":
                indicators.append("Insecure HTTP scheme (non-HTTPS)")
                penalty += 6.0
            if parsed_info.is_shortener:
                indicators.append(f"URL shortener obscures final publisher ({parsed_info.domain})")
                penalty += 12.0
            if parsed_info.has_ip_literal:
                indicators.append("URL uses raw IP literal instead of domain name")
                penalty += 14.0
            if parsed_info.has_suspicious_tld:
                indicators.append(f"High-risk TLD detected on domain '{parsed_info.domain}'")
                penalty += 10.0

            parsed = urlparse(url)
            query_params = parse_qs(parsed.query)
            if len(query_params) > 5 or len(url) > 220:
                indicators.append("Excessive URL query parameters or tracking depth")
                penalty += 5.0
        except Exception as exc:
            indicators.append(f"Malformed URL structure: {exc}")
            penalty += weight

        delta = min(max_impact, penalty)
        return RuleEvaluation(
            rule_code=self.rule_code,
            rule_name=name,
            category=category,
            triggered=bool(indicators),
            score_delta=delta,
            explanation=(
                f"URL structural audit found {len(indicators)} risk indicator(s)."
                if indicators
                else "URL structure conforms to standard HTTPS publishing conventions."
            ),
            indicators=indicators,
            evidence={"url": url},
        )


class DuplicateJaccardRule(BaseVerificationRule):
    rule_code = "DUPLICATE_JACCARD"
    default_name = "Duplicate & Jaccard Content Similarity"
    default_category = "similarity"
    default_weight = 15.0
    default_max_impact = 25.0
    default_threshold = 0.65

    def _run(self, ctx, *, name, category, weight, max_impact, threshold) -> RuleEvaluation:
        matches: list[DuplicateMatch] = []
        for prior in ctx.prior_articles:
            if prior.id == ctx.article.id:
                continue
            if prior.content_hash == ctx.article.content_hash:
                matches.append(
                    DuplicateMatch(
                        matched_article_id=prior.id,
                        matched_title=prior.title,
                        match_type="exact_hash",
                        similarity_score=1.0,
                    )
                )
                continue

            sim = text_jaccard_similarity(ctx.article.content, prior.content, ngram_size=3)
            if sim >= threshold:
                matches.append(
                    DuplicateMatch(
                        matched_article_id=prior.id,
                        matched_title=prior.title,
                        match_type="jaccard_3gram",
                        similarity_score=sim,
                    )
                )

        if not matches:
            return RuleEvaluation(
                rule_code=self.rule_code,
                rule_name=name,
                category=category,
                triggered=False,
                score_delta=0.0,
                explanation="No duplicate or high-similarity articles found in repository.",
            )

        matches.sort(key=lambda m: m.similarity_score, reverse=True)
        top = matches[0]
        delta = min(max_impact, weight if top.similarity_score >= 0.9 else round(weight * 0.75, 2))
        indicators = [
            f"{m.match_type} similarity {m.similarity_score:.2f} (#{m.matched_article_id})"
            for m in matches[:3]
        ]
        return RuleEvaluation(
            rule_code=self.rule_code,
            rule_name=name,
            category=category,
            triggered=True,
            score_delta=delta,
            explanation=(
                f"Detected {len(matches)} duplicate/near-duplicate match(es); highest "
                f"similarity {top.similarity_score:.2f} with Article #{top.matched_article_id}."
            ),
            indicators=indicators,
            evidence={
                "matches": [
                    {
                        "matched_article_id": m.matched_article_id,
                        "matched_title": m.matched_title,
                        "match_type": m.match_type,
                        "similarity_score": m.similarity_score,
                    }
                    for m in matches[:5]
                ]
            },
        )


class RepeatedPhraseRule(BaseVerificationRule):
    rule_code = "REPEATED_PHRASES"
    default_name = "Repeated Phrase & Boilerplate Detection"
    default_category = "linguistic"
    default_weight = 12.0
    default_max_impact = 18.0
    default_threshold = 0.18

    def _run(self, ctx, *, name, category, weight, max_impact, threshold) -> RuleEvaluation:
        metrics = repeated_phrase_metrics(ctx.article.content)
        ratio = float(metrics["repetition_ratio"])
        if ratio < threshold or int(metrics["repeated_occurrences"]) < 2:
            return RuleEvaluation(
                rule_code=self.rule_code,
                rule_name=name,
                category=category,
                triggered=False,
                score_delta=0.0,
                explanation="Phrase repetition is within normal editorial variance.",
                evidence=metrics,
            )
        delta = min(max_impact, weight)
        return RuleEvaluation(
            rule_code=self.rule_code,
            rule_name=name,
            category=category,
            triggered=True,
            score_delta=delta,
            explanation=(
                f"Abnormal 3-gram phrase repetition ratio ({ratio:.2%}) detected across body text."
            ),
            indicators=[f"High repeated-phrase ratio ({ratio:.2%})"],
            evidence=metrics,
        )


class ExcessivePunctuationRule(BaseVerificationRule):
    rule_code = "EXCESSIVE_PUNCTUATION"
    default_name = "Excessive Punctuation & ALL-CAPS Heuristic"
    default_category = "linguistic"
    default_weight = 12.0
    default_max_impact = 18.0
    default_threshold = 0.12

    def _run(self, ctx, *, name, category, weight, max_impact, threshold) -> RuleEvaluation:
        metrics = punctuation_and_caps_metrics(ctx.article.title, ctx.article.content)
        indicators: list[str] = []
        penalty = 0.0

        if int(metrics["multi_punct_bursts"]) >= 1 or int(metrics["exclamation_count"]) >= 4:
            indicators.append(
                f"Excessive punctuation ({metrics['exclamation_count']} '!', "
                f"{metrics['multi_punct_bursts']} burst markers)"
            )
            penalty += round(weight * 0.65, 2)

        if float(metrics["caps_ratio"]) >= threshold and int(metrics["all_caps_tokens"]) >= 3:
            indicators.append(
                f"Elevated ALL-CAPS token ratio ({float(metrics['caps_ratio']):.1%})"
            )
            penalty += round(weight * 0.65, 2)

        delta = min(max_impact, penalty)
        return RuleEvaluation(
            rule_code=self.rule_code,
            rule_name=name,
            category=category,
            triggered=bool(indicators),
            score_delta=delta,
            explanation=(
                "Sensational formatting patterns (excessive punctuation or shouting CAPS) detected."
                if indicators
                else "Punctuation and capitalization fall within standard journalistic norms."
            ),
            indicators=indicators,
            evidence=metrics,
        )


class HeadlineConsistencyRule(BaseVerificationRule):
    rule_code = "HEADLINE_CONSISTENCY"
    default_name = "Headline and Content Consistency Check"
    default_category = "consistency"
    default_weight = 15.0
    default_max_impact = 20.0
    default_threshold = 0.20

    def _run(self, ctx, *, name, category, weight, max_impact, threshold) -> RuleEvaluation:
        overlap = headline_body_overlap(ctx.article.title, ctx.article.content)
        ratio = float(overlap["overlap_ratio"])
        if int(overlap["title_term_count"]) < 2:
            return RuleEvaluation(
                rule_code=self.rule_code,
                rule_name=name,
                category=category,
                triggered=False,
                score_delta=0.0,
                explanation="Headline contains too few non-stopword terms for overlap check.",
                evidence=overlap,
            )

        if ratio < threshold:
            delta = min(max_impact, weight)
            return RuleEvaluation(
                rule_code=self.rule_code,
                rule_name=name,
                category=category,
                triggered=True,
                score_delta=delta,
                explanation=(
                    f"Low headline-to-body term overlap ({ratio:.1%}); body text may not "
                    "substantiate the headline's core subjects."
                ),
                indicators=[f"Headline/body keyword mismatch ({ratio:.1%} overlap)"],
                evidence=overlap,
            )

        return RuleEvaluation(
            rule_code=self.rule_code,
            rule_name=name,
            category=category,
            triggered=False,
            score_delta=0.0,
            explanation=f"Headline terms align with article body ({ratio:.1%} overlap).",
            evidence=overlap,
        )


class PublicationDateRule(BaseVerificationRule):
    rule_code = "PUBLICATION_DATE"
    default_name = "Publication Date & Recency Validation"
    default_category = "metadata"
    default_weight = 10.0
    default_max_impact = 15.0

    def _run(self, ctx, *, name, category, weight, max_impact, threshold) -> RuleEvaluation:
        pub = ctx.article.published_at
        if pub is None:
            return RuleEvaluation(
                rule_code=self.rule_code,
                rule_name=name,
                category=category,
                triggered=True,
                score_delta=min(max_impact, round(weight * 0.5, 2)),
                explanation="No verifiable publication date provided or extracted.",
                indicators=["Missing publication timestamp"],
            )

        pub_utc = pub.replace(tzinfo=UTC) if pub.tzinfo is None else pub.astimezone(UTC)
        now = ctx.reference_now
        if (pub_utc - now).total_seconds() > 86400:
            return RuleEvaluation(
                rule_code=self.rule_code,
                rule_name=name,
                category=category,
                triggered=True,
                score_delta=min(max_impact, weight),
                explanation="Publication timestamp is more than 24 hours in the future.",
                indicators=["Future-dated publication timestamp"],
                evidence={"published_at": pub_utc.isoformat()},
            )

        if pub_utc.year < 1990:
            return RuleEvaluation(
                rule_code=self.rule_code,
                rule_name=name,
                category=category,
                triggered=True,
                score_delta=min(max_impact, weight),
                explanation=f"Implausible publication year ({pub_utc.year}) for online article.",
                indicators=[f"Implausible publication year ({pub_utc.year})"],
                evidence={"published_at": pub_utc.isoformat()},
            )

        return RuleEvaluation(
            rule_code=self.rule_code,
            rule_name=name,
            category=category,
            triggered=False,
            score_delta=0.0,
            explanation=f"Publication date ({pub_utc.date().isoformat()}) is valid.",
            evidence={"published_at": pub_utc.isoformat()},
        )


class MetadataCompletenessRule(BaseVerificationRule):
    rule_code = "METADATA_COMPLETENESS"
    default_name = "Author & Publisher Metadata Completeness"
    default_category = "metadata"
    default_weight = 10.0
    default_max_impact = 15.0

    def _run(self, ctx, *, name, category, weight, max_impact, threshold) -> RuleEvaluation:
        missing: list[str] = []
        penalty = 0.0
        if not ctx.article.author:
            missing.append("Missing author attribution")
            penalty += round(weight * 0.5, 2)
        if not ctx.article.source_url:
            missing.append("No source URL provided")
            penalty += round(weight * 0.3, 2)
        if ctx.article.word_count < 40:
            missing.append(f"Very short article body ({ctx.article.word_count} words)")
            penalty += round(weight * 0.5, 2)

        delta = min(max_impact, penalty)
        return RuleEvaluation(
            rule_code=self.rule_code,
            rule_name=name,
            category=category,
            triggered=bool(missing),
            score_delta=delta,
            explanation=(
                f"Metadata completeness gaps: {', '.join(missing)}."
                if missing
                else "Author, source URL, and body length metadata are complete."
            ),
            indicators=missing,
            evidence={"word_count": ctx.article.word_count, "has_author": bool(ctx.article.author)},
        )


ALL_VERIFICATION_RULES: tuple[BaseVerificationRule, ...] = (
    DomainBlacklistRule(),
    DomainWhitelistRule(),
    SourceReliabilityRule(),
    SuspiciousKeywordRule(),
    URLStructureRule(),
    DuplicateJaccardRule(),
    RepeatedPhraseRule(),
    ExcessivePunctuationRule(),
    HeadlineConsistencyRule(),
    PublicationDateRule(),
    MetadataCompletenessRule(),
)

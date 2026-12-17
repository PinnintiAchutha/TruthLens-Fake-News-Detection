"""Composable domain-specific rule packs integrating all deterministic analyzers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from truthlens.monitoring.exceptions import ValidationError
from truthlens.verification.archive import ArchiveProvenanceAnalyzer
from truthlens.verification.citations import CitationAttributionExtractor
from truthlens.verification.clickbait_lexicon import ClickbaitLexiconAnalyzer
from truthlens.verification.date_parser import InternationalDateParser
from truthlens.verification.domain_health import DomainHealthAnalyzer
from truthlens.verification.multilang import MultiLanguageAnalyzer


@dataclass(frozen=True, slots=True)
class RulePackProfile:
    """Weighted deterministic rule pack configuration for a specific news domain."""

    slug: str
    name: str
    description: str
    temporal_weight: float
    language_weight: float
    citation_weight: float
    archive_weight: float
    clickbait_weight: float
    domain_health_weight: float
    citation_bonus_weight: float
    stale_days_threshold: int = 365

    def to_dict(self) -> dict[str, Any]:
        return {
            "slug": self.slug,
            "name": self.name,
            "description": self.description,
            "weights": {
                "temporal": self.temporal_weight,
                "language": self.language_weight,
                "citation": self.citation_weight,
                "archive": self.archive_weight,
                "clickbait": self.clickbait_weight,
                "domain_health": self.domain_health_weight,
                "citation_bonus": self.citation_bonus_weight,
            },
            "stale_days_threshold": self.stale_days_threshold,
        }


BUILTIN_RULE_PACKS: dict[str, RulePackProfile] = {
    "general_editorial": RulePackProfile(
        slug="general_editorial",
        name="General Editorial Pack",
        description="Balanced deterministic signal weighting across all verification analyzers.",
        temporal_weight=1.0,
        language_weight=1.0,
        citation_weight=1.0,
        archive_weight=1.0,
        clickbait_weight=1.0,
        domain_health_weight=1.0,
        citation_bonus_weight=1.0,
        stale_days_threshold=365,
    ),
    "health_medical": RulePackProfile(
        slug="health_medical",
        name="Health & Medical Claims Pack",
        description="Strict primary-source/DOI citation enforcement and medical hoax weighting.",
        temporal_weight=1.0,
        language_weight=0.9,
        citation_weight=1.35,
        archive_weight=1.0,
        clickbait_weight=1.25,
        domain_health_weight=1.15,
        citation_bonus_weight=1.3,
        stale_days_threshold=730,
    ),
    "finance_crypto": RulePackProfile(
        slug="finance_crypto",
        name="Finance & Market Integrity Pack",
        description=(
            "Amplifies typosquatting, suspicious TLDs, and guaranteed-profit scam patterns."
        ),
        temporal_weight=1.1,
        language_weight=1.0,
        citation_weight=1.2,
        archive_weight=1.15,
        clickbait_weight=1.3,
        domain_health_weight=1.4,
        citation_bonus_weight=1.0,
        stale_days_threshold=180,
    ),
    "politics": RulePackProfile(
        slug="politics",
        name="Civic & Political Discourse Pack",
        description="Prioritizes anonymous-source hedging, archive cloaking, and date consistency.",
        temporal_weight=1.25,
        language_weight=1.1,
        citation_weight=1.3,
        archive_weight=1.2,
        clickbait_weight=1.0,
        domain_health_weight=1.2,
        citation_bonus_weight=1.15,
        stale_days_threshold=365,
    ),
    "breaking_disaster": RulePackProfile(
        slug="breaking_disaster",
        name="Breaking News & Disaster Verification Pack",
        description="Enforces tight stale-repost detection and archive timestamp alignment.",
        temporal_weight=1.5,
        language_weight=1.0,
        citation_weight=1.1,
        archive_weight=1.35,
        clickbait_weight=1.15,
        domain_health_weight=1.15,
        citation_bonus_weight=1.0,
        stale_days_threshold=30,
    ),
}


@dataclass(slots=True)
class RulePackEvaluationResult:
    """Consolidated deterministic risk assessment produced by a RulePackEvaluator."""

    pack_slug: str
    pack_name: str
    composite_risk_score: float
    risk_band: str
    component_scores: dict[str, float] = field(default_factory=dict)
    findings: list[str] = field(default_factory=list)
    diagnostics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pack_slug": self.pack_slug,
            "pack_name": self.pack_name,
            "composite_risk_score": round(self.composite_risk_score, 2),
            "risk_band": self.risk_band,
            "component_scores": {k: round(v, 2) for k, v in self.component_scores.items()},
            "findings": list(self.findings),
            "diagnostics": self.diagnostics,
        }


class RulePackEvaluator:
    """Executes a selected domain-specific RulePackProfile over article inputs."""

    def __init__(self, packs: dict[str, RulePackProfile] | None = None) -> None:
        self.packs = dict(packs or BUILTIN_RULE_PACKS)
        self.date_parser = InternationalDateParser()
        self.lang_analyzer = MultiLanguageAnalyzer()
        self.citation_extractor = CitationAttributionExtractor()
        self.archive_analyzer = ArchiveProvenanceAnalyzer()
        self.clickbait_analyzer = ClickbaitLexiconAnalyzer()
        self.domain_analyzer = DomainHealthAnalyzer()

    def list_packs(self) -> list[RulePackProfile]:
        return list(self.packs.values())

    def get_pack(self, slug: str) -> RulePackProfile:
        key = (slug or "general_editorial").strip().lower()
        pack = self.packs.get(key)
        if pack is None:
            raise ValidationError(
                f"Unknown rule pack '{slug}'. Available: {sorted(self.packs)}."
            )
        return pack

    def evaluate(
        self,
        *,
        title: str,
        content: str,
        source_url: str | None = None,
        source_domain: str | None = None,
        declared_published_at: datetime | str | None = None,
        declared_region: str | None = None,
        declared_language: str | None = None,
        pack_slug: str = "general_editorial",
        reference_now: datetime | None = None,
    ) -> RulePackEvaluationResult:
        pack = self.get_pack(pack_slug)
        combined = f"{title or ''}\n{content or ''}".strip()

        temporal = self.date_parser.audit_temporal_consistency(
            title=title,
            content=content,
            declared_published_at=declared_published_at,
            reference_now=reference_now,
            stale_days_threshold=pack.stale_days_threshold,
        )
        lang = self.lang_analyzer.analyze(
            combined,
            declared_region=declared_region,
            declared_language=declared_language,
        )
        citations = self.citation_extractor.analyze(content)
        clickbait = self.clickbait_analyzer.analyze(title=title, content=content)

        archive_report = (
            self.archive_analyzer.analyze(
                source_url,
                claimed_published_at=temporal.declared_published_at,
            )
            if source_url
            else None
        )
        target_domain = source_domain or (
            archive_report.canonical.domain if archive_report else ""
        )
        domain_report = self.domain_analyzer.analyze(target_domain) if target_domain else None

        t_score = temporal.risk_score * pack.temporal_weight
        l_score = lang.risk_score * pack.language_weight
        c_score = citations.risk_score * pack.citation_weight
        a_score = (archive_report.risk_score if archive_report else 0.0) * pack.archive_weight
        cb_score = clickbait.total_score * pack.clickbait_weight
        d_score = (domain_report.risk_score if domain_report else 0.0) * pack.domain_health_weight
        c_bonus = citations.credibility_bonus * pack.citation_bonus_weight

        raw_composite = t_score + l_score + c_score + a_score + cb_score + d_score - c_bonus
        composite = round(max(0.0, min(100.0, raw_composite)), 2)

        if composite < 25.0:
            band = "Low risk"
        elif composite < 55.0:
            band = "Moderate risk"
        else:
            band = "High risk"

        findings: list[str] = []
        findings.extend(temporal.anomalies)
        findings.extend(lang.warnings)
        findings.extend(citations.findings)
        if archive_report:
            findings.extend(archive_report.warnings)
        if domain_report:
            findings.extend(domain_report.warnings)
        for hit in clickbait.hits:
            findings.append(f"[{hit.category}] {hit.description}: '{hit.matched_text}'")

        return RulePackEvaluationResult(
            pack_slug=pack.slug,
            pack_name=pack.name,
            composite_risk_score=composite,
            risk_band=band,
            component_scores={
                "temporal": round(t_score, 2),
                "language": round(l_score, 2),
                "citations_risk": round(c_score, 2),
                "archive_provenance": round(a_score, 2),
                "clickbait_lexicon": round(cb_score, 2),
                "domain_health": round(d_score, 2),
                "citation_credit": round(-c_bonus, 2),
            },
            findings=findings,
            diagnostics={
                "temporal": temporal.to_dict(),
                "language": lang.to_dict(),
                "citations": citations.to_dict(),
                "clickbait": clickbait.to_dict(),
                "archive": archive_report.to_dict() if archive_report else None,
                "domain_health": domain_report.to_dict() if domain_report else None,
            },
        )

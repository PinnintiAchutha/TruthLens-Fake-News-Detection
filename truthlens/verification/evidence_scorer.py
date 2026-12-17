"""Deterministic quantitative evidence quality and corroboration scorer."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from truthlens.security.url_guard import extract_registered_domain

EVIDENCE_TYPE_BASE_WEIGHTS: dict[str, float] = {
    "official_dataset": 1.0,
    "primary_document": 0.95,
    "archive_snapshot": 0.80,
    "publisher_correction": 0.70,
    "secondary_report": 0.60,
}

STANCE_MULTIPLIER: dict[str, float] = {
    "supporting": 1.0,
    "contextual": 0.5,
    "contradicting": -1.1,
}

AUTHORITATIVE_SUFFIXES: tuple[str, ...] = (".gov", ".edu", ".int", ".mil", ".ac.uk")


@dataclass(frozen=True, slots=True)
class EvidenceItemInput:
    """Normalized evidence record used for deterministic scoring."""

    citation_title: str
    evidence_type: str = "primary_document"
    stance: str = "supporting"
    verification_status: str = "pending"
    source_domain: str | None = None
    is_trusted_domain: bool = False


@dataclass(slots=True)
class EvidenceQualityReport:
    """Aggregated corroboration index, source diversity, and net balance."""

    total_items: int
    supporting_count: int
    contradicting_count: int
    contextual_count: int
    verified_count: int
    distinct_domains: int
    authoritative_count: int
    corroboration_score: float
    verdict_hint: str
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_items": self.total_items,
            "supporting_count": self.supporting_count,
            "contradicting_count": self.contradicting_count,
            "contextual_count": self.contextual_count,
            "verified_count": self.verified_count,
            "distinct_domains": self.distinct_domains,
            "authoritative_count": self.authoritative_count,
            "corroboration_score": round(self.corroboration_score, 2),
            "verdict_hint": self.verdict_hint,
            "notes": list(self.notes),
        }


class EvidenceQualityScorer:
    """Computes corroboration strength and contradiction balance over evidence items."""

    def score(self, items: list[EvidenceItemInput]) -> EvidenceQualityReport:
        if not items:
            return EvidenceQualityReport(
                total_items=0,
                supporting_count=0,
                contradicting_count=0,
                contextual_count=0,
                verified_count=0,
                distinct_domains=0,
                authoritative_count=0,
                corroboration_score=0.0,
                verdict_hint="insufficient_evidence",
                notes=["No supporting or contradicting evidence records attached."],
            )

        supp = 0
        contra = 0
        ctx = 0
        verified = 0
        auth_count = 0
        domains: set[str] = set()
        net_points = 0.0

        for item in items:
            base = EVIDENCE_TYPE_BASE_WEIGHTS.get(item.evidence_type, 0.55)
            mult = STANCE_MULTIPLIER.get(item.stance, 0.5)
            status_factor = 1.2 if item.verification_status == "verified" else 0.85
            if item.verification_status == "verified":
                verified += 1

            dom = extract_registered_domain(item.source_domain or "")
            if dom:
                domains.add(dom)
            is_auth = item.is_trusted_domain or any(
                dom.endswith(suf) for suf in AUTHORITATIVE_SUFFIXES
            )
            if is_auth:
                auth_count += 1
                status_factor += 0.25

            if item.stance == "supporting":
                supp += 1
            elif item.stance == "contradicting":
                contra += 1
            else:
                ctx += 1

            net_points += base * mult * status_factor * 22.0

        diversity_bonus = min(15.0, max(0, len(domains) - 1) * 5.0)
        raw_score = 50.0 + net_points + diversity_bonus
        clamped = round(max(0.0, min(100.0, raw_score)), 2)

        notes: list[str] = []
        if contra > supp:
            hint = "contradicted_by_evidence"
            notes.append("Contradicting evidence outweighs supporting citations.")
        elif clamped >= 75.0 and len(domains) >= 2:
            hint = "strongly_corroborated"
            notes.append("Multiple independent domains corroborate core claims.")
        elif clamped >= 55.0:
            hint = "partially_corroborated"
            notes.append("Supporting citations exist but additional diversity is recommended.")
        else:
            hint = "weak_or_contested"
            notes.append("Evidence base is weak, unverified, or contested.")

        return EvidenceQualityReport(
            total_items=len(items),
            supporting_count=supp,
            contradicting_count=contra,
            contextual_count=ctx,
            verified_count=verified,
            distinct_domains=len(domains),
            authoritative_count=auth_count,
            corroboration_score=clamped,
            verdict_hint=hint,
            notes=notes,
        )

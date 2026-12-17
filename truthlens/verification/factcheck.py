"""Publisher fact-check cross-reference registry and claim matching service."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import FactCheckReference, User
from truthlens.database.repository import BaseRepository, PageResult
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import NotFoundError, ValidationError
from truthlens.security.sanitizer import sanitize_plain_text
from truthlens.security.url_guard import assert_ssrf_safe
from truthlens.verification.normalizer import normalize_unicode_text
from truthlens.verification.similarity import (
    build_word_ngrams,
    content_tokens,
    jaccard_similarity,
    text_jaccard_similarity,
)

VERDICT_WEIGHTS: dict[str, float] = {
    "false": 30.0,
    "fabricated": 32.0,
    "mostly_false": 24.0,
    "misleading": 20.0,
    "altered_media": 26.0,
    "missing_context": 15.0,
    "unproven": 12.0,
    "satire": 18.0,
    "mostly_true": -5.0,
    "true": -10.0,
}

RATING_SYNONYMS: dict[str, str] = {
    "pants on fire": "fabricated",
    "fabricated": "fabricated",
    "false": "false",
    "fake": "false",
    "hoax": "false",
    "mostly false": "mostly_false",
    "misleading": "misleading",
    "distorted": "misleading",
    "altered": "altered_media",
    "manipulated": "altered_media",
    "missing context": "missing_context",
    "out of context": "missing_context",
    "unproven": "unproven",
    "unverified": "unproven",
    "satire": "satire",
    "mostly true": "mostly_true",
    "true": "true",
    "accurate": "true",
}


def normalize_verdict(raw_rating: str) -> str:
    """Normalize diverse fact-checker rating labels into a canonical verdict code."""
    cleaned = sanitize_plain_text(raw_rating or "", max_length=80).strip().lower()
    if not cleaned:
        return "unproven"
    if cleaned in VERDICT_WEIGHTS:
        return cleaned
    for phrase, verdict in RATING_SYNONYMS.items():
        if phrase in cleaned:
            return verdict
    return "unproven"


def compute_claim_fingerprint(claim_text: str) -> str:
    """Compute a deterministic SHA-256 fingerprint over normalized content tokens."""
    norm = normalize_unicode_text(claim_text or "").folded_text
    tokens = content_tokens(norm) or norm.split()
    canonical = " ".join(tokens)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class FactCheckMatch:
    """Matched fact-check reference with deterministic similarity and score delta."""

    reference_id: int
    claim_text: str
    normalized_verdict: str
    publisher_name: str
    publisher_domain: str
    reference_url: str
    similarity_score: float
    score_delta: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "reference_id": self.reference_id,
            "claim_text": self.claim_text,
            "normalized_verdict": self.normalized_verdict,
            "publisher_name": self.publisher_name,
            "publisher_domain": self.publisher_domain,
            "reference_url": self.reference_url,
            "similarity_score": round(self.similarity_score, 4),
            "score_delta": round(self.score_delta, 2),
        }


class FactCheckRegistryService:
    """Manages external fact-check citations and cross-references articles deterministically."""

    def __init__(self, session: Session | None = None) -> None:
        self.repo = BaseRepository(FactCheckReference, session=session)
        self.audit = AuditService(session=session)

    def register_factcheck(
        self,
        *,
        claim_text: str,
        raw_rating: str,
        publisher_name: str,
        reference_url: str,
        language: str = "en",
        actor: User | None = None,
    ) -> FactCheckReference:
        clean_claim = sanitize_plain_text(claim_text or "", max_length=1500).strip()
        if len(clean_claim) < 12:
            raise ValidationError("Claim text must be at least 12 characters long.")

        validated_url = assert_ssrf_safe(reference_url, resolve_dns=False)
        clean_pub = sanitize_plain_text(publisher_name or "", max_length=140).strip()
        if not clean_pub:
            clean_pub = validated_url.domain

        verdict = normalize_verdict(raw_rating)
        weight = VERDICT_WEIGHTS.get(verdict, 12.0)
        fp = compute_claim_fingerprint(clean_claim)

        entry = FactCheckReference(
            claim_text=clean_claim,
            claim_fingerprint=fp,
            normalized_verdict=verdict,
            raw_rating=sanitize_plain_text(raw_rating or verdict, max_length=80),
            publisher_name=clean_pub,
            publisher_domain=validated_url.domain,
            reference_url=validated_url.normalized_url,
            language=sanitize_plain_text(language or "en", max_length=16).lower() or "en",
            severity_weight=float(weight),
            is_active=True,
            added_by_id=actor.id if actor else None,
        )
        self.repo.add(entry)
        self.audit.log(
            action="factcheck.register",
            resource_type="fact_check_reference",
            resource_id=str(entry.id),
            actor=actor,
            details={"verdict": verdict, "publisher": clean_pub},
        )
        return entry

    def list_factchecks(
        self,
        *,
        verdict: str | None = None,
        publisher_domain: str | None = None,
        page: int = 1,
        per_page: int = 20,
    ) -> PageResult[FactCheckReference]:
        stmt = (
            select(FactCheckReference)
            .where(FactCheckReference.is_active.is_(True))
            .order_by(FactCheckReference.created_at.desc(), FactCheckReference.id.desc())
        )
        if verdict:
            stmt = stmt.where(FactCheckReference.normalized_verdict == verdict.strip().lower())
        if publisher_domain:
            stmt = stmt.where(
                FactCheckReference.publisher_domain == publisher_domain.strip().lower()
            )
        return self.repo.paginate(stmt, page=page, per_page=per_page)

    def deactivate_factcheck(self, reference_id: int, *, actor: User | None = None) -> None:
        entry = self.repo.get(reference_id)
        if entry is None:
            raise NotFoundError(f"FactCheckReference #{reference_id} not found.")
        entry.is_active = False
        self.repo.commit()
        self.audit.log(
            action="factcheck.deactivate",
            resource_type="fact_check_reference",
            resource_id=str(reference_id),
            actor=actor,
        )

    def match_article_claims(
        self,
        *,
        title: str,
        content: str,
        min_similarity: float = 0.25,
    ) -> list[FactCheckMatch]:
        """Cross-reference article title/content against active fact-check claims."""
        combined = normalize_unicode_text(f"{title or ''} {content or ''}").folded_text
        if not combined:
            return []

        title_fp = compute_claim_fingerprint(title or "")
        article_shingles = build_word_ngrams(content_tokens(combined), n=2)

        refs = list(
            self.repo.session.scalars(
                select(FactCheckReference).where(FactCheckReference.is_active.is_(True))
            )
        )
        matches: list[FactCheckMatch] = []
        for ref in refs:
            if ref.claim_fingerprint == title_fp:
                sim = 1.0
            else:
                ref_norm = normalize_unicode_text(ref.claim_text).folded_text
                ref_shingles = build_word_ngrams(content_tokens(ref_norm), n=2)
                sim = max(
                    jaccard_similarity(article_shingles, ref_shingles),
                    text_jaccard_similarity(title or "", ref.claim_text, ngram_size=2),
                )
            if sim >= min_similarity:
                scaled_delta = round(ref.severity_weight * min(1.0, sim * 1.4), 2)
                matches.append(
                    FactCheckMatch(
                        reference_id=ref.id,
                        claim_text=ref.claim_text,
                        normalized_verdict=ref.normalized_verdict,
                        publisher_name=ref.publisher_name,
                        publisher_domain=ref.publisher_domain,
                        reference_url=ref.reference_url,
                        similarity_score=sim,
                        score_delta=scaled_delta,
                    )
                )

        matches.sort(key=lambda m: (abs(m.score_delta), m.similarity_score), reverse=True)
        return matches

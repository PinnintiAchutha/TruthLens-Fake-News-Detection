"""Unit tests for Phase 52 evidence quality and corroboration scorer."""

from __future__ import annotations

from truthlens.verification.evidence_scorer import EvidenceItemInput, EvidenceQualityScorer


def test_evidence_quality_scorer_corroborated_vs_contradicted() -> None:
    scorer = EvidenceQualityScorer()
    assert scorer.score([]).verdict_hint == "insufficient_evidence"

    strong = scorer.score(
        [
            EvidenceItemInput(
                citation_title="WHO Bulletin 2026",
                evidence_type="official_dataset",
                stance="supporting",
                verification_status="verified",
                source_domain="who.int",
                is_trusted_domain=True,
            ),
            EvidenceItemInput(
                citation_title="Reuters Dispatch",
                evidence_type="primary_document",
                stance="supporting",
                verification_status="verified",
                source_domain="reuters.com",
                is_trusted_domain=True,
            ),
        ]
    )
    assert strong.verdict_hint == "strongly_corroborated"
    assert strong.corroboration_score >= 85.0
    assert strong.distinct_domains == 2

    contested = scorer.score(
        [
            EvidenceItemInput(
                citation_title="Official Retraction Notice",
                evidence_type="official_dataset",
                stance="contradicting",
                verification_status="verified",
                source_domain="cdc.gov",
            ),
            EvidenceItemInput(
                citation_title="Archive Refutation",
                evidence_type="archive_snapshot",
                stance="contradicting",
                verification_status="verified",
                source_domain="web.archive.org",
            ),
        ]
    )
    assert contested.verdict_hint == "contradicted_by_evidence"
    assert contested.corroboration_score < 20.0
    assert contested.to_dict()["authoritative_count"] == 1

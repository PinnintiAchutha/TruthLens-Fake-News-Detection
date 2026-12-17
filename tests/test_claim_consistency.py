"""Unit tests for Phase 43 cross-paragraph and cross-article claim consistency."""

from __future__ import annotations

from truthlens.verification.claim_consistency import ClaimConsistencyAnalyzer


def test_internal_polarity_and_numeric_contradiction() -> None:
    analyzer = ClaimConsistencyAnalyzer()
    report = analyzer.analyze_article(
        title="Parliament approved 500 million transit grant",
        content=(
            "Parliament never approved the transit grant according to committee minutes. "
            "Regional officials confirmed 250 million transit grant funding remains pending."
        ),
    )
    kinds = {c.conflict_type for c in report.conflicts}
    assert "polarity_flip" in kinds
    assert "numeric_discrepancy" in kinds
    assert report.risk_score >= 25.0
    assert report.consistency_score < 70.0
    assert report.to_dict()["conflict_count"] >= 2


def test_cross_article_comparison_detects_discrepancy_and_agreement() -> None:
    analyzer = ClaimConsistencyAnalyzer()
    consistent = analyzer.compare_articles(
        [
            (
                "Central bank holds rates steady",
                "Policymakers voted unanimously to hold benchmark interest rates at 4.5%.",
            ),
            (
                "Central bank keeps benchmark rates unchanged",
                "Officials confirmed benchmark interest rates remain at 4.5%.",
            ),
        ]
    )
    assert consistent.conflicts == []
    assert consistent.consistency_score == 100.0

    conflicting = analyzer.compare_articles(
        [
            (
                "Vaccine shipment arrived safely",
                "Health ministry confirmed 120000 vaccine doses arrived at northern clinics.",
            ),
            (
                "Vaccine shipment denied by ministry",
                "Health ministry denied 450000 vaccine doses arrived at northern clinics.",
            ),
        ]
    )
    assert len(conflicting.conflicts) >= 1
    assert conflicting.risk_score > 0.0

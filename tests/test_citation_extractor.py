"""Unit tests for deterministic citation, quote, statistic, and attribution extractor."""

from __future__ import annotations

from truthlens.verification.citations import CitationAttributionExtractor


def test_citation_extractor_rewards_primary_sources_and_attributions() -> None:
    extractor = CitationAttributionExtractor()
    article = (
        "According to the World Health Organization report published in "
        "https://www.who.int/news/2026-report and DOI 10.1038/s41586-026-0001-2, "
        "vaccination coverage rose by 14.5% across 42 regions. "
        '"Regional clinics expanded cold-chain capacity," the director stated.'
    )
    report = extractor.analyze(article)

    assert len(report.quotes) == 1
    assert any(c.kind == "doi" for c in report.citations)
    assert any(c.kind == "url" and c.is_official_tld for c in report.citations)
    assert report.unattributed_statistics_count == 0
    assert report.credibility_bonus >= 12.0
    assert report.risk_score == 0.0
    assert report.to_dict()["citations_count"] >= 2


def test_citation_extractor_flags_anonymous_hedging_and_unattributed_stats() -> None:
    extractor = CitationAttributionExtractor()
    article = (
        "Anonymous sources say 98.7% of insiders expect total collapse tomorrow. "
        "Rumor has it that 400 million accounts were frozen overnight. "
        "Many people are saying officials hid the truth from voters. "
        "Unconfirmed reports indicate 75 percent of branches closed."
    )
    report = extractor.analyze(article)

    assert len(report.anonymous_hedges) >= 3
    assert report.unattributed_statistics_count >= 3
    assert report.risk_score >= 30.0
    assert report.credibility_bonus == 0.0
    assert extractor.analyze("").risk_score == 0.0

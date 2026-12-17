"""Unit tests for Phase 48 author byline credibility analyzer."""

from __future__ import annotations

from truthlens.verification.author_credibility import AuthorCredibilityAnalyzer


def test_author_credibility_named_wire_generic_and_missing() -> None:
    analyzer = AuthorCredibilityAnalyzer()

    named = analyzer.analyze(
        declared_author=None,
        content="By Elena Rostova\nContact: elena@reuters.com for corrections.",
        source_domain="www.reuters.com",
    )
    assert named.resolved_author == "Elena Rostova"
    assert named.extracted_from_text is True
    assert named.byline_kind == "named_individual"
    assert named.email_matches_source_domain is True
    assert named.credibility_score >= 85.0

    wire = analyzer.analyze(declared_author="Associated Press", content="Report details.")
    assert wire.byline_kind == "wire_agency"
    assert wire.risk_score == 0.0

    generic = analyzer.analyze(declared_author="Admin", content="Posted today.")
    assert generic.byline_kind == "generic_desk"
    assert generic.risk_score >= 14.0

    missing = analyzer.analyze(declared_author="", content="No byline at all.")
    assert missing.byline_kind == "missing"
    assert missing.risk_score >= 18.0
    assert missing.to_dict()["byline_kind"] == "missing"

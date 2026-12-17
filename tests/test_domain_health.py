"""Unit tests for Phase 41 domain lexical and typosquatting analyzer."""

from __future__ import annotations

from truthlens.verification.domain_health import DomainHealthAnalyzer, damerau_levenshtein


def test_damerau_levenshtein_and_typosquatting() -> None:
    assert damerau_levenshtein("reuters", "reutres") == 1
    assert damerau_levenshtein("bbc", "bbc") == 0

    analyzer = DomainHealthAnalyzer()
    trusted = analyzer.analyze("www.reuters.com")
    assert trusted.risk_score == 0.0
    assert trusted.typosquat_target is None

    typo = analyzer.analyze("reutres.com")
    assert typo.typosquat_target == "reuters.com"
    assert typo.edit_distance == 1
    assert typo.risk_score >= 28.0

    impersonator = analyzer.analyze("reuters-breaking-news-247.xyz")
    assert impersonator.has_suspicious_tld is True
    assert impersonator.hyphen_count == 3
    assert impersonator.impersonation_brand_match == "reuters.com"
    assert impersonator.risk_score >= 40.0
    assert impersonator.to_dict()["has_suspicious_tld"] is True

    puny = analyzer.analyze("xn--reutrs-9ya.com")
    assert puny.is_punycode is True
    assert puny.risk_score >= 22.0

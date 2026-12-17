"""Unit tests for Phase 47 URL forensics analyzer."""

from __future__ import annotations

from truthlens.verification.url_forensics import URLForensicsAnalyzer, shannon_entropy


def test_url_forensics_clean_vs_deceptive() -> None:
    assert shannon_entropy("") == 0.0
    analyzer = URLForensicsAnalyzer()

    clean = analyzer.analyze("https://www.reuters.com/world/europe/budget-vote-2026-06-15/")
    assert clean.risk_score == 0.0
    assert clean.brand_in_subdomain_or_path is None

    spoofed = analyzer.analyze(
        "https://reuters.news.verify.badhost.xyz/shocking-leaked-exposed/payload.zip?a=1&b=2&c=3&d=4&e=5&f=6"
    )
    assert spoofed.brand_in_subdomain_or_path == "reuters"
    assert spoofed.suspicious_extension == ".zip"
    assert spoofed.has_suspicious_tld is True
    assert spoofed.subdomain_depth >= 3
    assert spoofed.risk_score >= 55.0
    assert spoofed.to_dict()["suspicious_extension"] == ".zip"

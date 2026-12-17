"""Unit tests for Phase 59 domain lifecycle and TLD risk heuristics."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from truthlens.sources.domain_age_heuristics import DomainLifecycleAnalyzer


def test_domain_lifecycle_analyzer() -> None:
    analyzer = DomainLifecycleAnalyzer()
    ref = datetime(2026, 6, 15, tzinfo=UTC)

    mature = analyzer.analyze(
        "https://www.who.int",
        registered_at=ref - timedelta(days=3650),
        has_https=True,
        reference_now=ref,
    )
    assert mature.tld_tier == "authoritative"
    assert mature.is_newly_registered is False
    assert mature.risk_score == 0.0

    risky = analyzer.analyze(
        "daily-truth-alerts.blogspot.xyz",
        registered_at=ref - timedelta(days=12),
        has_https=False,
        whois_privacy_redacted=True,
        reference_now=ref,
    )
    assert risky.is_newly_registered is True
    assert risky.is_user_hosted_platform is True
    assert risky.risk_score >= 50.0
    assert risky.to_dict()["tld_tier"] == "high_risk"

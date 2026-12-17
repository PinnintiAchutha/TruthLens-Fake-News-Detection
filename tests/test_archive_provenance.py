"""Unit tests for Phase 39 archive snapshot parsing and URL provenance analysis."""

from __future__ import annotations

from datetime import UTC, datetime

from truthlens.verification.archive import ArchiveProvenanceAnalyzer, canonicalize_url


def test_canonicalize_url_strips_tracking_and_normalizes() -> None:
    info = canonicalize_url(
        "HTTPS://www.Reuters.com/world/article-1/?utm_source=x&fbclid=123&page=2&a=1#frag"
    )
    assert info.domain == "reuters.com"
    assert info.canonical_url == "https://reuters.com/world/article-1?a=1&page=2"
    assert info.stripped_tracking_params == ("fbclid", "utm_source")
    assert info.path_depth == 2
    assert len(info.canonical_hash) == 64


def test_archive_provenance_wayback_and_redirect_risk() -> None:
    analyzer = ArchiveProvenanceAnalyzer()

    wb = analyzer.analyze(
        "https://web.archive.org/web/20230510123000/https://example.org/news/item",
        claimed_published_at=datetime(2026, 1, 10, tzinfo=UTC),
    )
    assert wb.is_archive_snapshot is True
    assert wb.archive_provider == "wayback_machine"
    assert wb.embedded_domain == "example.org"
    assert wb.snapshot_timestamp == datetime(2023, 5, 10, 12, 30, tzinfo=UTC)
    assert wb.risk_score >= 18.0
    assert wb.to_dict()["archive_provider"] == "wayback_machine"

    short = analyzer.analyze(
        "https://bit.ly/3abc?url=https://bad.xyz/page&utm_source=a&utm_medium=b&utm_campaign=c&fbclid=1"
    )
    assert short.is_shortener is True
    assert short.redirect_chain_risk is True
    assert short.risk_score >= 30.0

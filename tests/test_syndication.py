"""Unit tests for Phase 56 wire syndication and uncredited reprint detector."""

from __future__ import annotations

from truthlens.news.syndication import WireSyndicationAnalyzer


def test_wire_syndication_and_uncredited_reprint() -> None:
    analyzer = WireSyndicationAnalyzer()
    wire_text = (
        "GENEVA — Health ministers signed a cross-border vaccine cold-chain pact on Tuesday "
        "covering forty regional logistics hubs across three continents."
    )

    credited = analyzer.analyze(
        content=wire_text + " (Reuters)",
        author="Reuters",
        reference_wire_texts=[wire_text],
    )
    assert credited.is_wire_syndicated is True
    assert credited.dateline_location == "GENEVA"
    assert credited.is_likely_uncredited_reprint is False

    pirated = analyzer.analyze(
        content=wire_text,
        author="Staff",
        reference_wire_texts=[wire_text],
    )
    assert pirated.is_likely_uncredited_reprint is True
    assert pirated.max_source_overlap == 1.0
    assert pirated.to_dict()["is_likely_uncredited_reprint"] is True

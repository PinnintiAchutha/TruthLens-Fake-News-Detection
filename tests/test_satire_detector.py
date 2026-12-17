"""Unit tests for Phase 50 satire, parody, and opinion detector."""

from __future__ import annotations

from truthlens.verification.satire_detector import SatireOpinionDetector


def test_satire_and_opinion_classification() -> None:
    detector = SatireOpinionDetector()

    satire = detector.analyze(
        title="Area Man Confidently Explains Tax Code Using Napkin",
        content="This parody article is satire and not intended to be taken seriously.",
        source_domain="www.theonion.com",
    )
    assert satire.classification == "satire"
    assert satire.is_known_satire_domain is True
    assert satire.satire_confidence >= 0.85

    opinion = detector.analyze(
        title="Opinion: Why regional transit needs dedicated funding",
        content="In my view, municipal bonds offer the cleanest financing path.",
        source_domain="reuters.com",
    )
    assert opinion.classification == "opinion"
    assert "opinion" in opinion.opinion_signals

    news = detector.analyze(
        title="Central bank publishes quarterly inflation report",
        content="Consumer prices rose 2.1% year over year in May.",
        source_domain="reuters.com",
    )
    assert news.classification == "straight_news"
    assert news.to_dict()["classification"] == "straight_news"

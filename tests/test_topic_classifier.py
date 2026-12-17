"""Unit tests for Phase 58 deterministic topic and beat classifier."""

from __future__ import annotations

from truthlens.news.topic_classifier import TopicBeatClassifier


def test_topic_beat_classifier_multi_label() -> None:
    clf = TopicBeatClassifier()

    res = clf.classify(
        title="Central bank raises interest rate amid inflation risks",
        content="Lawmakers in parliament debated fiscal tariff policy and currency reserves.",
    )
    assert res.primary_topic == "finance_economy"
    assert "politics" in res.assigned_topics
    assert "inflation" in res.matched_terms["finance_economy"]
    assert res.to_dict()["primary_topic"] == "finance_economy"

    general = clf.classify(title="Local bakery wins prize", content="Residents celebrated.")
    assert general.primary_topic == "general"

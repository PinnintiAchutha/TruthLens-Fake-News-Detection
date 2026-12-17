"""Unit tests for Phase 61 automated source watchlist evaluator."""

from __future__ import annotations

from truthlens.sources.watchlist import DomainObservation, SourceWatchlistEvaluator


def test_source_watchlist_evaluator_flags_spikes_and_typosquats() -> None:
    evaluator = SourceWatchlistEvaluator()
    alerts = evaluator.evaluate(
        [
            DomainObservation(
                domain="www.reuters.com",
                recent_article_count=4,
                baseline_article_count=5.0,
                recent_avg_suspicion=14.0,
                baseline_avg_suspicion=12.0,
            ),
            DomainObservation(
                domain="reutres-live.example",
                recent_article_count=12,
                baseline_article_count=2.0,
                recent_avg_suspicion=72.0,
                baseline_avg_suspicion=30.0,
                typosquat_similarity=0.88,
            ),
        ]
    )
    assert len(alerts) == 1
    assert alerts[0].domain == "reutres-live.example"
    assert alerts[0].severity == "critical"
    assert alerts[0].to_dict()["risk_index"] >= 60.0

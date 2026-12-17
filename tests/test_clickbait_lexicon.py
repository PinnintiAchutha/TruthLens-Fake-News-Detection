"""Unit tests for Phase 40 clickbait, urgency, and hoax lexicon analyzer."""

from __future__ import annotations

from truthlens.verification.clickbait_lexicon import ClickbaitLexiconAnalyzer


def test_clickbait_lexicon_title_multiplier_and_categories() -> None:
    analyzer = ClickbaitLexiconAnalyzer()

    hoax = analyzer.analyze(
        title="You won't believe this miracle cure — doctors hate this!",
        content=(
            "Share this before it gets deleted and double your money in 3 days "
            "with risk-free returns. Wake up people!"
        ),
    )
    assert hoax.title_hit_count >= 2
    assert hoax.total_score >= 40.0
    assert "health_hoax" in hoax.category_scores
    assert "financial_scam" in hoax.category_scores
    assert hoax.dominant_category is not None
    assert hoax.to_dict()["hit_count"] >= 4


def test_clickbait_lexicon_neutral_reporting_scores_zero() -> None:
    analyzer = ClickbaitLexiconAnalyzer()
    neutral = analyzer.analyze(
        title="Parliament approves municipal transit budget for 2027",
        content=(
            "Lawmakers voted 142 to 68 to fund regional rail upgrades and station accessibility."
        ),
    )
    assert neutral.hits == []
    assert neutral.total_score == 0.0
    assert neutral.dominant_category is None

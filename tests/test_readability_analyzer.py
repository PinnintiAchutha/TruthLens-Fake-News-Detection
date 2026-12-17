"""Unit tests for Phase 44 readability, lexical diversity, and stylistic burst analyzer."""

from __future__ import annotations

from truthlens.verification.readability import ReadabilityAnalyzer, estimate_syllables


def test_syllable_estimation_and_editorial_baseline() -> None:
    assert estimate_syllables("cat") == 1
    assert estimate_syllables("verification") >= 4

    analyzer = ReadabilityAnalyzer()
    editorial = analyzer.analyze(
        "The independent fiscal commission released its quarterly assessment on Wednesday. "
        "Economists noted that municipal infrastructure investments strengthened regional "
        "employment across twelve industrial corridors during the spring quarter."
    )
    assert editorial.word_count >= 25
    assert editorial.type_token_ratio >= 0.75
    assert editorial.risk_score == 0.0
    assert editorial.to_dict()["sentence_count"] == 2


def test_readability_flags_sensationalism_repetition_and_boilerplate() -> None:
    analyzer = ReadabilityAnalyzer()
    spam = (
        "SHOCKING TRUTH NOW!! BUY NOW AND SUBSCRIBE NOW!! "
        "FAKE MEDIA LIES EVERY DAY!! CLICK THE LINK BELOW!! "
        "SHOCKING TRUTH NOW!! SHARE WITH EVERYONE!! "
        "SHOCKING TRUTH NOW!! LIKE AND SUBSCRIBE!!"
    )
    prof = analyzer.analyze(spam)
    assert prof.uppercase_word_ratio >= 0.5
    assert prof.burst_punctuation_count >= 4
    assert len(prof.boilerplate_hits) >= 3
    assert prof.risk_score >= 30.0
    assert analyzer.analyze("").word_count == 0

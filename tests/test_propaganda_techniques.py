"""Unit tests for Phase 49 propaganda and rhetorical manipulation detector."""

from __future__ import annotations

from truthlens.verification.propaganda_techniques import PropagandaTechniqueDetector


def test_propaganda_detector_flags_manipulation_and_ignores_neutral() -> None:
    detector = PropagandaTechniqueDetector()

    manipulative = detector.analyze(
        "Everyone knows that the corrupt cabal secretly orchestrated by insiders will cause "
        "total collapse before it's too late. Either you support this bill or you do not."
    )
    assert len(manipulative.matches) >= 3
    assert "fear_appeal" in manipulative.techniques_detected
    assert "name_calling_loaded" in manipulative.techniques_detected
    assert manipulative.risk_score >= 30.0
    assert manipulative.to_dict()["match_count"] >= 3

    neutral = detector.analyze(
        "Municipal auditors published the annual procurement ledger and invited public comment."
    )
    assert neutral.matches == []
    assert neutral.risk_score == 0.0

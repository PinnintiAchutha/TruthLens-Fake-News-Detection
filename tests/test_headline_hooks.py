"""Unit tests for Phase 51 headline hook and exaggeration analyzer."""

from __future__ import annotations

from truthlens.verification.headline_hooks import HeadlineHookAnalyzer


def test_headline_hooks_sensational_vs_editorial() -> None:
    analyzer = HeadlineHookAnalyzer()

    hook = analyzer.analyze(
        "WARNING: SHOCKING BOMBSHELL 100% proves everything will collapse?!"
    )
    assert hook.all_caps_words >= 3
    assert hook.exclamation_count >= 1
    assert len(hook.superlative_hits) >= 2
    assert len(hook.absolutist_hits) >= 1
    assert hook.has_imperative_hook is True
    assert hook.risk_score >= 45.0

    q_head = analyzer.analyze("Did secret regulators hide the memo?")
    assert q_head.is_betteridge_question is True

    plain = analyzer.analyze("City council adopts annual water conservation budget")
    assert plain.risk_score == 0.0
    assert plain.to_dict()["warnings"] == []

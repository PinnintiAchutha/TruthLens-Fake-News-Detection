"""Unit tests for Phase 54 multi-audience explanation template formatter."""

from __future__ import annotations

from truthlens.verification.explanation_templates import ExplanationTemplateFormatter


def test_explanation_templates_for_all_audiences() -> None:
    fmt = ExplanationTemplateFormatter()
    details = [
        {
            "rule_code": "SUSPICIOUS_KEYWORDS",
            "rule_name": "Suspicious Keyword Match",
            "triggered": True,
            "score_delta": 18.0,
            "explanation": "Matched 2 suspicious phrases.",
        },
        {
            "rule_code": "DOMAIN_WHITELIST",
            "rule_name": "Trusted Domain",
            "triggered": False,
            "score_delta": 0.0,
            "explanation": "Not whitelisted.",
        },
    ]

    for audience in ("analyst", "executive", "public"):
        out = fmt.format_for_audience(
            audience=audience,
            title="Test Article Headline",
            suspicion_score=48.0,
            assessment="Medium suspicion",
            rule_details=details,
            indicators=["Matched 2 suspicious phrases"],
        )
        assert out.audience == audience
        assert len(out.bullet_points) >= 1
        assert "zero AI/ML" in out.disclaimer
        assert out.to_dict()["audience"] == audience

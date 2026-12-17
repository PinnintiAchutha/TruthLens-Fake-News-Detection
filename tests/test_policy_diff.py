"""Unit tests for Phase 53 policy diff and impact simulator."""

from __future__ import annotations

from truthlens.verification.policy_diff import (
    ArticleRuleVector,
    PolicyImpactSimulator,
    PolicyProfileSnapshot,
)


def test_policy_diff_and_reclassification_simulation() -> None:
    base = PolicyProfileSnapshot(
        slug="balanced",
        low_max=29.99,
        medium_max=59.99,
        rule_weights={"SUSPICIOUS_KEYWORDS": 15.0, "DOMAIN_WHITELIST": -20.0},
    )
    strict = PolicyProfileSnapshot(
        slug="strict",
        low_max=24.99,
        medium_max=49.99,
        rule_weights={"SUSPICIOUS_KEYWORDS": 30.0, "DOMAIN_WHITELIST": -15.0},
    )
    articles = [
        ArticleRuleVector(
            article_id=1,
            title="Sensational Miracle Cure",
            rule_factors={"SUSPICIOUS_KEYWORDS": 1.0, "DOMAIN_WHITELIST": 0.0},
        ),
        ArticleRuleVector(
            article_id=2,
            title="Trusted Reuters Dispatch",
            rule_factors={"SUSPICIOUS_KEYWORDS": 0.0, "DOMAIN_WHITELIST": 1.0},
        ),
    ]

    sim = PolicyImpactSimulator()
    diff = sim.compare_policies(baseline=base, candidate=strict, articles=articles)
    assert diff.articles_simulated == 2
    assert diff.reclassified_count == 1
    assert diff.reclassifications[0]["to_assessment"] == "High suspicion"
    assert diff.to_dict()["weight_changes"]["SUSPICIOUS_KEYWORDS"] == {"from": 15.0, "to": 30.0}

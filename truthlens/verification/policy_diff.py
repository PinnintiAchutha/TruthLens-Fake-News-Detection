"""Deterministic verification policy diff & sensitivity simulator."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class PolicyProfileSnapshot:
    """Comparable snapshot of a verification policy's thresholds and rule weights."""

    slug: str
    low_max: float
    medium_max: float
    baseline_score: float = 20.0
    rule_weights: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ArticleRuleVector:
    """Pre-computed per-rule trigger ratios [0..1] for fast policy what-if simulation."""

    article_id: int
    title: str
    rule_factors: dict[str, float]


@dataclass(slots=True)
class PolicyDiffReport:
    """Comparison of threshold shifts, weight deltas, and reclassified articles."""

    from_slug: str
    to_slug: str
    threshold_changes: dict[str, tuple[float, float]]
    weight_changes: dict[str, tuple[float, float]]
    articles_simulated: int
    reclassified_count: int
    avg_score_shift: float
    reclassifications: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "from_slug": self.from_slug,
            "to_slug": self.to_slug,
            "threshold_changes": {
                k: {"from": v[0], "to": v[1]} for k, v in self.threshold_changes.items()
            },
            "weight_changes": {
                k: {"from": v[0], "to": v[1]} for k, v in self.weight_changes.items()
            },
            "articles_simulated": self.articles_simulated,
            "reclassified_count": self.reclassified_count,
            "avg_score_shift": round(self.avg_score_shift, 2),
            "reclassifications": list(self.reclassifications),
        }


def classify_score(score: float, *, low_max: float, medium_max: float) -> str:
    if score <= low_max:
        return "Low suspicion"
    if score <= medium_max:
        return "Medium suspicion"
    return "High suspicion"


class PolicyImpactSimulator:
    """Simulates score and assessment shifts when switching verification policies."""

    def score_article(
        self, article: ArticleRuleVector, policy: PolicyProfileSnapshot
    ) -> float:
        total = policy.baseline_score
        for code, factor in article.rule_factors.items():
            total += policy.rule_weights.get(code, 0.0) * factor
        return round(max(0.0, min(100.0, total)), 2)

    def compare_policies(
        self,
        *,
        baseline: PolicyProfileSnapshot,
        candidate: PolicyProfileSnapshot,
        articles: list[ArticleRuleVector],
    ) -> PolicyDiffReport:
        threshold_changes: dict[str, tuple[float, float]] = {}
        if baseline.low_max != candidate.low_max:
            threshold_changes["low_max"] = (baseline.low_max, candidate.low_max)
        if baseline.medium_max != candidate.medium_max:
            threshold_changes["medium_max"] = (baseline.medium_max, candidate.medium_max)
        if baseline.baseline_score != candidate.baseline_score:
            threshold_changes["baseline_score"] = (
                baseline.baseline_score,
                candidate.baseline_score,
            )

        all_codes = sorted(set(baseline.rule_weights) | set(candidate.rule_weights))
        weight_changes: dict[str, tuple[float, float]] = {}
        for code in all_codes:
            w1 = baseline.rule_weights.get(code, 0.0)
            w2 = candidate.rule_weights.get(code, 0.0)
            if w1 != w2:
                weight_changes[code] = (w1, w2)

        reclassifications: list[dict[str, Any]] = []
        shifts: list[float] = []
        for art in articles:
            s1 = self.score_article(art, baseline)
            s2 = self.score_article(art, candidate)
            shifts.append(s2 - s1)
            a1 = classify_score(s1, low_max=baseline.low_max, medium_max=baseline.medium_max)
            a2 = classify_score(s2, low_max=candidate.low_max, medium_max=candidate.medium_max)
            if a1 != a2:
                reclassifications.append(
                    {
                        "article_id": art.article_id,
                        "title": art.title,
                        "from_score": s1,
                        "to_score": s2,
                        "from_assessment": a1,
                        "to_assessment": a2,
                    }
                )

        avg_shift = sum(shifts) / len(shifts) if shifts else 0.0
        return PolicyDiffReport(
            from_slug=baseline.slug,
            to_slug=candidate.slug,
            threshold_changes=threshold_changes,
            weight_changes=weight_changes,
            articles_simulated=len(articles),
            reclassified_count=len(reclassifications),
            avg_score_shift=round(avg_shift, 2),
            reclassifications=reclassifications,
        )

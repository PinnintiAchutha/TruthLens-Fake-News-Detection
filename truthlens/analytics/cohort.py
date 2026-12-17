"""Time-cohort verification drift and domain retention cohort analytics."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import NewsArticle, VerificationResult


@dataclass(frozen=True, slots=True)
class WeeklyCohortBucket:
    """Single ISO-week cohort aggregate of verified articles."""

    cohort_label: str
    article_count: int
    avg_suspicion_score: float
    high_suspicion_rate: float
    distinct_domains: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "cohort_label": self.cohort_label,
            "article_count": self.article_count,
            "avg_suspicion_score": round(self.avg_suspicion_score, 2),
            "high_suspicion_rate": round(self.high_suspicion_rate, 3),
            "distinct_domains": self.distinct_domains,
        }


@dataclass(slots=True)
class CohortAnalyticsReport:
    """Weekly cohort metrics and suspicion drift direction."""

    window_days: int
    total_results: int
    cohorts: list[WeeklyCohortBucket] = field(default_factory=list)
    score_drift_delta: float = 0.0
    repeat_domain_retention_rate: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "window_days": self.window_days,
            "total_results": self.total_results,
            "score_drift_delta": round(self.score_drift_delta, 2),
            "repeat_domain_retention_rate": round(self.repeat_domain_retention_rate, 3),
            "cohorts": [c.to_dict() for c in self.cohorts],
        }


class CohortAnalyticsService:
    """Computes weekly verification cohorts and domain retention analytics."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def compute_weekly_cohorts(
        self,
        *,
        window_days: int = 90,
        reference_now: datetime | None = None,
    ) -> CohortAnalyticsReport:
        now = (reference_now or datetime.now(UTC)).astimezone(UTC)
        cutoff = now - timedelta(days=window_days)

        rows = self.session.execute(
            select(VerificationResult, NewsArticle.source_domain)
            .join(NewsArticle, VerificationResult.article_id == NewsArticle.id)
            .where(VerificationResult.created_at >= cutoff)
            .order_by(VerificationResult.created_at.asc())
        ).all()

        if not rows:
            return CohortAnalyticsReport(window_days=window_days, total_results=0)

        buckets: dict[str, list[tuple[float, str, str | None]]] = defaultdict(list)
        domain_weeks: dict[str, set[str]] = defaultdict(set)

        for res, dom in rows:
            ts = res.created_at
            if ts is None:
                continue
            ts_utc = ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)
            iso_year, iso_week, _ = ts_utc.isocalendar()
            label = f"{iso_year}-W{iso_week:02d}"
            buckets[label].append((float(res.suspicion_score), res.assessment, dom))
            if dom:
                domain_weeks[dom].add(label)

        cohorts: list[WeeklyCohortBucket] = []
        for label in sorted(buckets.keys()):
            items = buckets[label]
            avg_sc = sum(s for s, _, _ in items) / len(items)
            high_ct = sum(1 for _, a, _ in items if a == "High suspicion")
            doms = {d for _, _, d in items if d}
            cohorts.append(
                WeeklyCohortBucket(
                    cohort_label=label,
                    article_count=len(items),
                    avg_suspicion_score=round(avg_sc, 2),
                    high_suspicion_rate=round(high_ct / len(items), 3),
                    distinct_domains=len(doms),
                )
            )

        drift = 0.0
        if len(cohorts) >= 2:
            drift = round(
                cohorts[-1].avg_suspicion_score - cohorts[0].avg_suspicion_score,
                2,
            )

        total_doms = len(domain_weeks)
        repeat_doms = sum(1 for wks in domain_weeks.values() if len(wks) >= 2)
        retention = round(repeat_doms / total_doms, 3) if total_doms else 0.0

        return CohortAnalyticsReport(
            window_days=window_days,
            total_results=len(rows),
            cohorts=cohorts,
            score_drift_delta=drift,
            repeat_domain_retention_rate=retention,
        )

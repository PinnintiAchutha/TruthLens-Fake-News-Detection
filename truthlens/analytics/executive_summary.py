"""Weekly and monthly executive KPI digest builder with period-over-period deltas."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import NewsArticle, VerificationResult


@dataclass(frozen=True, slots=True)
class PeriodKPIs:
    """Verification volume, risk distribution, and latency KPIs for a time window."""

    articles_verified: int
    avg_suspicion_score: float
    high_suspicion_count: int
    high_suspicion_share: float
    avg_execution_ms: float
    distinct_domains: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "articles_verified": self.articles_verified,
            "avg_suspicion_score": round(self.avg_suspicion_score, 2),
            "high_suspicion_count": self.high_suspicion_count,
            "high_suspicion_share": round(self.high_suspicion_share, 3),
            "avg_execution_ms": round(self.avg_execution_ms, 2),
            "distinct_domains": self.distinct_domains,
        }


@dataclass(slots=True)
class ExecutiveDigest:
    """Period-over-period executive verification briefing."""

    period_days: int
    current: PeriodKPIs
    previous: PeriodKPIs
    volume_delta: int
    avg_score_delta: float
    highlights: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "period_days": self.period_days,
            "current": self.current.to_dict(),
            "previous": self.previous.to_dict(),
            "volume_delta": self.volume_delta,
            "avg_score_delta": round(self.avg_score_delta, 2),
            "highlights": list(self.highlights),
        }


class ExecutiveSummaryService:
    """Generates period-over-period KPI digests for leadership dashboards."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def _window_kpis(self, start: datetime, end: datetime) -> PeriodKPIs:
        rows = self.session.execute(
            select(VerificationResult, NewsArticle.source_domain)
            .join(NewsArticle, VerificationResult.article_id == NewsArticle.id)
            .where(VerificationResult.created_at >= start, VerificationResult.created_at < end)
        ).all()

        if not rows:
            return PeriodKPIs(0, 0.0, 0, 0.0, 0.0, 0)

        scores = [float(r.suspicion_score) for r, _ in rows]
        execs = [float(r.execution_ms) for r, _ in rows]
        high = sum(1 for r, _ in rows if r.assessment == "High suspicion")
        doms = {d for _, d in rows if d}
        return PeriodKPIs(
            articles_verified=len(rows),
            avg_suspicion_score=round(sum(scores) / len(scores), 2),
            high_suspicion_count=high,
            high_suspicion_share=round(high / len(rows), 3),
            avg_execution_ms=round(sum(execs) / len(execs), 2),
            distinct_domains=len(doms),
        )

    def build_digest(
        self,
        *,
        period_days: int = 7,
        reference_now: datetime | None = None,
    ) -> ExecutiveDigest:
        now = (reference_now or datetime.now(UTC)).astimezone(UTC)
        cur_start = now - timedelta(days=period_days)
        prev_start = cur_start - timedelta(days=period_days)

        cur = self._window_kpis(cur_start, now + timedelta(seconds=1))
        prev = self._window_kpis(prev_start, cur_start)

        vol_delta = cur.articles_verified - prev.articles_verified
        score_delta = round(cur.avg_suspicion_score - prev.avg_suspicion_score, 2)

        highlights = [
            (
                f"Verified {cur.articles_verified} article(s) in the last {period_days} days "
                f"({vol_delta:+d} vs prior period)."
            ),
            (
                f"Average suspicion score is {cur.avg_suspicion_score:.1f} "
                f"({score_delta:+.1f} vs prior period)."
            ),
        ]
        if cur.high_suspicion_count > 0:
            highlights.append(
                f"{cur.high_suspicion_count} article(s) ({cur.high_suspicion_share:.0%}) "
                "triggered High suspicion."
            )

        return ExecutiveDigest(
            period_days=period_days,
            current=cur,
            previous=prev,
            volume_delta=vol_delta,
            avg_score_delta=score_delta,
            highlights=highlights,
        )

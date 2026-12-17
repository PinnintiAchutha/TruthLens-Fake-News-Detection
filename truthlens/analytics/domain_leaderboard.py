"""Publisher reliability and high-risk domain leaderboard aggregator."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from truthlens.database.models import NewsArticle, VerificationResult


@dataclass(frozen=True, slots=True)
class DomainLeaderboardEntry:
    """Aggregated verification volume and average suspicion score for a domain."""

    domain: str
    article_count: int
    avg_suspicion_score: float
    high_suspicion_count: int
    high_suspicion_rate: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "article_count": self.article_count,
            "avg_suspicion_score": round(self.avg_suspicion_score, 2),
            "high_suspicion_count": self.high_suspicion_count,
            "high_suspicion_rate": round(self.high_suspicion_rate, 3),
        }


class DomainLeaderboardService:
    """Produces top reliable and top high-risk domain leaderboards from DB results."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def get_leaderboard(
        self, *, min_articles: int = 1, limit: int = 20, highest_risk_first: bool = True
    ) -> list[DomainLeaderboardEntry]:
        high_expr = func.sum(
            case((VerificationResult.assessment == "High suspicion", 1), else_=0)
        )
        avg_expr = func.avg(VerificationResult.suspicion_score)
        cnt_expr = func.count(VerificationResult.id)

        stmt = (
            select(
                NewsArticle.source_domain,
                cnt_expr,
                avg_expr,
                high_expr,
            )
            .join(VerificationResult, VerificationResult.article_id == NewsArticle.id)
            .where(NewsArticle.source_domain.is_not(None))
            .group_by(NewsArticle.source_domain)
            .having(cnt_expr >= max(1, min_articles))
            .order_by(avg_expr.desc() if highest_risk_first else avg_expr.asc())
            .limit(max(1, min(100, limit)))
        )

        entries: list[DomainLeaderboardEntry] = []
        for dom, cnt, avg_sc, high_ct in self.session.execute(stmt).all():
            c_int = int(cnt or 0)
            h_int = int(high_ct or 0)
            entries.append(
                DomainLeaderboardEntry(
                    domain=str(dom),
                    article_count=c_int,
                    avg_suspicion_score=round(float(avg_sc or 0.0), 2),
                    high_suspicion_count=h_int,
                    high_suspicion_rate=round(h_int / max(1, c_int), 3),
                )
            )
        return entries

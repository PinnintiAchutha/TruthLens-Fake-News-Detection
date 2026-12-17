"""Pandas and NumPy analytics service powering Chart.js dashboards."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

import numpy as np
import pandas as pd
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    BlockedDomain,
    DuplicateRecord,
    NewsArticle,
    NewsCategory,
    SuspiciousKeyword,
    TrustedDomain,
    User,
    VerificationResult,
)


class AnalyticsService:
    """Computes deterministic dashboard KPIs and Chart.js-ready time-series/breakdowns."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def get_dashboard_summary(self) -> dict[str, Any]:
        """Compute overall counts, mean/median suspicion scores, and chart datasets."""
        total_articles = int(
            self.session.scalar(select(func.count()).select_from(NewsArticle)) or 0
        )
        total_verifications = int(
            self.session.scalar(select(func.count()).select_from(VerificationResult)) or 0
        )
        total_users = int(self.session.scalar(select(func.count()).select_from(User)) or 0)
        trusted_count = int(
            self.session.scalar(
                select(func.count()).select_from(TrustedDomain).where(TrustedDomain.is_active.is_(True))
            )
            or 0
        )
        blocked_count = int(
            self.session.scalar(
                select(func.count()).select_from(BlockedDomain).where(BlockedDomain.is_active.is_(True))
            )
            or 0
        )
        keyword_count = int(
            self.session.scalar(
                select(func.count())
                .select_from(SuspiciousKeyword)
                .where(SuspiciousKeyword.is_active.is_(True))
            )
            or 0
        )
        duplicate_count = int(
            self.session.scalar(select(func.count()).select_from(DuplicateRecord)) or 0
        )
        flagged_count = int(
            self.session.scalar(
                select(func.count())
                .select_from(NewsArticle)
                .where(NewsArticle.moderation_status == "flagged")
            )
            or 0
        )

        rows = self.session.execute(
            select(
                VerificationResult.suspicion_score,
                VerificationResult.assessment,
                VerificationResult.created_at,
                VerificationResult.rule_details_json,
                NewsArticle.source_domain,
                NewsCategory.name.label("category_name"),
            )
            .join(NewsArticle, VerificationResult.article_id == NewsArticle.id)
            .outerjoin(NewsCategory, NewsArticle.category_id == NewsCategory.id)
            .order_by(VerificationResult.created_at.asc())
        ).all()

        if not rows:
            return {
                "kpis": {
                    "total_articles": total_articles,
                    "total_verifications": total_verifications,
                    "total_users": total_users,
                    "trusted_domains": trusted_count,
                    "blocked_domains": blocked_count,
                    "active_keywords": keyword_count,
                    "duplicate_pairs": duplicate_count,
                    "flagged_articles": flagged_count,
                    "avg_suspicion_score": 0.0,
                    "median_suspicion_score": 0.0,
                },
                "assessment_distribution": {},
                "daily_trend": {"labels": [], "counts": [], "avg_scores": []},
                "top_domains": [],
                "top_triggered_rules": [],
                "category_breakdown": [],
            }

        df = pd.DataFrame(
            [
                {
                    "score": float(r.suspicion_score),
                    "assessment": r.assessment,
                    "day": r.created_at.strftime("%Y-%m-%d") if r.created_at else "unknown",
                    "domain": r.source_domain or "Direct Text",
                    "category": r.category_name or "General",
                }
                for r in rows
            ]
        )

        scores = df["score"].to_numpy(dtype=float)
        assessment_counts = df["assessment"].value_counts().to_dict()

        trend_df = (
            df.groupby("day", sort=True)
            .agg(count=("score", "count"), avg_score=("score", "mean"))
            .reset_index()
        )
        daily_trend = {
            "labels": trend_df["day"].tolist(),
            "counts": [int(v) for v in trend_df["count"].tolist()],
            "avg_scores": [round(float(v), 2) for v in trend_df["avg_score"].tolist()],
        }

        domain_df = (
            df.groupby("domain")
            .agg(count=("score", "count"), avg_score=("score", "mean"))
            .sort_values(by=["count", "avg_score"], ascending=[False, False])
            .head(8)
            .reset_index()
        )
        top_domains = [
            {
                "domain": row["domain"],
                "count": int(row["count"]),
                "avg_score": round(float(row["avg_score"]), 2),
            }
            for _, row in domain_df.iterrows()
        ]

        cat_df = (
            df.groupby("category")
            .agg(count=("score", "count"), avg_score=("score", "mean"))
            .sort_values(by="count", ascending=False)
            .reset_index()
        )
        category_breakdown = [
            {
                "category": row["category"],
                "count": int(row["count"]),
                "avg_score": round(float(row["avg_score"]), 2),
            }
            for _, row in cat_df.iterrows()
        ]

        rule_counter: Counter[str] = Counter()
        for r in rows:
            try:
                for rd in json.loads(r.rule_details_json or "[]"):
                    if rd.get("triggered"):
                        rule_counter[str(rd.get("rule_code"))] += 1
            except (ValueError, TypeError):
                continue

        top_triggered_rules = [
            {"rule_code": code, "triggers": cnt} for code, cnt in rule_counter.most_common(8)
        ]

        return {
            "kpis": {
                "total_articles": total_articles,
                "total_verifications": total_verifications,
                "total_users": total_users,
                "trusted_domains": trusted_count,
                "blocked_domains": blocked_count,
                "active_keywords": keyword_count,
                "duplicate_pairs": duplicate_count,
                "flagged_articles": flagged_count,
                "avg_suspicion_score": round(float(np.mean(scores)), 2),
                "median_suspicion_score": round(float(np.median(scores)), 2),
            },
            "assessment_distribution": {str(k): int(v) for k, v in assessment_counts.items()},
            "daily_trend": daily_trend,
            "top_domains": top_domains,
            "top_triggered_rules": top_triggered_rules,
            "category_breakdown": category_breakdown,
        }

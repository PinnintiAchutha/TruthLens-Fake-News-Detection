"""Phase 17 Advanced Analytics: trends, keyword telemetry, source reliability, and exports."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.analytics.service import AnalyticsService
from truthlens.database.models import (
    BlockedDomain,
    NewsArticle,
    NewsSource,
    Report,
    TrustedDomain,
    User,
    VerificationHistory,
    VerificationResult,
)
from truthlens.monitoring.exceptions import ValidationError


class AdvancedAnalyticsService:
    """Deterministic Pandas/NumPy analytics for trends, keywords, sources, and exports."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.base_analytics = AnalyticsService(session)

    def get_verification_trends(self, *, days: int = 30) -> dict[str, Any]:
        """Compute windowed daily verification trends and rolling averages."""
        cutoff = datetime.now(UTC) - timedelta(days=max(1, days))
        rows = self.session.execute(
            select(
                VerificationResult.created_at,
                VerificationResult.suspicion_score,
                VerificationResult.assessment,
            )
            .where(VerificationResult.created_at >= cutoff)
            .order_by(VerificationResult.created_at.asc())
        ).all()

        if not rows:
            return {
                "window_days": days,
                "total_verifications": 0,
                "high_suspicion_rate_pct": 0.0,
                "series": [],
            }

        df = pd.DataFrame(
            [
                {
                    "day": r.created_at.strftime("%Y-%m-%d") if r.created_at else "unknown",
                    "score": float(r.suspicion_score),
                    "is_high": 1 if r.assessment == "High suspicion" else 0,
                }
                for r in rows
            ]
        )
        grouped = (
            df.groupby("day", sort=True)
            .agg(
                count=("score", "count"),
                avg_score=("score", "mean"),
                high_count=("is_high", "sum"),
            )
            .reset_index()
        )
        grouped["rolling_3d_avg"] = grouped["avg_score"].rolling(window=3, min_periods=1).mean()

        series = [
            {
                "day": row["day"],
                "count": int(row["count"]),
                "avg_score": round(float(row["avg_score"]), 2),
                "rolling_3d_avg": round(float(row["rolling_3d_avg"]), 2),
                "high_count": int(row["high_count"]),
            }
            for _, row in grouped.iterrows()
        ]
        total = len(df)
        high_rate = round((int(df["is_high"].sum()) / total) * 100.0, 2)
        return {
            "window_days": days,
            "total_verifications": total,
            "high_suspicion_rate_pct": high_rate,
            "series": series,
        }

    def get_keyword_analytics(self, *, top_n: int = 15) -> list[dict[str, Any]]:
        """Aggregate suspicious keyword trigger counts, categories, and score impact."""
        rows = self.session.execute(
            select(VerificationResult.rule_details_json, VerificationResult.suspicion_score)
        ).all()

        stats: dict[str, dict[str, Any]] = defaultdict(
            lambda: {"hits": 0, "category": "unknown", "scores": [], "total_weight": 0.0}
        )
        for details_json, score in rows:
            try:
                details = json.loads(details_json or "[]")
            except (ValueError, TypeError):
                continue
            for rule in details:
                if rule.get("rule_code") != "SUSPICIOUS_KEYWORDS":
                    continue
                for match in rule.get("evidence", {}).get("matches", []):
                    phrase = str(match.get("phrase", "")).strip()
                    if not phrase:
                        continue
                    bucket = stats[phrase]
                    bucket["hits"] += 1
                    bucket["category"] = str(match.get("category", "clickbait"))
                    bucket["total_weight"] += float(match.get("weight", 0.0))
                    bucket["scores"].append(float(score))

        ranked = [
            {
                "phrase": phrase,
                "category": data["category"],
                "hits": data["hits"],
                "avg_article_score": round(float(np.mean(data["scores"])), 2),
                "total_weight_contributed": round(float(data["total_weight"]), 2),
            }
            for phrase, data in stats.items()
        ]
        ranked.sort(key=lambda item: (item["hits"], item["avg_article_score"]), reverse=True)
        return ranked[:top_n]

    def get_source_reliability_analytics(self) -> dict[str, Any]:
        """Compare observed suspicion scores across trusted, blocked, and cataloged domains."""
        trusted_set = set(
            self.session.scalars(
                select(TrustedDomain.domain).where(TrustedDomain.is_active.is_(True))
            ).all()
        )
        blocked_set = set(
            self.session.scalars(
                select(BlockedDomain.domain).where(BlockedDomain.is_active.is_(True))
            ).all()
        )
        sources_map = {
            s.domain: s.reliability_score
            for s in self.session.scalars(select(NewsSource)).all()
        }

        rows = self.session.execute(
            select(NewsArticle.source_domain, VerificationResult.suspicion_score)
            .join(VerificationResult, VerificationResult.article_id == NewsArticle.id)
        ).all()

        if not rows:
            return {"domains": [], "tier_summary": {}}

        domain_scores: dict[str, list[float]] = defaultdict(list)
        tier_scores: dict[str, list[float]] = defaultdict(list)

        for dom, score in rows:
            domain_key = dom or "direct_text"
            domain_scores[domain_key].append(float(score))
            if dom in blocked_set:
                tier = "blocked"
            elif dom in trusted_set:
                tier = "trusted"
            elif dom in sources_map:
                tier = "cataloged"
            else:
                tier = "uncataloged"
            tier_scores[tier].append(float(score))

        domains = [
            {
                "domain": dom,
                "articles_verified": len(scores),
                "avg_suspicion_score": round(float(np.mean(scores)), 2),
                "baseline_reliability": sources_map.get(dom),
                "is_trusted": dom in trusted_set,
                "is_blocked": dom in blocked_set,
            }
            for dom, scores in domain_scores.items()
        ]
        domains.sort(key=lambda d: (d["articles_verified"], d["avg_suspicion_score"]), reverse=True)

        tier_summary = {
            tier: {
                "count": len(vals),
                "avg_suspicion_score": round(float(np.mean(vals)), 2),
            }
            for tier, vals in tier_scores.items()
        }
        return {"domains": domains[:20], "tier_summary": tier_summary}

    def get_historical_reverification_report(self) -> dict[str, Any]:
        """Summarize verification history entries and assessment transitions."""
        entries = list(
            self.session.scalars(
                select(VerificationHistory).order_by(VerificationHistory.created_at.desc()).limit(500)
            ).all()
        )
        transitions = sum(
            1
            for e in entries
            if e.previous_assessment is not None and e.previous_assessment != e.new_assessment
        )
        by_reason: dict[str, int] = defaultdict(int)
        for e in entries:
            by_reason[e.trigger_reason] += 1
        return {
            "total_history_events": len(entries),
            "assessment_transitions": transitions,
            "by_trigger_reason": dict(by_reason),
        }

    def get_full_analytics_pack(self, *, days: int = 30) -> dict[str, Any]:
        """Compile complete Phase 17 analytics dictionary."""
        return {
            "generated_at": datetime.now(UTC).isoformat(),
            "summary": self.base_analytics.get_dashboard_summary(),
            "trends": self.get_verification_trends(days=days),
            "keyword_analytics": self.get_keyword_analytics(),
            "source_reliability": self.get_source_reliability_analytics(),
            "historical_report": self.get_historical_reverification_report(),
        }

    def export_dashboard(
        self,
        *,
        output_dir: Path,
        fmt: str = "json",
        days: int = 30,
        actor: User | None = None,
    ) -> Report:
        """Export full analytics dashboard bundle as JSON or CSV and record in Report."""
        clean_fmt = fmt.strip().lower()
        if clean_fmt not in {"json", "csv"}:
            raise ValidationError("Dashboard export format must be 'json' or 'csv'.")

        output_dir.mkdir(parents=True, exist_ok=True)
        pack = self.get_full_analytics_pack(days=days)
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")
        filename = f"truthlens_analytics_{stamp}.{clean_fmt}"
        path = output_dir / filename

        if clean_fmt == "json":
            path.write_text(json.dumps(pack, indent=2, ensure_ascii=False), encoding="utf-8")
        else:
            trend_rows = pack["trends"]["series"]
            df = pd.DataFrame(
                trend_rows,
                columns=["day", "count", "avg_score", "rolling_3d_avg", "high_count"],
            )
            df.to_csv(path, index=False, encoding="utf-8")

        report = Report(
            title=f"Analytics Dashboard Export ({clean_fmt.upper()})",
            report_format=clean_fmt,
            file_path=str(path),
            file_size_bytes=path.stat().st_size,
            generated_by_id=actor.id if actor else None,
        )
        self.session.add(report)
        self.session.commit()
        return report

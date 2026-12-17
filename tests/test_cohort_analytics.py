"""Unit tests for Phase 63 weekly cohort and domain retention analytics."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from truthlens.analytics.cohort import CohortAnalyticsService
from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import NewsArticle, VerificationResult
from truthlens.database.seed import seed_defaults


def test_cohort_analytics_weekly_buckets_and_retention() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=False)
        now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

        for idx, (days_ago, score, assess) in enumerate(
            [
                (14, 20.0, "Low suspicion"),
                (7, 45.0, "Medium suspicion"),
                (1, 75.0, "High suspicion"),
            ]
        ):
            ts = now - timedelta(days=days_ago)
            art = NewsArticle(
                title=f"Cohort article {idx}",
                content="Cohort analysis test body.",
                content_hash=f"ch-{idx}",
                title_hash=f"th-{idx}",
                source_domain="reuters.com",
                submission_type="url",
                word_count=4,
            )
            db.session.add(art)
            db.session.flush()
            db.session.add(
                VerificationResult(
                    article_id=art.id,
                    suspicion_score=score,
                    assessment=assess,
                    confidence_note="Rule-based score",
                    explanation="Cohort check",
                    created_at=ts,
                    updated_at=ts,
                )
            )
        db.session.commit()

        rep = CohortAnalyticsService(db.session).compute_weekly_cohorts(
            window_days=30, reference_now=now
        )
        assert rep.total_results == 3
        assert len(rep.cohorts) >= 2
        assert rep.score_drift_delta > 0
        assert rep.repeat_domain_retention_rate == 1.0
        assert rep.to_dict()["total_results"] == 3

        db.session.remove()
        db.drop_all()

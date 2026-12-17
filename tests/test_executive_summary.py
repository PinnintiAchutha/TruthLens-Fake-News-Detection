"""Unit tests for Phase 66 executive KPI digest builder."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from truthlens.analytics.executive_summary import ExecutiveSummaryService
from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import NewsArticle, VerificationResult
from truthlens.database.seed import seed_defaults


def test_executive_summary_period_comparison() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=False)
        now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

        for idx, (days_ago, score, assess) in enumerate(
            [
                (10, 22.0, "Low suspicion"),
                (2, 68.0, "High suspicion"),
                (1, 74.0, "High suspicion"),
            ]
        ):
            ts = now - timedelta(days=days_ago)
            art = NewsArticle(
                title=f"Exec digest article {idx}",
                content="Executive summary body.",
                content_hash=f"ex-ch-{idx}",
                title_hash=f"ex-th-{idx}",
                source_domain="bbc.com",
                submission_type="url",
                word_count=3,
            )
            db.session.add(art)
            db.session.flush()
            db.session.add(
                VerificationResult(
                    article_id=art.id,
                    suspicion_score=score,
                    assessment=assess,
                    confidence_note="Rule-based",
                    explanation="Exec check",
                    execution_ms=3.5,
                    created_at=ts,
                    updated_at=ts,
                )
            )
        db.session.commit()

        digest = ExecutiveSummaryService(db.session).build_digest(
            period_days=7, reference_now=now
        )
        assert digest.current.articles_verified == 2
        assert digest.previous.articles_verified == 1
        assert digest.volume_delta == 1
        assert digest.avg_score_delta > 40.0
        assert digest.to_dict()["current"]["high_suspicion_count"] == 2

        db.session.remove()
        db.drop_all()

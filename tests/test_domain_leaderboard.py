"""Unit tests for Phase 97 domain reliability & risk leaderboard aggregator."""

from __future__ import annotations

from truthlens.analytics.domain_leaderboard import DomainLeaderboardService
from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import NewsArticle, VerificationResult
from truthlens.database.seed import seed_defaults


def test_domain_leaderboard_ranking() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=False)
        for idx, (dom, score, assess) in enumerate(
            [
                ("reuters.com", 10.0, "Low suspicion"),
                ("bad.example", 82.0, "High suspicion"),
                ("bad.example", 78.0, "High suspicion"),
            ]
        ):
            art = NewsArticle(
                title=f"LB article {idx}",
                content="Leaderboard body.",
                content_hash=f"lb-ch-{idx}",
                title_hash=f"lb-th-{idx}",
                source_domain=dom,
                submission_type="url",
                word_count=2,
            )
            db.session.add(art)
            db.session.flush()
            db.session.add(
                VerificationResult(
                    article_id=art.id,
                    suspicion_score=score,
                    assessment=assess,
                    confidence_note="Rule-based",
                    explanation="LB test",
                )
            )
        db.session.commit()

        svc = DomainLeaderboardService(db.session)
        risky = svc.get_leaderboard(highest_risk_first=True)
        assert risky[0].domain == "bad.example"
        assert risky[0].high_suspicion_rate == 1.0

        reliable = svc.get_leaderboard(highest_risk_first=False)
        assert reliable[0].domain == "reuters.com"
        assert reliable[0].to_dict()["avg_suspicion_score"] == 10.0

        db.session.remove()
        db.drop_all()

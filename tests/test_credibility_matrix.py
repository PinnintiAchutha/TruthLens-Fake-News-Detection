"""Tests for Phase 45 Source Credibility Matrix & Tier Drift Detector."""

from __future__ import annotations

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import NewsArticle, User, VerificationResult
from truthlens.database.seed import seed_defaults
from truthlens.sources.credibility_matrix import SourceCredibilityMatrixService
from truthlens.sources.intelligence import SourceIntelligenceService


def test_credibility_matrix_and_drift_detection() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        admin = db.session.query(User).filter_by(username="admin").one()

        # Simulate high-suspicion articles coming from a traditionally high-baseline domain
        for idx in range(3):
            art = NewsArticle(
                title=f"Unverified sensational leak #{idx}",
                content="Sensational claim lacking attribution.",
                content_hash=f"hash-{idx}",
                title_hash=f"thash-{idx}",
                source_domain="bbc.com",
                submission_type="url",
                word_count=5,
                submitted_by_id=admin.id,
            )
            db.session.add(art)
            db.session.flush()
            db.session.add(
                VerificationResult(
                    article_id=art.id,
                    suspicion_score=78.0,
                    assessment="High suspicion",
                    confidence_note="Rule-based score",
                    explanation="High risk",
                    rule_details_json="[]",
                    indicators_json="[]",
                    source_reliability_json="{}",
                    execution_ms=2.0,
                )
            )
        db.session.commit()

        SourceIntelligenceService(db.session).adjust_domain_reputation(
            domain="reuters.com",
            delta=-16.0,
            event_type="manual_audit_review",
            actor=admin,
        )

        svc = SourceCredibilityMatrixService(db.session)
        bbc_row = svc.evaluate_domain("bbc.com")
        assert bbc_row.tier_drift_detected is True
        assert any("contradicts baseline" in r for r in bbc_row.drift_reasons)

        reuters_row = svc.evaluate_domain("reuters.com")
        assert reuters_row.reputation_net_delta == -16.0
        assert reuters_row.tier_drift_detected is True

        client = app.test_client()
        client.post(
            "/api/v1/auth/login",
            json={"identifier": "analyst", "password": "AnalystPass!2026"},
        )
        resp = client.get("/api/v1/sources/credibility-matrix")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["total_domains"] >= 5
        assert data["drift_alert_count"] >= 2

        db.session.remove()
        db.drop_all()

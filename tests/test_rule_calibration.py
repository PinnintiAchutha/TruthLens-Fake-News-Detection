"""Unit tests for Phase 64 rule calibration and dispute correlation service."""

from __future__ import annotations

import json

from truthlens.analytics.rule_calibration import RuleCalibrationService
from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import NewsArticle, User, UserFeedback, VerificationResult
from truthlens.database.seed import seed_defaults


def test_rule_calibration_identifies_noisy_disputed_rules() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        analyst = db.session.query(User).filter_by(username="analyst").one()

        for idx in range(4):
            art = NewsArticle(
                title=f"Calibration art {idx}",
                content="Calibration body text.",
                content_hash=f"cal-ch-{idx}",
                title_hash=f"cal-th-{idx}",
                submission_type="text",
                word_count=3,
                submitted_by_id=analyst.id,
            )
            db.session.add(art)
            db.session.flush()
            breakdown = [
                {"rule_code": "PUNCTUATION_BURST", "triggered": True, "score_delta": 10.0},
                {"rule_code": "DOMAIN_BLACKLIST", "triggered": False, "score_delta": 0.0},
            ]
            db.session.add(
                VerificationResult(
                    article_id=art.id,
                    suspicion_score=30.0,
                    assessment="Medium suspicion",
                    confidence_note="Rule-based",
                    explanation="Test",
                    rule_details_json=json.dumps(breakdown),
                )
            )
            if idx < 2:
                db.session.add(
                    UserFeedback(
                        article_id=art.id,
                        user_id=analyst.id,
                        feedback_type="false_positive",
                        comment="Legitimate satirical exclamation",
                    )
                )
        db.session.commit()

        rep = RuleCalibrationService(db.session).compute_calibration()
        assert rep.results_analyzed == 4
        assert "PUNCTUATION_BURST" in rep.noisy_rule_candidates
        assert rep.to_dict()["rules"][0]["dispute_rate"] == 0.5

        db.session.remove()
        db.drop_all()

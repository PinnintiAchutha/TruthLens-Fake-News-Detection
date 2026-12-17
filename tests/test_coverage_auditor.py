"""Unit tests for Phase 93 verification rule coverage auditor."""

from __future__ import annotations

import json

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import NewsArticle, VerificationResult
from truthlens.database.seed import seed_defaults
from truthlens.verification.coverage_auditor import RuleCoverageAuditor


def test_rule_coverage_auditor() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=False)
        art = NewsArticle(
            title="Coverage test",
            content="Body text for rule coverage audit.",
            content_hash="cov-ch-1",
            title_hash="cov-th-1",
            submission_type="text",
            word_count=6,
        )
        db.session.add(art)
        db.session.flush()
        db.session.add(
            VerificationResult(
                article_id=art.id,
                suspicion_score=35.0,
                assessment="Medium suspicion",
                confidence_note="Rule-based",
                explanation="Test",
                rule_details_json=json.dumps(
                    [{"rule_code": "SUSPICIOUS_KEYWORDS", "triggered": True, "score_delta": 15.0}]
                ),
            )
        )
        db.session.commit()

        rep = RuleCoverageAuditor(db.session).audit()
        assert rep.enabled_rules >= 10
        assert rep.trigger_counts["SUSPICIOUS_KEYWORDS"] == 1
        assert "DOMAIN_BLACKLIST" in rep.never_triggered_rules
        assert 0.0 < rep.coverage_ratio < 1.0
        assert rep.to_dict()["results_scanned"] == 1

        db.session.remove()
        db.drop_all()

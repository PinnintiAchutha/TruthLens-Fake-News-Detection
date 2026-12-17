"""Tests for Phase 26 verification policies, rule analytics, comparisons, and patterns."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.app import create_app
from truthlens.database.extensions import Base, db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import ConflictError, ValidationError
from truthlens.news.service import NewsService
from truthlens.verification.engine import VerificationService
from truthlens.verification.policies import (
    VerificationAnalyticsService,
    VerificationPolicyService,
)


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s, create_demo_users=True)
        yield s
    engine.dispose()


def test_verification_policies_creation_and_evaluation(session: Session) -> None:
    svc = VerificationPolicyService(session=session)
    assert svc.ensure_defaults() == 3

    with pytest.raises(ValidationError):
        svc.create_policy(name="Bad Range", low_max=70.0, medium_max=50.0)

    custom = svc.create_policy(
        name="Zero Keyword Tolerance",
        pipeline_name="strict_url",
        low_max=15.0,
        medium_max=40.0,
        min_words=10,
    )
    assert custom.slug == "zero-keyword-tolerance"

    with pytest.raises(ConflictError):
        svc.create_policy(name="Zero Keyword Tolerance")

    art = NewsService(session=session).submit_text_article(
        title="Doctors Hate This Miracle Update!!",
        content=(
            "Doctors hate this miracle cure claim circulating across unverified websites "
            "without clinical citations or institutional review."
        ),
        source_url="http://unverified.example/news",
    )
    out_strict = svc.evaluate_with_policy(art, policy_slug="strict-factcheck")
    out_rapid = svc.evaluate_with_policy(art, policy_slug="rapid-triage")
    assert out_strict.suspicion_score >= out_rapid.suspicion_score


def test_rule_execution_analytics_comparisons_and_patterns(session: Session) -> None:
    analyst = session.query(User).filter_by(username="analyst").one()
    news = NewsService(session=session)
    verifier = VerificationService(session=session)

    a1 = news.submit_text_article(
        title="Reuters Central Bank Bulletin",
        content=(
            "Central bank policymakers held benchmark rates steady following quarterly "
            "inflation readings and commercial banking liquidity reviews."
        ),
        source_url="https://www.reuters.com/markets/rates",
        author="Samira Patel",
        actor=analyst,
    )
    r1 = verifier.verify_article(a1, actor=analyst)

    a2 = news.submit_text_article(
        title="SHOCKING MIRACLE CURE EXPOSED!!",
        content=(
            "Share before it gets deleted!! Doctors hate this 100% proven miracle cure "
            "guaranteed overnight!! Forward this to everyone right now!!!"
        ),
        source_url="http://clickbait-alerts.example/hoax",
        actor=analyst,
    )
    r2 = verifier.verify_article(a2, actor=analyst)

    analytics = VerificationAnalyticsService(session)
    rule_stats = analytics.get_rule_execution_analytics()
    assert len(rule_stats) == 11

    perf = analytics.get_verification_performance_stats()
    assert perf["count"] == 2
    assert perf["max_ms"] >= 0.0

    cmp = analytics.compare_verification_runs(result_a_id=r1.id, result_b_id=r2.id)
    assert cmp["score_delta"] > 0
    assert "DOMAIN_BLACKLIST" in cmp["newly_triggered_rules"]

    patterns = analytics.get_suspicious_pattern_report()
    assert patterns["total_verifications"] == 2
    assert patterns["elevated_suspicion_count"] == 1
    assert len(patterns["top_rule_pairs"]) >= 1


def test_phase26_api_endpoints() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        client = app.test_client()
        client.post(
            "/api/v1/auth/login",
            json={"identifier": "admin", "password": "AdminPass!2026"},
        )
        assert client.get("/api/v1/verification/policies").status_code == 200
        create_resp = client.post(
            "/api/v1/verification/policies",
            json={"name": "Custom API Policy", "low_max": 25.0, "medium_max": 55.0},
        )
        assert create_resp.status_code == 201
        assert client.get("/api/v1/verification/analytics").status_code == 200
        db.session.remove()
        db.drop_all()

"""Tests for Phase 42 Domain-Specific Rule Packs and API endpoints."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import ValidationError
from truthlens.verification.rule_packs import RulePackEvaluator


def test_rule_packs_health_and_breaking_evaluation() -> None:
    evaluator = RulePackEvaluator()
    assert len(evaluator.list_packs()) == 5
    with pytest.raises(ValidationError):
        evaluator.get_pack("nonexistent-pack")

    ref = datetime(2026, 6, 15, tzinfo=UTC)
    high_risk = evaluator.evaluate(
        title="BREAKING: You won't believe this miracle cure — doctors hate this!",
        content=(
            "Anonymous sources say 95% of patients recovered overnight on 12 enero 2021. "
            "Share this before it gets deleted!"
        ),
        source_url="https://reutres-news.xyz/story?utm_source=x&fbclid=1&utm_medium=y&utm_campaign=z",
        declared_published_at="2026-06-14",
        pack_slug="breaking_disaster",
        reference_now=ref,
    )
    assert high_risk.risk_band == "High risk"
    assert high_risk.composite_risk_score >= 55.0
    assert high_risk.component_scores["temporal"] > 0

    clean = evaluator.evaluate(
        title="Peer-reviewed clinical trial assesses seasonal vaccine efficacy",
        content=(
            "According to the World Health Organization report published in "
            "https://www.who.int/study and DOI 10.1038/s41586-026-0001-2, "
            "efficacy reached 88.4% in the 2026 cohort."
        ),
        source_url="https://www.reuters.com/health/vaccine-2026",
        declared_published_at="2026-06-10",
        pack_slug="health_medical",
        reference_now=ref,
    )
    assert clean.risk_band == "Low risk"
    assert clean.composite_risk_score < 25.0


def test_rule_packs_api_endpoints() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        client = app.test_client()
        client.post(
            "/api/v1/auth/login",
            json={"identifier": "analyst", "password": "AnalystPass!2026"},
        )
        packs_resp = client.get("/api/v1/verification/rule-packs")
        assert packs_resp.status_code == 200
        assert len(packs_resp.get_json()["items"]) == 5

        eval_resp = client.post(
            "/api/v1/verification/rule-packs/evaluate",
            json={
                "title": "Double your money in 3 days with guaranteed profits",
                "content": "Act within 24 hours with risk-free returns!",
                "source_domain": "reutres.com",
                "pack_slug": "finance_crypto",
            },
        )
        assert eval_resp.status_code == 200
        body = eval_resp.get_json()
        assert body["pack_slug"] == "finance_crypto"
        assert body["composite_risk_score"] >= 50.0
        db.session.remove()
        db.drop_all()

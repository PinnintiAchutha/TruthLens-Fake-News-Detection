"""Tests for Phase 14 historical content comparison and structured explanations."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.database.extensions import Base
from truthlens.database.seed import seed_defaults
from truthlens.news.service import NewsService
from truthlens.verification.engine import VerificationService
from truthlens.verification.historical import (
    ExplanationBuilder,
    HistoricalComparisonService,
    containment_similarity,
)
from truthlens.verification.rules import RuleEvaluation


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s)
        yield s
    engine.dispose()


def test_historical_comparison_detects_partial_containment_and_clusters(session: Session) -> None:
    news = NewsService(session=session)
    core_excerpt = (
        "Municipal grid engineers completed substation transformer inspections across "
        "twelve northern districts before winter peak demand began this week."
    )
    a1 = news.submit_text_article(
        title="Grid Engineers Complete Transformer Inspections",
        content=core_excerpt,
        source_url="https://outlet-one.example/grid",
    )
    a2 = news.submit_text_article(
        title="Winter Power Update Across Northern Districts",
        content=(
            "Breaking regional infrastructure report today. "
            + core_excerpt
            + " Additional commentary and local interviews were appended by editors."
        ),
        source_url="https://outlet-two.example/power",
    )
    a3 = news.submit_text_article(
        title="Grid Engineers Complete Transformer Inspections",
        content=(
            core_excerpt
            + " Utility spokespersons also confirmed standby generator readiness for hospitals."
        ),
        source_url="https://outlet-three.example/utility",
    )

    comp = HistoricalComparisonService(session).compare_article(a3)
    assert comp.compared_count == 2
    assert comp.syndication_cluster_detected is True
    assert comp.distinct_domains_matched >= 2
    assert comp.max_similarity >= 0.7
    matched_ids = {m.article_id for m in comp.matches}
    assert a1.id in matched_ids
    assert a2.id in matched_ids

    assert containment_similarity(set(), {("a",)}) == 0.0


def test_explanation_builder_and_preset_pipeline_in_verification_service(
    session: Session,
) -> None:
    evals = [
        RuleEvaluation("DOMAIN_WHITELIST", "Trusted Domain", "source", True, -25.0, "Trusted"),
        RuleEvaluation("SUSPICIOUS_KEYWORDS", "Keywords", "linguistic", True, 18.0, "Keyword"),
    ]
    exp = ExplanationBuilder.build(
        assessment="Low suspicion",
        score=13.0,
        evaluations=evals,
        word_count=120,
        disclaimer="Disclaimer text",
    )
    assert len(exp.risk_factors) == 1
    assert len(exp.mitigating_factors) == 1
    assert "Primary risk contributors" in exp.narrative

    news = NewsService(session=session)
    art = news.submit_text_article(
        title="Fast Triage Pipeline Verification Check",
        content=(
            "This test article evaluates the fast triage verification pipeline over "
            "a standard news paragraph with sufficient word count and clear prose. "
            "Reporters documented municipal infrastructure improvements, public transit "
            "schedules, and audited budget figures released by city officials."
        ),
        source_url="https://www.bbc.com/news/world-12345",
    )
    res = VerificationService(session=session).verify_article(art, pipeline_name="fast_triage")
    assert res.assessment == "Low suspicion"

"""Tests for Phase 21 article versions, duplicate clusters, headline & timeline analysis."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.database.extensions import Base
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.news.intelligence import NewsIntelligenceService
from truthlens.news.service import NewsService
from truthlens.verification.engine import VerificationService


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s, create_demo_users=True)
        yield s
    engine.dispose()


def test_article_version_tracking_and_comparison(session: Session) -> None:
    analyst = session.query(User).filter_by(username="analyst").one()
    news = NewsService(session=session)
    intel = NewsIntelligenceService(session=session)

    art = news.submit_text_article(
        title="City Approves Initial Transit Plan",
        content=(
            "The municipal council approved phase one of the downtown bus corridor "
            "with initial engineering surveys scheduled for early spring."
        ),
        actor=analyst,
    )
    v2 = intel.create_article_revision(
        article_id=art.id,
        new_title="City Expands Approved Transit Plan",
        new_content=(
            "The municipal council approved phase one of the downtown bus corridor "
            "and added twelve zero-emission vehicles with engineering surveys scheduled."
        ),
        change_summary="Added zero-emission bus details",
        actor=analyst,
    )
    assert v2.version_number == 2
    assert len(intel.list_versions(art.id)) == 2

    diff = intel.compare_versions(article_id=art.id, v1=1, v2=2)
    assert diff["title_changed"] is True
    assert diff["content_similarity_ratio"] > 0.6
    assert diff["word_count_delta"] >= 1


def test_duplicate_clusters_and_publication_timeline(session: Session) -> None:
    analyst = session.query(User).filter_by(username="analyst").one()
    news = NewsService(session=session)
    verifier = VerificationService(session=session)
    intel = NewsIntelligenceService(session=session)

    base_text = (
        "Regional water utility engineers completed scheduled valve replacements across "
        "northern pumping stations without interrupting hospital service overnight."
    )
    a1 = news.submit_text_article(
        title="Utility Completes Valve Replacements",
        content=base_text,
        source_url="https://outlet-a.example/water",
        published_at=datetime.now(UTC) - timedelta(hours=10),
        actor=analyst,
    )
    verifier.verify_article(a1, actor=analyst)

    a2 = news.submit_text_article(
        title="Utility Completes Valve Replacements Reprint",
        content=base_text + " Pressure remained normal across all zones.",
        source_url="https://outlet-b.example/water-reprint",
        published_at=datetime.now(UTC) - timedelta(hours=4),
        actor=analyst,
    )
    verifier.verify_article(a2, actor=analyst)

    clusters = intel.build_duplicate_clusters()
    assert len(clusters) == 1
    assert clusters[0]["size"] == 2
    assert set(clusters[0]["distinct_domains"]) == {"outlet-a.example", "outlet-b.example"}

    timeline = intel.analyze_publication_timeline(a2.id)
    assert timeline["timeline_count"] == 2
    assert timeline["earliest_origin"]["article_id"] == a1.id


def test_deep_headline_consistency_analysis() -> None:
    report_num = NewsIntelligenceService.analyze_headline_consistency(
        "Study Claims 95% Drop In Costs Across 12 Cities",
        "Municipal planners reviewed transit schedules without publishing percentage tables.",
    )
    assert report_num.consistency_assessment == "inconsistent_or_unsubstantiated"
    assert "95%" in report_num.unverified_headline_numbers

    report_neg = NewsIntelligenceService.analyze_headline_consistency(
        "Secret Cure Approved For Public Distribution",
        "Health regulators stated the secret cure was never approved and claims are false.",
    )
    assert report_neg.negation_mismatch is True
    assert report_neg.consistency_assessment == "negation_polarity_warning"

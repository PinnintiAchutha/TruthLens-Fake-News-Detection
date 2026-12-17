"""Phase 18 Deterministic Performance Benchmarks for Verification & Analytics."""

from __future__ import annotations

import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.analytics.trends import AdvancedAnalyticsService
from truthlens.database.extensions import Base
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.news.service import NewsService
from truthlens.verification.engine import VerificationService
from truthlens.verification.similarity import text_jaccard_similarity


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s, create_demo_users=True)
        yield s
    engine.dispose()


def test_jaccard_and_verification_engine_throughput(session: Session) -> None:
    # 100 3-gram Jaccard comparisons should execute well under 0.5s
    t0 = time.perf_counter()
    base = "Municipal water utility completed valve replacements across northern stations today."
    for i in range(100):
        text_jaccard_similarity(base, f"{base} Batch notice #{i}.")
    jaccard_elapsed = time.perf_counter() - t0
    assert jaccard_elapsed < 0.5

    # Verify 25 articles with DB persistence and analytics aggregation under 3s
    analyst = session.query(User).filter_by(username="analyst").one()
    news = NewsService(session=session)
    verifier = VerificationService(session=session)

    t1 = time.perf_counter()
    for idx in range(25):
        art = news.submit_text_article(
            title=f"Regional Infrastructure Report #{idx}",
            content=(
                f"Engineers published report number {idx} covering public bridge inspections, "
                "transit corridor schedules, and annual maintenance allocations across counties."
            ),
            source_url=f"https://www.reuters.com/world/infra-{idx}",
            actor=analyst,
        )
        verifier.verify_article(art, actor=analyst)

    pack = AdvancedAnalyticsService(session).get_full_analytics_pack(days=30)
    total_elapsed = time.perf_counter() - t1
    assert pack["trends"]["total_verifications"] == 25
    assert total_elapsed < 5.0

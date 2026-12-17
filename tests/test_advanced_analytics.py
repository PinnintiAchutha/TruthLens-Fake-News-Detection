"""Tests for Phase 17 advanced analytics, keyword stats, source reliability, and exports."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.analytics.trends import AdvancedAnalyticsService
from truthlens.database.extensions import Base
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import ValidationError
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


def test_advanced_analytics_trends_keywords_sources_and_exports(
    session: Session, tmp_path: Path
) -> None:
    analyst = session.query(User).filter_by(username="analyst").one()
    news = NewsService(session=session)
    verifier = VerificationService(session=session)

    a1 = news.submit_text_article(
        title="Reuters Financial Markets Daily Update",
        content=(
            "Central bank policymakers released quarterly credit figures across major "
            "commercial lending institutions following audited reserve inspections."
        ),
        source_url="https://www.reuters.com/markets/credit-report",
        actor=analyst,
    )
    verifier.verify_article(a1, actor=analyst)

    a2 = news.submit_text_article(
        title="DOCTORS HATE THIS MIRACLE CURE EXPOSED!!",
        content=(
            "Share before it gets deleted!! Doctors hate this 100% proven miracle cure "
            "with guaranteed overnight recovery!! Forward this to everyone right now!!!"
        ),
        source_url="http://clickbait-alerts.example/cure",
        actor=analyst,
    )
    verifier.verify_article(a2, actor=analyst)
    # Re-verify a2 to produce a history transition/entry
    verifier.verify_article(a2, actor=analyst, trigger_reason="manual_reverify")

    svc = AdvancedAnalyticsService(session)
    pack = svc.get_full_analytics_pack(days=30)

    assert pack["trends"]["total_verifications"] == 3
    assert pack["trends"]["high_suspicion_rate_pct"] > 50.0
    assert len(pack["trends"]["series"]) == 1

    kw_phrases = {k["phrase"] for k in pack["keyword_analytics"]}
    assert "doctors hate this" in kw_phrases

    tier_summary = pack["source_reliability"]["tier_summary"]
    assert "trusted" in tier_summary
    assert "blocked" in tier_summary
    assert pack["historical_report"]["total_history_events"] == 3

    json_rep = svc.export_dashboard(output_dir=tmp_path, fmt="json", actor=analyst)
    parsed = json.loads(Path(json_rep.file_path).read_text(encoding="utf-8"))
    assert parsed["trends"]["total_verifications"] == 3

    csv_rep = svc.export_dashboard(output_dir=tmp_path, fmt="csv", actor=analyst)
    df = pd.read_csv(csv_rep.file_path)
    assert len(df) == 1

    with pytest.raises(ValidationError):
        svc.export_dashboard(output_dir=tmp_path, fmt="xlsx")

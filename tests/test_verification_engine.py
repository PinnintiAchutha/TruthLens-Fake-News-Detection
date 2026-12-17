"""Tests for traditional text similarity and the deterministic verification engine."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from truthlens.database.extensions import Base
from truthlens.database.models import DuplicateRecord, Notification, User, VerificationRule
from truthlens.database.seed import seed_defaults
from truthlens.news.service import NewsService
from truthlens.verification.engine import (
    ASSESSMENT_HIGH,
    ASSESSMENT_INSUFFICIENT,
    ASSESSMENT_LOW,
    VerificationService,
)
from truthlens.verification.similarity import (
    headline_body_overlap,
    punctuation_and_caps_metrics,
    repeated_phrase_metrics,
    text_jaccard_similarity,
)


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s, create_demo_users=True)
        yield s
    engine.dispose()


def test_traditional_text_algorithms() -> None:
    sim_same = text_jaccard_similarity(
        "The central bank raised interest rates by twenty five basis points today",
        "The central bank raised interest rates by twenty five basis points today",
    )
    sim_diff = text_jaccard_similarity(
        "The central bank raised interest rates by twenty five basis points today",
        "Astronomers discovered a distant exoplanet orbiting a red dwarf star",
    )
    assert sim_same == 1.0
    assert sim_diff == 0.0

    rep = repeated_phrase_metrics(
        "buy this miracle now buy this miracle now buy this miracle now today"
    )
    assert float(rep["repetition_ratio"]) > 0.2

    punct = punctuation_and_caps_metrics(
        "SHOCKING NEWS EXPOSED!!",
        "READ THIS NOW!!! DOCTORS HATE THIS SECRET TRICK!!",
    )
    assert int(punct["multi_punct_bursts"]) >= 2
    assert float(punct["caps_ratio"]) > 0.5

    overlap = headline_body_overlap(
        "Municipal Council Approves Transit Budget",
        "Yesterday the municipal council approves the annual transit budget.",
    )
    assert float(overlap["overlap_ratio"]) == 1.0


def test_low_suspicion_trusted_article(session: Session) -> None:
    news = NewsService(session=session)
    verifier = VerificationService(session=session)
    analyst = session.query(User).filter_by(username="analyst").one()

    article = news.submit_text_article(
        title="Federal Reserve Holds Benchmark Rate Steady Amid Cooling Inflation",
        content=(
            "The Federal Reserve held its benchmark interest rate steady on Wednesday while "
            "policymakers reviewed updated quarterly inflation figures and labor market "
            "indicators across major metropolitan regions. Officials noted that monetary "
            "policy adjustments remain dependent on upcoming economic data releases and "
            "audited consumer price reports published throughout the current quarter."
        ),
        source_url="https://www.reuters.com/markets/us/fed-rate-decision",
        author="Jordan Lee",
        published_at=datetime.now(UTC) - timedelta(hours=3),
        actor=analyst,
    )
    res = verifier.verify_article(article, actor=analyst)
    assert res.assessment == ASSESSMENT_LOW
    assert res.suspicion_score <= 29.99
    assert "NEVER proves" in res.confidence_note
    details = json.loads(res.rule_details_json)
    assert len(details) == 11


def test_high_suspicion_article_flags_and_notifies_moderators(session: Session) -> None:
    news = NewsService(session=session)
    verifier = VerificationService(session=session)
    analyst = session.query(User).filter_by(username="analyst").one()

    article = news.submit_text_article(
        title="SHOCKING SECRET ELITES EXPOSED!! CLICK NOW!!",
        content=(
            "SHARE BEFORE IT GETS DELETED!! Doctors hate this 100% proven miracle cure "
            "guaranteed overnight results!! Mainstream media won't tell you the shocking "
            "truth they don't want you to know!! Forward this to everyone RIGHT NOW!!!"
        ),
        source_url="http://clickbait-alerts.example/viral?ref=1&a=2&b=3&c=4&d=5&e=6",
        published_at=datetime.now(UTC) + timedelta(days=5),
        actor=analyst,
    )
    res = verifier.verify_article(article, actor=analyst)
    assert res.assessment == ASSESSMENT_HIGH
    assert res.suspicion_score >= 60.0
    assert article.moderation_status == "flagged"

    notifications = list(session.scalars(select(Notification)).all())
    assert len(notifications) >= 2  # admin + moderator notified


def test_insufficient_evidence_and_duplicate_jaccard_detection(session: Session) -> None:
    news = NewsService(session=session)
    verifier = VerificationService(session=session)
    analyst = session.query(User).filter_by(username="analyst").one()

    short_article = news.submit_text_article(
        title="Brief Update Notice",
        content="City transit maintenance scheduled for Sunday morning.",
        actor=analyst,
    )
    short_res = verifier.verify_article(short_article, actor=analyst)
    assert short_res.assessment == ASSESSMENT_INSUFFICIENT

    base_text = (
        "Regional water utility engineers completed scheduled valve replacements across "
        "three northern pumping stations overnight without interrupting municipal service "
        "to hospitals or schools, according to Friday's operational bulletin."
    )
    first = news.submit_text_article(
        title="Utility Completes Pumping Station Valve Replacements",
        content=base_text,
        source_url="https://apnews.com/article/utility-upgrade",
        author="Pat Kim",
        published_at=datetime.now(UTC) - timedelta(days=1),
        actor=analyst,
    )
    verifier.verify_article(first, actor=analyst)

    second = news.submit_text_article(
        title="Utility Completes Pumping Station Valve Replacements Copy",
        content=base_text + " Residents reported normal pressure.",
        source_url="https://unregistered-blog.example/copy",
        actor=analyst,
    )
    second_res = verifier.verify_article(second, actor=analyst)
    dups = list(
        session.scalars(
            select(DuplicateRecord).where(DuplicateRecord.article_id == second.id)
        ).all()
    )
    assert len(dups) == 1
    assert dups[0].matched_article_id == first.id
    assert dups[0].similarity_score >= 0.65
    assert "similarity" in second_res.indicators_json


def test_configurable_rule_update_disables_rule(session: Session) -> None:
    verifier = VerificationService(session=session)
    kw_rule = session.scalar(
        select(VerificationRule).where(VerificationRule.rule_code == "SUSPICIOUS_KEYWORDS")
    )
    assert kw_rule is not None
    verifier.update_rule(
        rule_id=kw_rule.id,
        weight=10.0,
        max_impact=35.0,
        threshold_value=1.0,
        is_enabled=False,
    )
    news = NewsService(session=session)
    article = news.submit_text_article(
        title="Neutral Headline About Local Library",
        content=(
            "Doctors hate this phrase inside a long neutral library report covering "
            "community reading programs, municipal archives, digital literacy workshops, "
            "and seasonal volunteer schedules published by city librarians."
        ),
    )
    res = verifier.verify_article(article)
    executed_codes = {item["rule_code"] for item in json.loads(res.rule_details_json)}
    assert "SUSPICIOUS_KEYWORDS" not in executed_codes

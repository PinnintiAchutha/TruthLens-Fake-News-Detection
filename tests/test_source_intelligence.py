"""Tests for Phase 15 source intelligence, domain reputation, and metadata validation."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.database.extensions import Base
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.news.service import NewsService
from truthlens.sources.intelligence import SourceIntelligenceService
from truthlens.sources.service import SourceRegistryService
from truthlens.verification.engine import VerificationService


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s, create_demo_users=True)
        yield s
    engine.dispose()


def test_source_reputation_events_and_change_history(session: Session) -> None:
    intel = SourceIntelligenceService(session=session)
    registry = SourceRegistryService(session=session)
    admin = session.query(User).filter_by(username="admin").one()

    # Upsert existing publisher and check automatic change history logging
    registry.upsert_source(
        name="Reuters",
        domain="reuters.com",
        reliability_score=96.0,
        editorial_tier="wire_gold",
        actor=admin,
    )
    changes = intel.list_source_changes(domain="reuters.com")
    assert changes.total == 2

    # Adjust reputation for an uncataloged domain and inspect consolidated profile
    ev = intel.adjust_domain_reputation(
        domain="newswire-test.example",
        delta=-18.5,
        event_type="unattributed_claim_flag",
        details={"article_id": 99},
        actor=admin,
    )
    assert ev.previous_score == 50.0
    assert ev.new_score == 31.5

    art = NewsService(session=session).submit_text_article(
        title="Test Article On Newswire",
        content=(
            "A test news article published by newswire-test.example with sufficient "
            "word count to evaluate baseline reliability scoring across rules."
        ),
        source_url="https://newswire-test.example/story",
        actor=admin,
    )
    VerificationService(session=session).verify_article(art, actor=admin)

    profile = intel.get_domain_profile("newswire-test.example")
    assert profile["reliability_score"] == 31.5
    assert profile["verified_article_count"] == 1
    assert len(profile["reputation_events"]) == 1
    assert len(profile["change_history"]) == 1


def test_source_metadata_validation_checks_html_and_punycode(session: Session) -> None:
    intel = SourceIntelligenceService(session=session)
    rich_html = """
    <html>
      <head>
        <meta property="og:site_name" content="Civic Journal" />
        <link rel="canonical" href="https://civicjournal.org/policy" />
      </head>
      <body>
        <a href="/editorial-policy">Editorial Policy</a>
        <a href="/contact">Contact Us</a>
      </body>
    </html>
    """
    good_report = intel.validate_source_metadata(
        domain="civicjournal.org",
        html_text=rich_html,
        uses_https=True,
    )
    assert good_report.completeness_score == 100.0
    assert good_report.warnings == []

    risky_report = intel.validate_source_metadata(
        domain="xn--reutrs-spoof.xyz",
        html_text=None,
        uses_https=False,
    )
    assert risky_report.completeness_score < 50.0
    assert len(risky_report.warnings) >= 3

"""Tests for Phase 27 news events, evidence citations, and source lineage."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.app import create_app
from truthlens.database.extensions import Base, db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import ConflictError, ValidationError
from truthlens.news.research import NewsResearchService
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


def test_news_events_evidence_and_source_lineage(session: Session) -> None:
    analyst = session.query(User).filter_by(username="analyst").one()
    news = NewsService(session=session)
    verifier = VerificationService(session=session)
    research = NewsResearchService(session=session)

    a1 = news.submit_text_article(
        title="WHO Releases Annual Immunization Bulletin",
        content=(
            "World Health Organization officials published annual regional immunization "
            "coverage statistics across participating national health ministries."
        ),
        source_url="https://www.who.int/news/immunization-2026",
        actor=analyst,
    )
    verifier.verify_article(a1, actor=analyst)

    a2 = news.submit_text_article(
        title="Reuters Summary of WHO Immunization Report",
        content=(
            "Reuters reported on the newly published WHO immunization coverage tables "
            "highlighting regional vaccine delivery milestones across clinics."
        ),
        source_url="https://www.reuters.com/health/who-immunization",
        actor=analyst,
    )
    verifier.verify_article(a2, actor=analyst)

    ev = research.create_event(
        title="2026 Global Immunization Report",
        summary="Tracking official WHO data and secondary wire reports.",
        actor=analyst,
    )
    with pytest.raises(ConflictError):
        research.create_event(title="2026 Global Immunization Report")

    research.link_article_to_event(event_id=ev.id, article_id=a1.id, role_in_event="origin")
    research.link_article_to_event(event_id=ev.id, article_id=a2.id, role_in_event="corroborating")

    dossier = research.get_event_dossier(ev.id)
    assert dossier["article_count"] == 2
    assert set(dossier["distinct_domains"]) == {"who.int", "reuters.com"}

    with pytest.raises(ValidationError):
        research.add_evidence(
            article_id=a1.id,
            citation_title="Bad URL Ref",
            reference_url="ftp://invalid.example/file",
        )

    cit = research.add_evidence(
        article_id=a1.id,
        citation_title="WHO Official Dataset PDF",
        reference_url="https://www.who.int/data/immunization.pdf",
        evidence_type="official_dataset",
        stance="supporting",
        actor=analyst,
    )
    research.verify_evidence(evidence_id=cit.id, status="verified", actor=analyst)

    lineage = research.get_article_source_lineage(a1.id)
    assert lineage["is_trusted"] is True
    assert lineage["evidence_count"] == 1
    assert lineage["verified_supporting_evidence"] == 1


def test_phase27_research_api_endpoints() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        client = app.test_client()
        client.post(
            "/api/v1/auth/login",
            json={"identifier": "analyst", "password": "AnalystPass!2026"},
        )
        v_resp = client.post(
            "/api/v1/verify/text",
            json={
                "title": "Public Transit Expansion Approved",
                "content": (
                    "City planners approved new electric bus routes following audited "
                    "ridership surveys and public budget hearings."
                ),
                "source_url": "https://www.npr.org/transit-plan",
            },
        )
        art_id = v_resp.get_json()["article_id"]

        ev_resp = client.post(
            "/api/v1/research/events",
            json={"title": "Metro Transit Expansion", "summary": "Transit plan tracking"},
        )
        assert ev_resp.status_code == 201
        assert client.get("/api/v1/research/events").status_code == 200

        cit_resp = client.post(
            f"/api/v1/research/articles/{art_id}/evidence",
            json={
                "citation_title": "City Council Minutes",
                "reference_url": "https://www.npr.org/minutes",
            },
        )
        assert cit_resp.status_code == 201
        assert client.get(f"/api/v1/research/articles/{art_id}/evidence").status_code == 200
        assert client.get(f"/api/v1/research/articles/{art_id}/lineage").status_code == 200

        db.session.remove()
        db.drop_all()

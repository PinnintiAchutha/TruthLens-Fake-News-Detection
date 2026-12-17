"""Integration tests for Phase 104 SARIF, JSON-LD, Markdown, and HTML dossier API routes."""

from __future__ import annotations

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.news.service import NewsService
from truthlens.verification.engine import VerificationService


def test_api_article_dossier_export_endpoints() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        analyst = db.session.query(User).filter_by(username="analyst").one()
        art = NewsService(db.session).submit_text_article(
            title="Municipal water system upgrade passes audit",
            content=(
                "City engineers confirmed that treatment upgrades completed ahead of schedule "
                "across twelve regional pumping stations."
            ),
            author="Elena Rostova",
            actor=analyst,
        )
        VerificationService(db.session).verify_article(art, actor=analyst)

        client = app.test_client()
        client.post(
            "/api/v1/auth/login",
            json={"identifier": "analyst", "password": "AnalystPass!2026"},
        )

        sarif = client.get(f"/api/v1/articles/{art.id}/sarif")
        assert sarif.status_code == 200
        assert sarif.get_json()["version"] == "2.1.0"

        jsonld = client.get(f"/api/v1/articles/{art.id}/jsonld")
        assert jsonld.status_code == 200
        assert jsonld.get_json()["@type"] == "ClaimReview"

        md = client.get(f"/api/v1/articles/{art.id}/brief.md")
        assert md.status_code == 200
        assert b"# TruthLens Verification Brief" in md.data

        html = client.get(f"/api/v1/articles/{art.id}/dossier.html")
        assert html.status_code == 200
        assert b"TruthLens Verification Dossier" in html.data

        db.session.remove()
        db.drop_all()

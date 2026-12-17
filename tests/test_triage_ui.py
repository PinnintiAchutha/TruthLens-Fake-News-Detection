"""Integration tests for Phase 106 Moderation Triage & Diagnostics Web UI."""

from __future__ import annotations

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.news.service import NewsService
from truthlens.verification.engine import VerificationService


def test_admin_triage_ui_rbac_and_priority_rendering() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        analyst = db.session.query(User).filter_by(username="analyst").one()
        art = NewsService(db.session).submit_text_article(
            title="Miracle cure exposed before it gets deleted!",
            content="Shocking truth they don't want you to know! 100% proven miracle cure.",
            actor=analyst,
        )
        VerificationService(db.session).verify_article(art, actor=analyst)

        client = app.test_client()
        client.post(
            "/api/v1/auth/login",
            json={"identifier": "analyst", "password": "AnalystPass!2026"},
        )
        assert client.get("/admin/triage").status_code == 403

        client.post(
            "/api/v1/auth/login",
            json={"identifier": "admin", "password": "AdminPass!2026"},
        )
        resp = client.get("/admin/triage")
        assert resp.status_code == 200
        assert b"Prioritized Moderation Queue" in resp.data
        assert b"Miracle cure exposed" in resp.data

        db.session.remove()
        db.drop_all()

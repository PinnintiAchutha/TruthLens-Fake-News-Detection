"""Integration tests for Phase 105 Fact-Check Cross-Reference Web UI."""

from __future__ import annotations

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.seed import seed_defaults


def test_factchecks_web_ui_register_match_and_deactivate() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        client = app.test_client()

        client.post(
            "/api/v1/auth/login",
            json={"identifier": "admin", "password": "AdminPass!2026"},
        )
        assert client.get("/factchecks").status_code == 200

        reg = client.post(
            "/factchecks",
            data={
                "action": "register",
                "claim_text": "Drinking lemon vinegar melts arterial plaque instantly",
                "raw_rating": "False",
                "publisher_name": "Reuters Fact Check",
                "reference_url": "https://www.reuters.com/fact-check/lemon-vinegar",
                "language": "en",
            },
            follow_redirects=True,
        )
        assert reg.status_code == 200
        assert b"Fact-check reference registered." in reg.data

        matched = client.post(
            "/factchecks",
            data={
                "action": "match",
                "match_title": "Drinking lemon vinegar melts arterial plaque instantly",
                "match_content": "Viral claim about lemon vinegar.",
            },
        )
        assert matched.status_code == 200
        assert b"Matches Found: 1" in matched.data

        deact = client.post("/factchecks/1/deactivate", follow_redirects=True)
        assert deact.status_code == 200
        assert b"Fact-check reference deactivated." in deact.data

        db.session.remove()
        db.drop_all()

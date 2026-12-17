"""Tests for Phase 33 Advanced Rule Management UI (rollback, sandbox, policy management)."""

from __future__ import annotations

import pytest

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import VerificationRule
from truthlens.database.seed import seed_defaults


@pytest.fixture()
def rule_ui_app():
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        yield app, app.test_client()
        db.session.remove()
        db.drop_all()


def test_rule_management_ui_rollback_sandbox_and_policies(rule_ui_app) -> None:
    app, client = rule_ui_app
    with app.app_context():
        rule = db.session.query(VerificationRule).first()
        assert rule is not None
        rule_id = rule.id
        rule_code = rule.rule_code

    # Non-admin blocked
    client.post(
        "/api/v1/auth/login",
        json={"identifier": "analyst", "password": "AnalystPass!2026"},
    )
    assert client.get("/admin/rules").status_code == 403

    # Admin workflow
    client.post(
        "/api/v1/auth/login",
        json={"identifier": "admin", "password": "AdminPass!2026"},
    )
    page = client.get("/admin/rules")
    assert page.status_code == 200
    assert b"Interactive Rule Sandbox Tester" in page.data
    assert b"Verification Policy Profiles" in page.data

    upd1 = client.post(
        f"/admin/rules/{rule_id}/update",
        data={
            "weight": "12.0",
            "max_impact": "24.0",
            "threshold_value": "1.0",
            "is_enabled": "on",
            "change_note": "Tune baseline",
        },
        follow_redirects=True,
    )
    assert upd1.status_code == 200
    assert b"v1" in upd1.data

    upd2 = client.post(
        f"/admin/rules/{rule_id}/update",
        data={
            "weight": "22.0",
            "max_impact": "30.0",
            "threshold_value": "1.0",
            "is_enabled": "on",
            "change_note": "Raise weight",
        },
        follow_redirects=True,
    )
    assert upd2.status_code == 200

    rb = client.post(
        f"/admin/rules/{rule_id}/rollback",
        data={"version_number": "1"},
        follow_redirects=True,
    )
    assert rb.status_code == 200
    assert b"Rolled back rule to v1" in rb.data

    sb = client.post(
        "/admin/rules/sandbox",
        data={
            "rule_code": rule_code,
            "title": "SHOCKING SECRET REVEALED!!!",
            "content": "Miracle cure exposed by anonymous whistleblower right now!!!",
            "source_url": "https://www.bbc.com/news/test",
        },
    )
    assert sb.status_code == 200
    assert b"Triggered:" in sb.data

    pol = client.post(
        "/admin/rules/policies",
        data={
            "name": "Regional Investigative Desk",
            "pipeline_name": "default",
            "low_max": "22.0",
        },
        follow_redirects=True,
    )
    assert pol.status_code == 200
    assert b"Regional Investigative Desk" in pol.data

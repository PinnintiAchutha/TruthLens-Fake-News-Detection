"""End-to-end integration tests across all 16 TruthLens Web UI pages."""

from __future__ import annotations

from pathlib import Path

import pytest

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.seed import seed_defaults


@pytest.fixture()
def web_client(tmp_path: Path):
    app = create_app("testing", init_db_tables=True)
    app.config["REPORT_EXPORT_DIR"] = tmp_path / "reports"
    app.config["BACKUP_DIR"] = tmp_path / "backups"
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        yield app, app.test_client()
        db.session.remove()
        db.drop_all()


def _login(client, identifier: str, password: str) -> None:
    resp = client.post(
        "/auth/login",
        data={"identifier": identifier, "password": password},
        follow_redirects=True,
    )
    assert resp.status_code == 200


def test_registration_login_and_all_16_pages_render(web_client) -> None:
    _, client = web_client

    assert client.get("/auth/login").status_code == 200
    assert client.get("/auth/register").status_code == 200

    # Register a new analyst via the form
    reg = client.post(
        "/auth/register",
        data={
            "username": "newanalyst",
            "full_name": "New Analyst",
            "email": "newanalyst@example.com",
            "password": "Password!2026",
            "confirm_password": "Password!2026",
        },
        follow_redirects=True,
    )
    assert reg.status_code == 200
    assert b"Verification Command Center" in reg.data

    # Submit text verification via web form
    verify_res = client.post(
        "/verify/text",
        data={
            "title": "Public Health Agency Releases Annual Immunization Report",
            "content": (
                "The national public health agency published its audited annual immunization "
                "report on Tuesday covering regional clinic participation, cold-chain supply "
                "metrics, and county-level vaccination outreach programs across fifty districts."
            ),
            "source_url": "https://www.cdc.gov/reports/annual-immunization",
            "author": "Dr. Elena Gomez",
            "published_at": "2026-12-10",
            "category_id": 0,
        },
        follow_redirects=True,
    )
    assert verify_res.status_code == 200
    assert b"Rule Execution Breakdown" in verify_res.data
    assert b"Low suspicion" in verify_res.data

    # Check analyst-accessible pages
    for path in (
        "/",
        "/verify/text",
        "/verify/url",
        "/verification/results/1",
        "/history",
        "/sources",
        "/keywords",
        "/analytics",
        "/reports",
        "/profile",
    ):
        resp = client.get(path)
        assert resp.status_code == 200, f"Expected 200 for {path}, got {resp.status_code}"

    # Analyst should receive 403 on admin pages
    assert client.get("/admin").status_code == 403
    assert client.get("/admin/users").status_code == 403

    # Sign out and log in as admin
    client.post("/auth/logout", follow_redirects=True)
    _login(client, "admin", "AdminPass!2026")

    for admin_path in ("/admin", "/admin/users", "/admin/audit-logs", "/admin/settings"):
        resp = client.get(admin_path)
        assert resp.status_code == 200, f"Expected 200 for {admin_path}, got {resp.status_code}"

    # Export CSV report via web route
    csv_resp = client.post("/reports/csv", data={"assessment": ""}, follow_redirects=True)
    assert csv_resp.status_code == 200
    assert b"Public Health Agency Releases Annual Immunization Report" in csv_resp.data

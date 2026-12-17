"""Additional integration, CLI, logging, and edge-case tests."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import pytest

from truthlens.app import create_app
from truthlens.cli import main as cli_main
from truthlens.database.extensions import db
from truthlens.database.models import NewsArticle, VerificationResult
from truthlens.monitoring.logger import configure_logging
from truthlens.sources.service import SourceRegistryService


@pytest.fixture()
def full_client(tmp_path: Path):
    app = create_app("testing", init_db_tables=True)
    app.config["REPORT_EXPORT_DIR"] = tmp_path / "reports"
    app.config["BACKUP_DIR"] = tmp_path / "backups"
    with app.app_context():
        from truthlens.database.seed import seed_defaults

        seed_defaults(db.session, create_demo_users=True)
        yield app, app.test_client()
        db.session.remove()
        db.drop_all()


def test_structured_logging_writes_json_file(tmp_path: Path) -> None:
    logging.getLogger("truthlens").disabled = True
    logger = configure_logging(log_dir=tmp_path, level=logging.INFO)
    assert logger.disabled is False
    logger.info("Structured audit test", extra={"request_id": "req-123", "status_code": 200})
    for handler in logger.handlers:
        handler.flush()
        handler.close()
    logger.handlers.clear()
    content = (tmp_path / "truthlens.log").read_text(encoding="utf-8")
    assert '"request_id": "req-123"' in content
    assert '"message": "Structured audit test"' in content


def test_cli_init_db_and_seed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "cli_test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    # Reload settings uri via monkeypatching BaseConfig
    from truthlens.config import settings

    monkeypatch.setattr(settings.DevelopmentConfig, "SQLALCHEMY_DATABASE_URI", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setattr(sys, "argv", ["truthlens", "seed", "--demo-users"])
    assert cli_main() == 0
    assert db_file.exists()


def test_web_admin_sources_keywords_profile_and_reports_workflows(full_client) -> None:
    app, client = full_client

    # Login as admin
    resp = client.post(
        "/auth/login",
        data={"identifier": "admin", "password": "AdminPass!2026"},
        follow_redirects=True,
    )
    assert resp.status_code == 200

    # Source management workflows: trusted, blocked, publisher, category
    assert (
        client.post(
            "/sources",
            data={
                "trusted-domain": "economist.com",
                "trusted-organization_name": "The Economist",
                "trusted-trust_weight": "22",
                "trusted-category": "News",
                "trusted-submit": "Add Trusted Domain",
            },
            follow_redirects=True,
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/sources",
            data={
                "blocked-domain": "fake-viral.example",
                "blocked-reason": "Fabricated stories",
                "blocked-severity": "high",
                "blocked-penalty_weight": "40",
                "blocked-submit": "Block Domain",
            },
            follow_redirects=True,
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/sources",
            data={
                "pub-name": "Economist",
                "pub-domain": "economist.com",
                "pub-country": "UK",
                "pub-editorial_tier": "standard",
                "pub-reliability_score": "88",
                "pub-submit": "Save Publisher",
            },
            follow_redirects=True,
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/sources",
            data={
                "cat-name": "Science Policy",
                "cat-description": "Research policy",
                "cat-submit": "Add Category",
            },
            follow_redirects=True,
        ).status_code
        == 200
    )

    # Keyword management
    kw_resp = client.post(
        "/keywords",
        data={
            "phrase": "secret underground cure",
            "category": "health_hoax",
            "weight": "18",
            "description": "Test pattern",
        },
        follow_redirects=True,
    )
    assert kw_resp.status_code == 200
    assert b"secret underground cure" in kw_resp.data

    # Verify text, reverify, moderate, feedback, and export PDF
    client.post(
        "/verify/text",
        data={
            "title": "Municipal Transit Study Published",
            "content": (
                "Regional transit planners published an engineering study detailing "
                "bus rapid transit lane utilization and rider travel-time savings."
            ),
            "category_id": 0,
        },
        follow_redirects=True,
    )
    with app.app_context():
        art = db.session.query(NewsArticle).first()
        res = db.session.query(VerificationResult).first()
        assert art is not None and res is not None
        art_id, res_id = art.id, res.id

    assert client.post(f"/verification/reverify/{art_id}", follow_redirects=True).status_code == 200
    assert (
        client.post(
            f"/verification/moderate/{art_id}",
            data={"moderation_status": "approved", "moderation_notes": "Checked"},
            follow_redirects=True,
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/verification/results/{art_id}",
            data={"feedback_type": "accuracy_note", "rating": 5, "comment": "Accurate score."},
            follow_redirects=True,
        ).status_code
        == 200
    )
    pdf_dl = client.post(f"/reports/pdf/{res_id}", follow_redirects=True)
    assert pdf_dl.status_code == 200
    assert pdf_dl.data.startswith(b"%PDF-")

    # Admin backups, settings, profile, and notifications
    assert (
        client.post("/admin/backups/create", data={"notes": "web backup"}, follow_redirects=True)
        .status_code
        == 200
    )
    assert (
        client.post("/admin/backups/1/restore", follow_redirects=True).status_code == 200
    )
    assert (
        client.post(
            "/admin/settings",
            data={"setting_key": "site_title", "setting_value": "TruthLens Enterprise"},
            follow_redirects=True,
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/profile",
            data={
                "prof-full_name": "Updated Admin",
                "prof-email": "admin@truthlens.local",
                "prof-submit": "Update Profile",
            },
            follow_redirects=True,
        ).status_code
        == 200
    )
    assert client.post("/notifications/read-all", follow_redirects=True).status_code == 200

    # API secondary endpoints
    assert client.get(f"/api/v1/articles/{art_id}").status_code == 200
    assert client.get("/api/v1/sources/blocked").status_code == 200
    assert client.get("/api/v1/notifications").status_code == 200
    assert client.post("/api/v1/notifications/read-all").status_code == 200
    assert client.get("/api/v1/monitoring/performance").status_code == 200
    assert client.post("/api/v1/auth/logout").status_code == 200


def test_source_registry_delete_and_toggle(full_client) -> None:
    app, _ = full_client
    with app.app_context():
        svc = SourceRegistryService(db.session)
        td = svc.add_trusted_domain(domain="ap.org", organization_name="AP")
        svc.toggle_trusted_domain(td.id)
        assert td.is_active is False
        svc.delete_trusted_domain(td.id)

        bd = svc.add_blocked_domain(domain="spam-news.example", reason="Spam")
        svc.delete_blocked_domain(bd.id)

        kw = svc.add_keyword(phrase="click here fast", weight=10.0)
        svc.delete_keyword(kw.id)

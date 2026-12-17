"""Tests for Phase 24 DB optimization, backup recovery drills, caching, and readiness."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.app import create_app
from truthlens.database.cache import registry_cache
from truthlens.database.extensions import Base, db
from truthlens.database.maintenance import BackupAutomationService, DatabaseOptimizerService
from truthlens.database.models import RequestMetric
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.health import PlatformMonitorService
from truthlens.sources.service import SourceRegistryService


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s, create_demo_users=True)
        yield s
    engine.dispose()


def test_db_optimizer_and_backup_recovery_drill(session: Session, tmp_path: Path) -> None:
    opt = DatabaseOptimizerService(session)
    assert opt.run_analyze()["status"] == "analyzed"
    inv = opt.get_index_inventory()
    assert "news_articles" in inv
    assert len(opt.explain_hot_queries()) == 3

    bkp_svc = BackupAutomationService(session)
    r1 = bkp_svc.create_and_prune(backup_dir=tmp_path, keep_latest=2)
    bkp_svc.create_and_prune(backup_dir=tmp_path, keep_latest=2)
    r3 = bkp_svc.create_and_prune(backup_dir=tmp_path, keep_latest=2)
    assert r3["pruned"] == 1

    drill = bkp_svc.run_recovery_drill(r3["created_backup_id"])
    assert drill["checksum_verified"] is True
    assert drill["isolated_restore_passed"] is True
    assert drill["restored_counts"]["trusted_domains"] >= 5
    assert r1["created_backup_id"] != r3["created_backup_id"]


def test_source_registry_cache_and_platform_monitor(session: Session) -> None:
    registry_cache.clear()
    src_svc = SourceRegistryService(session=session)
    assert src_svc.find_trusted_match("reuters.com") is not None
    hits_before = registry_cache.stats()["hits"]
    assert src_svc.find_trusted_match("reuters.com") is not None
    assert registry_cache.stats()["hits"] > hits_before

    # Adding new domain invalidates cache safely
    src_svc.add_trusted_domain(domain="economist.com", organization_name="The Economist")
    assert src_svc.find_trusted_match("economist.com") is not None

    session.add(
        RequestMetric(endpoint="web.dashboard", method="GET", status_code=200, duration_ms=8.5)
    )
    session.commit()
    mon = PlatformMonitorService(session)
    readiness = mon.readiness_check()
    assert readiness["status"] == "ready"
    assert readiness["database_connected"] is True
    breakdown = mon.endpoint_latency_breakdown()
    assert breakdown[0]["endpoint"] == "web.dashboard"


def test_phase24_api_endpoints(tmp_path: Path) -> None:
    app = create_app("testing", init_db_tables=True)
    app.config["BACKUP_DIR"] = tmp_path / "backups"
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        client = app.test_client()
        client.post(
            "/api/v1/auth/login",
            json={"identifier": "admin", "password": "AdminPass!2026"},
        )
        assert client.get("/api/v1/monitoring/system").status_code == 200
        db_opt = client.get("/api/v1/admin/db-optimize")
        assert db_opt.status_code == 200
        assert db_opt.get_json()["analyze"]["status"] == "analyzed"
        bkp = BackupAutomationService(db.session).create_and_prune(backup_dir=tmp_path)
        drill = client.post(f"/api/v1/admin/recovery-drill/{bkp['created_backup_id']}")
        assert drill.status_code == 200
        assert drill.get_json()["isolated_restore_passed"] is True
        db.session.remove()
        db.drop_all()

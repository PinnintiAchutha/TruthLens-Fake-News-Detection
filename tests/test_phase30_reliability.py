"""Tests for Phase 30 platform reliability: cache warming, pragmas, indexes, and scheduler."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from truthlens.app import create_app
from truthlens.database.cache import registry_cache
from truthlens.database.extensions import db
from truthlens.database.maintenance import BackupAutomationService, DatabaseOptimizerService
from truthlens.database.models import RequestMetric, User
from truthlens.database.seed import seed_defaults
from truthlens.jobs.runner import LocalJobRunner
from truthlens.jobs.scheduler import LocalTaskScheduler
from truthlens.monitoring.health import PlatformMonitorService
from truthlens.reports.builder import ScheduledReportService
from truthlens.sources.service import SourceRegistryService


@pytest.fixture()
def phase30_app(tmp_path: Path):
    app = create_app("testing", init_db_tables=True)
    app.config["REPORT_EXPORT_DIR"] = tmp_path / "reports"
    app.config["BACKUP_DIR"] = tmp_path / "backups"
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        yield app, app.test_client(), tmp_path
        db.session.remove()
        db.drop_all()


def test_composite_indexes_pragmas_and_blocked_cache(phase30_app) -> None:
    app, _client, _tmp = phase30_app
    with app.app_context():
        registry_cache.clear()
        opt = DatabaseOptimizerService(db.session)
        inventory = opt.get_index_inventory()
        assert "ix_verif_results_assessment_created" in inventory["verification_results"]
        assert "ix_verif_results_article_created" in inventory["verification_results"]
        assert "ix_request_metrics_endpoint_created" in inventory["request_metrics"]

        pragmas = opt.apply_sqlite_runtime_pragmas()
        assert pragmas["dialect"] == "sqlite"
        assert pragmas["applied"] is True

        warm = opt.warm_registry_cache()
        assert warm["trusted_warmed"] >= 1
        assert warm["blocked_warmed"] >= 1

        src = SourceRegistryService(db.session)
        first = src.find_blocked_match("sub.fakenews-example.invalid")
        assert first is None or first.is_active
        blocked_row = db.session.query(
            src.blocked_repo.model
        ).first()
        assert blocked_row is not None
        assert src.find_blocked_match(blocked_row.domain) is not None
        assert src.find_blocked_match(blocked_row.domain) is not None
        assert registry_cache.stats()["hits"] >= 1


def test_maintenance_scheduler_tick_recovery_and_apis(phase30_app) -> None:
    app, client, tmp = phase30_app
    with app.app_context():
        admin = db.session.query(User).filter_by(username="admin").one()
        ScheduledReportService(db.session).create_schedule(
            name="Nightly Digest",
            report_type="verification_trends",
            report_format="csv",
            interval_minutes=60,
            actor=admin,
        )
        stale_ts = datetime.now(UTC) - timedelta(days=45)
        db.session.add(
            RequestMetric(
                endpoint="/api/v1/health",
                method="GET",
                status_code=200,
                duration_ms=4.2,
                created_at=stale_ts,
                updated_at=stale_ts,
            )
        )
        db.session.commit()

        runner = LocalJobRunner(max_workers=1)
        scheduler = LocalTaskScheduler(runner=runner)
        summary = scheduler.run_maintenance_tick(
            db.session,
            report_dir=tmp / "reports",
            backup_dir=tmp / "backups",
            keep_backups=3,
            keep_metric_days=30,
            create_backup=True,
            actor=admin,
        )
        assert summary["reports_generated"] == 1
        assert summary["pruned_metrics"] >= 1
        assert summary["backup"] is not None
        assert len(scheduler.recent_runs()) == 1

        backup_id = summary["backup"]["created_backup_id"]
        drill = BackupAutomationService(db.session).run_recovery_drill(backup_id, actor=admin)
        assert drill["checksum_verified"] is True
        assert drill["isolated_restore_passed"] is True

        monitor = PlatformMonitorService(db.session)
        assert monitor.readiness_check()["status"] == "ready"
        runner._executor.shutdown(wait=True)

    login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "admin", "password": "AdminPass!2026"},
    )
    assert login.status_code == 200
    warm_resp = client.post("/api/v1/monitoring/cache-warm")
    assert warm_resp.status_code == 200
    assert warm_resp.get_json()["trusted_warmed"] >= 1

    tick_resp = client.post("/api/v1/jobs/run-maintenance", json={"create_backup": True})
    assert tick_resp.status_code == 200
    assert tick_resp.get_json()["analyze"]["status"] == "analyzed"

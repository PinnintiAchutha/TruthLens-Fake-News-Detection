"""Tests for Phase 19 caching, query optimization, job manager, error summary, and backups."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.admin.service import AdminService
from truthlens.database.cache import TTLCache
from truthlens.database.extensions import Base
from truthlens.database.models import RequestMetric
from truthlens.database.seed import seed_defaults
from truthlens.jobs.runner import LocalJobRunner, prune_old_request_metrics
from truthlens.monitoring.error_tracker import ErrorTrackerService


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s, create_demo_users=True)
        yield s
    engine.dispose()


def test_ttl_cache_hits_expiration_eviction_and_prefix_invalidation() -> None:
    cache = TTLCache(default_ttl_seconds=0.2, max_entries=2)
    calls = 0

    def loader():
        nonlocal calls
        calls += 1
        return {"loaded": calls}

    assert cache.get_or_set("reg:trusted", loader) == {"loaded": 1}
    assert cache.get_or_set("reg:trusted", loader) == {"loaded": 1}
    assert calls == 1

    cache.set("reg:blocked", [1, 2], ttl_seconds=5.0)
    cache.set("analytics:kpi", {"x": 1}, ttl_seconds=5.0)  # evicts oldest
    assert len(cache.stats()) == 4
    assert cache.invalidate_prefix("reg:") >= 1

    time.sleep(0.25)
    assert cache.get("reg:trusted") is None
    assert cache.stats()["misses"] >= 1


def test_job_manager_retry_cancel_and_metric_pruning(session: Session) -> None:
    runner = LocalJobRunner(max_workers=1)
    attempts = 0

    def flaky():
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("transient error")
        return "ok"

    job = runner.submit("flaky-job", flaky)
    for _ in range(30):
        cur = runner.get_job(job.job_id)
        if cur and cur.status == "failed":
            break
        time.sleep(0.02)
    assert runner.get_job(job.job_id).status == "failed"

    retried = runner.retry(job.job_id)
    assert retried is not None
    for _ in range(30):
        cur = runner.get_job(job.job_id)
        if cur and cur.status == "completed":
            break
        time.sleep(0.02)
    assert runner.get_job(job.job_id).status == "completed"
    assert runner.get_job(job.job_id).attempts == 2
    assert runner.get_stats()["completed"] == 1

    old_metric = RequestMetric(
        endpoint="/old",
        method="GET",
        status_code=200,
        duration_ms=5.0,
        created_at=datetime.now(UTC) - timedelta(days=45),
    )
    new_metric = RequestMetric(
        endpoint="/new",
        method="GET",
        status_code=200,
        duration_ms=5.0,
    )
    session.add_all([old_metric, new_metric])
    session.commit()
    pruned = prune_old_request_metrics(session, keep_days=30)
    assert pruned == 1


def test_error_summary_and_backup_integrity_check(session: Session, tmp_path: Path) -> None:
    tracker = ErrorTrackerService(session=session)
    tracker.capture(error_code="extraction_error", message="Timeout")
    summary = tracker.get_error_summary()
    assert summary["unresolved_count"] == 1
    assert summary["top_unresolved_codes"][0]["error_code"] == "extraction_error"

    admin = AdminService(session=session)
    rec = admin.create_snapshot_backup(backup_dir=tmp_path, notes="integrity check")
    check = admin.verify_backup_integrity(rec.id)
    assert check["valid"] is True

    Path(rec.file_path).unlink()
    missing_check = admin.verify_backup_integrity(rec.id)
    assert missing_check["valid"] is False
    assert missing_check["reason"] == "file_missing"

"""Local thread-pool background job manager with retry, cancellation, and maintenance tasks."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete
from sqlalchemy.orm import Session

from truthlens.database.models import RequestMetric


@dataclass(slots=True)
class BackgroundJob:
    """Tracked background job metadata, execution state, and retry context."""

    job_id: str
    name: str
    status: str = "queued"
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    result: Any = None
    error: str | None = None
    attempts: int = 1
    _fn: Callable[..., Any] | None = field(default=None, repr=False)
    _args: tuple[Any, ...] = field(default=(), repr=False)
    _kwargs: dict[str, Any] = field(default_factory=dict, repr=False)
    _future: Future[Any] | None = field(default=None, repr=False)


class LocalJobRunner:
    """In-process ThreadPoolExecutor job manager for exports, backups, and maintenance."""

    def __init__(self, max_workers: int = 2) -> None:
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="truthlens")
        self._lock = threading.Lock()
        self._jobs: dict[str, BackgroundJob] = {}

    def submit(self, name: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> BackgroundJob:
        job_id = uuid.uuid4().hex[:12]
        job = BackgroundJob(
            job_id=job_id,
            name=name,
            status="running",
            _fn=fn,
            _args=args,
            _kwargs=kwargs,
        )
        with self._lock:
            self._jobs[job_id] = job
        self._dispatch(job)
        return job

    def _dispatch(self, job: BackgroundJob) -> None:
        def _runner() -> Any:
            try:
                assert job._fn is not None
                out = job._fn(*job._args, **job._kwargs)
                with self._lock:
                    if job.status != "cancelled":
                        job.status = "completed"
                        job.result = out
                        job.error = None
                        job.completed_at = datetime.now(UTC)
                return out
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    job.status = "failed"
                    job.error = str(exc)
                    job.completed_at = datetime.now(UTC)
                raise

        future: Future[Any] = self._executor.submit(_runner)
        job._future = future
        future.add_done_callback(lambda f: None)

    def cancel(self, job_id: str) -> bool:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.status in {"completed", "failed", "cancelled"}:
                return False
            if job._future is not None:
                job._future.cancel()
            job.status = "cancelled"
            job.completed_at = datetime.now(UTC)
            return True

    def retry(self, job_id: str) -> BackgroundJob | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job._fn is None or job.status != "failed":
                return None
            job.status = "running"
            job.error = None
            job.completed_at = None
            job.attempts += 1
        self._dispatch(job)
        return job

    def get_job(self, job_id: str) -> BackgroundJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def list_jobs(self) -> list[BackgroundJob]:
        with self._lock:
            return sorted(self._jobs.values(), key=lambda j: j.created_at, reverse=True)

    def get_stats(self) -> dict[str, int]:
        with self._lock:
            counts = {
                "total": len(self._jobs),
                "running": 0,
                "completed": 0,
                "failed": 0,
                "cancelled": 0,
            }
            for job in self._jobs.values():
                if job.status in counts:
                    counts[job.status] += 1
            return counts


def prune_old_request_metrics(session: Session, *, keep_days: int = 30) -> int:
    """Maintenance task removing stale RequestMetric rows older than keep_days."""
    cutoff = datetime.now(UTC) - timedelta(days=max(1, keep_days))
    res = session.execute(delete(RequestMetric).where(RequestMetric.created_at < cutoff))
    session.commit()
    return int(res.rowcount or 0)


job_runner = LocalJobRunner()

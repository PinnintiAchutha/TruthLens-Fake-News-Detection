"""Local thread-pool background job runner for async tasks without external brokers."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(slots=True)
class BackgroundJob:
    """Tracked background job metadata and execution state."""

    job_id: str
    name: str
    status: str = "queued"
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    result: Any = None
    error: str | None = None


class LocalJobRunner:
    """In-process ThreadPoolExecutor job queue for exports, backups, and batch checks."""

    def __init__(self, max_workers: int = 2) -> None:
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="truthlens")
        self._lock = threading.Lock()
        self._jobs: dict[str, BackgroundJob] = {}

    def submit(self, name: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> BackgroundJob:
        job_id = uuid.uuid4().hex[:12]
        job = BackgroundJob(job_id=job_id, name=name, status="running")
        with self._lock:
            self._jobs[job_id] = job

        def _runner() -> Any:
            try:
                out = fn(*args, **kwargs)
                with self._lock:
                    job.status = "completed"
                    job.result = out
                    job.completed_at = datetime.now(UTC)
                return out
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    job.status = "failed"
                    job.error = str(exc)
                    job.completed_at = datetime.now(UTC)
                raise

        future: Future[Any] = self._executor.submit(_runner)
        future.add_done_callback(lambda f: None)
        return job

    def get_job(self, job_id: str) -> BackgroundJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def list_jobs(self) -> list[BackgroundJob]:
        with self._lock:
            return sorted(self._jobs.values(), key=lambda j: j.created_at, reverse=True)


job_runner = LocalJobRunner()

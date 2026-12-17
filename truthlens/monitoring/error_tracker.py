"""Error tracking and HTTP performance monitoring services."""

from __future__ import annotations

import traceback
from collections import Counter

import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import ErrorLog, RequestMetric
from truthlens.database.repository import BaseRepository, PageResult
from truthlens.monitoring.exceptions import NotFoundError


class ErrorTrackerService:
    """Captures and manages application error logs in the database."""

    def __init__(self, session: Session | None = None) -> None:
        self.repo = BaseRepository(ErrorLog, session=session)

    def capture(
        self,
        *,
        error_code: str,
        message: str,
        path: str | None = None,
        method: str | None = None,
        exc: BaseException | None = None,
        user_id: int | None = None,
    ) -> ErrorLog:
        tb_text = ""
        if exc is not None:
            tb_text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        entry = ErrorLog(
            error_code=error_code[:64],
            message=message[:4000],
            path=path[:512] if path else None,
            method=method[:16] if method else None,
            traceback_text=tb_text[:12000],
            user_id=user_id,
        )
        return self.repo.add(entry)

    def list_errors(
        self,
        *,
        resolved: bool | None = None,
        page: int = 1,
        per_page: int = 25,
    ) -> PageResult[ErrorLog]:
        stmt = select(ErrorLog).order_by(ErrorLog.created_at.desc(), ErrorLog.id.desc())
        if resolved is not None:
            stmt = stmt.where(ErrorLog.resolved.is_(resolved))
        return self.repo.paginate(stmt, page=page, per_page=per_page)

    def mark_resolved(self, error_id: int) -> ErrorLog:
        entry = self.repo.get(error_id)
        if entry is None:
            raise NotFoundError(f"ErrorLog #{error_id} not found.")
        entry.resolved = True
        self.repo.commit()
        return entry

    def get_error_summary(self) -> dict[str, object]:
        all_rows = self.repo.list_all(order_by=ErrorLog.id.desc(), limit=500)
        unresolved = [r for r in all_rows if not r.resolved]
        code_counts = Counter(r.error_code for r in unresolved)
        return {
            "total_sampled": len(all_rows),
            "unresolved_count": len(unresolved),
            "top_unresolved_codes": [
                {"error_code": code, "count": cnt} for code, cnt in code_counts.most_common(5)
            ],
        }


class PerformanceMonitorService:
    """Records HTTP request timing and computes deterministic latency summaries."""

    def __init__(self, session: Session | None = None) -> None:
        self.repo = BaseRepository(RequestMetric, session=session)

    def record(
        self,
        *,
        endpoint: str,
        method: str,
        status_code: int,
        duration_ms: float,
    ) -> RequestMetric:
        metric = RequestMetric(
            endpoint=endpoint[:160],
            method=method[:16],
            status_code=status_code,
            duration_ms=round(max(0.0, duration_ms), 3),
        )
        return self.repo.add(metric)

    def get_summary(self, *, limit: int = 500) -> dict[str, float | int]:
        rows = self.repo.list_all(order_by=RequestMetric.id.desc(), limit=limit)
        if not rows:
            return {
                "sample_count": 0,
                "avg_ms": 0.0,
                "p50_ms": 0.0,
                "p95_ms": 0.0,
                "max_ms": 0.0,
                "error_rate_pct": 0.0,
            }
        durations = np.array([r.duration_ms for r in rows], dtype=float)
        error_count = sum(1 for r in rows if r.status_code >= 500)
        return {
            "sample_count": len(rows),
            "avg_ms": round(float(np.mean(durations)), 2),
            "p50_ms": round(float(np.percentile(durations, 50)), 2),
            "p95_ms": round(float(np.percentile(durations, 95)), 2),
            "max_ms": round(float(np.max(durations)), 2),
            "error_rate_pct": round((error_count / len(rows)) * 100.0, 2),
        }

"""Phase 24 Structured Application Monitoring, Readiness, and Endpoint Telemetry."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from truthlens.database.cache import registry_cache
from truthlens.database.models import RequestMetric
from truthlens.jobs.runner import job_runner
from truthlens.monitoring.error_tracker import ErrorTrackerService, PerformanceMonitorService


class PlatformMonitorService:
    """Consolidated readiness checks and per-endpoint performance analytics."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def readiness_check(self) -> dict[str, Any]:
        db_ok = False
        try:
            self.session.execute(text("SELECT 1"))
            db_ok = True
        except Exception:  # noqa: BLE001
            db_ok = False

        return {
            "status": "ready" if db_ok else "degraded",
            "database_connected": db_ok,
            "cache": registry_cache.stats(),
            "jobs": job_runner.get_stats(),
            "errors": ErrorTrackerService(self.session).get_error_summary(),
            "performance": PerformanceMonitorService(self.session).get_summary(),
        }

    def endpoint_latency_breakdown(self, *, limit: int = 500) -> list[dict[str, Any]]:
        rows = list(
            self.session.scalars(
                select(RequestMetric).order_by(RequestMetric.id.desc()).limit(limit)
            ).all()
        )
        if not rows:
            return []

        df = pd.DataFrame(
            [
                {
                    "endpoint": r.endpoint,
                    "duration_ms": float(r.duration_ms),
                    "is_5xx": 1 if r.status_code >= 500 else 0,
                }
                for r in rows
            ]
        )
        out: list[dict[str, Any]] = []
        for endpoint, grp in df.groupby("endpoint"):
            vals = grp["duration_ms"].to_numpy(dtype=float)
            out.append(
                {
                    "endpoint": str(endpoint),
                    "requests": len(grp),
                    "avg_ms": round(float(np.mean(vals)), 2),
                    "p95_ms": round(float(np.percentile(vals, 95)), 2),
                    "errors_5xx": int(grp["is_5xx"].sum()),
                }
            )
        out.sort(key=lambda r: r["requests"], reverse=True)
        return out

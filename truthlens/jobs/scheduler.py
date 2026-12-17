"""Phase 30 Local Task Scheduler & Platform Maintenance Coordinator."""

from __future__ import annotations

import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from truthlens.database.maintenance import BackupAutomationService, DatabaseOptimizerService
from truthlens.database.models import User
from truthlens.jobs.runner import BackgroundJob, LocalJobRunner, prune_old_request_metrics
from truthlens.monitoring.audit import AuditService
from truthlens.reports.builder import ScheduledReportService


class LocalTaskScheduler:
    """Deterministic maintenance tick coordinator backed by LocalJobRunner."""

    def __init__(self, runner: LocalJobRunner | None = None) -> None:
        self._runner = runner
        self._lock = threading.Lock()
        self._history: list[dict[str, Any]] = []

    def run_maintenance_tick(
        self,
        session: Session,
        *,
        report_dir: Path,
        backup_dir: Path,
        keep_backups: int = 10,
        keep_metric_days: int = 30,
        create_backup: bool = True,
        actor: User | None = None,
    ) -> dict[str, Any]:
        """Execute scheduled reports, backup retention, metric pruning, and DB optimization."""
        optimizer = DatabaseOptimizerService(session)
        pragma_info = optimizer.apply_sqlite_runtime_pragmas()
        warm_info = optimizer.warm_registry_cache()
        analyze_info = optimizer.run_analyze()

        due_reports = ScheduledReportService(session=session).run_due_schedules(
            output_dir=report_dir
        )
        pruned_metrics = prune_old_request_metrics(session, keep_days=keep_metric_days)

        backup_result: dict[str, Any] | None = None
        if create_backup:
            backup_result = BackupAutomationService(session).create_and_prune(
                backup_dir=backup_dir,
                keep_latest=keep_backups,
                actor=actor,
            )

        summary = {
            "executed_at": datetime.now(UTC).isoformat(),
            "reports_generated": len(due_reports),
            "pruned_metrics": pruned_metrics,
            "backup": backup_result,
            "pragmas": pragma_info,
            "cache_warmed": warm_info,
            "analyze": analyze_info,
        }
        AuditService(session=session).log(
            action="system.maintenance_tick",
            resource_type="scheduler",
            actor=actor,
            details={
                "reports_generated": summary["reports_generated"],
                "pruned_metrics": pruned_metrics,
                "backup_created": bool(backup_result),
            },
        )
        with self._lock:
            self._history.insert(0, summary)
            self._history = self._history[:25]
        return summary

    def enqueue_maintenance_tick(
        self,
        session_factory: Any,
        *,
        report_dir: Path,
        backup_dir: Path,
        keep_backups: int = 10,
    ) -> BackgroundJob:
        """Dispatch a maintenance tick onto the configured LocalJobRunner."""
        if self._runner is None:
            raise RuntimeError("LocalTaskScheduler has no runner configured.")

        def _work() -> dict[str, Any]:
            with session_factory() as sess:
                return self.run_maintenance_tick(
                    sess,
                    report_dir=report_dir,
                    backup_dir=backup_dir,
                    keep_backups=keep_backups,
                )

        return self._runner.submit("platform.maintenance_tick", _work)

    def recent_runs(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history)

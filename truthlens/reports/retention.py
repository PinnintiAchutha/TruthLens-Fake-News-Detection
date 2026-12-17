"""Report lifecycle retention evaluator and expired artifact pruner."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import Report


@dataclass(slots=True)
class RetentionSweepResult:
    """Summary of expired report files and records identified or pruned."""

    retention_days: int
    dry_run: bool
    inspected_records: int
    expired_records: int
    deleted_files: int
    freed_bytes: int
    expired_ids: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "retention_days": self.retention_days,
            "dry_run": self.dry_run,
            "inspected_records": self.inspected_records,
            "expired_records": self.expired_records,
            "deleted_files": self.deleted_files,
            "freed_bytes": self.freed_bytes,
            "expired_ids": list(self.expired_ids),
        }


class ReportRetentionService:
    """Enforces configurable retention TTLs on generated report files and DB rows."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def sweep(
        self,
        *,
        retention_days: int = 90,
        dry_run: bool = True,
        reference_now: datetime | None = None,
    ) -> RetentionSweepResult:
        now = (reference_now or datetime.now(UTC)).astimezone(UTC)
        cutoff = now - timedelta(days=max(1, retention_days))

        all_reports = list(self.session.scalars(select(Report)).all())
        expired: list[Report] = []
        for rep in all_reports:
            ts = rep.created_at
            if ts is None:
                continue
            ts_utc = ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)
            if ts_utc < cutoff:
                expired.append(rep)

        deleted_files = 0
        freed_bytes = 0
        expired_ids = [r.id for r in expired]

        for rep in expired:
            fp = Path(rep.file_path)
            size = fp.stat().st_size if fp.exists() and fp.is_file() else int(rep.file_size_bytes)
            freed_bytes += size
            if not dry_run:
                if fp.exists() and fp.is_file():
                    fp.unlink()
                    deleted_files += 1
                self.session.delete(rep)

        if not dry_run and expired:
            self.session.commit()

        return RetentionSweepResult(
            retention_days=retention_days,
            dry_run=dry_run,
            inspected_records=len(all_reports),
            expired_records=len(expired),
            deleted_files=deleted_files,
            freed_bytes=freed_bytes,
            expired_ids=expired_ids,
        )

"""Unit tests for Phase 71 report retention lifecycle sweeper."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import Report
from truthlens.database.seed import seed_defaults
from truthlens.reports.retention import ReportRetentionService


def test_report_retention_dry_run_and_prune(tmp_path: Path) -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=False)
        now = datetime(2026, 6, 15, tzinfo=UTC)

        old_file = tmp_path / "old.csv"
        old_file.write_text("col\nval\n", encoding="utf-8")
        new_file = tmp_path / "new.csv"
        new_file.write_text("col\nval\n", encoding="utf-8")

        db.session.add_all(
            [
                Report(
                    title="Old Report",
                    report_format="csv",
                    file_path=str(old_file),
                    file_size_bytes=old_file.stat().st_size,
                    created_at=now - timedelta(days=120),
                    updated_at=now - timedelta(days=120),
                ),
                Report(
                    title="Fresh Report",
                    report_format="csv",
                    file_path=str(new_file),
                    file_size_bytes=new_file.stat().st_size,
                    created_at=now - timedelta(days=5),
                    updated_at=now - timedelta(days=5),
                ),
            ]
        )
        db.session.commit()

        svc = ReportRetentionService(db.session)
        dry = svc.sweep(retention_days=90, dry_run=True, reference_now=now)
        assert dry.expired_records == 1
        assert old_file.exists()

        pruned = svc.sweep(retention_days=90, dry_run=False, reference_now=now)
        assert pruned.deleted_files == 1
        assert not old_file.exists()
        assert new_file.exists()
        assert pruned.to_dict()["expired_records"] == 1

        db.session.remove()
        db.drop_all()

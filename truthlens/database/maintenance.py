"""Phase 24 Database Optimization, Automated Backup Retention, and Recovery Drills."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import Session

from truthlens.admin.service import AdminService
from truthlens.database.cache import registry_cache
from truthlens.database.extensions import Base
from truthlens.database.models import (
    BackupRecord,
    BlockedDomain,
    SuspiciousKeyword,
    SystemSetting,
    TrustedDomain,
    User,
)
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import NotFoundError, ValidationError
from truthlens.security.hashing import sha256_hexdigest


class DatabaseOptimizerService:
    """Provides index auditing, planner statistics refresh, and query-plan inspection."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def get_index_inventory(self) -> dict[str, list[str]]:
        bind = self.session.get_bind()
        insp = inspect(bind)
        inventory: dict[str, list[str]] = {}
        for table_name in sorted(insp.get_table_names()):
            indexes = insp.get_indexes(table_name)
            inventory[table_name] = [str(idx.get("name")) for idx in indexes]
        return inventory

    def run_analyze(self) -> dict[str, Any]:
        """Refresh query planner statistics (ANALYZE on SQLite/PostgreSQL)."""
        dialect = self.session.get_bind().dialect.name
        self.session.execute(text("ANALYZE"))
        self.session.commit()
        return {"dialect": dialect, "status": "analyzed"}

    def explain_hot_queries(self) -> list[dict[str, Any]]:
        """Inspect SQLite/PostgreSQL query plans for core verification queries."""
        dialect = self.session.get_bind().dialect.name
        if dialect != "sqlite":
            return [{"dialect": dialect, "note": "EXPLAIN QUERY PLAN preview is SQLite-specific."}]

        queries = {
            "articles_history": (
                "SELECT id, title, source_domain FROM news_articles "
                "ORDER BY created_at DESC LIMIT 20"
            ),
            "verification_by_assessment": (
                "SELECT id, suspicion_score FROM verification_results "
                "WHERE assessment = 'High suspicion' ORDER BY created_at DESC LIMIT 20"
            ),
            "trusted_domain_lookup": (
                "SELECT id, domain FROM trusted_domains WHERE domain = 'reuters.com'"
            ),
        }
        plans: list[dict[str, Any]] = []
        for name, sql in queries.items():
            rows = self.session.execute(text(f"EXPLAIN QUERY PLAN {sql}")).all()
            plans.append({"query": name, "plan": [str(tuple(r)) for r in rows]})
        return plans

    def apply_sqlite_runtime_pragmas(self) -> dict[str, Any]:
        """Configure deterministic SQLite memory/cache runtime pragmas safely."""
        dialect = self.session.get_bind().dialect.name
        if dialect != "sqlite":
            return {"dialect": dialect, "applied": False}
        self.session.execute(text("PRAGMA temp_store = MEMORY"))
        self.session.execute(text("PRAGMA cache_size = -16000"))
        temp_store = self.session.execute(text("PRAGMA temp_store")).scalar()
        cache_size = self.session.execute(text("PRAGMA cache_size")).scalar()
        return {
            "dialect": dialect,
            "applied": True,
            "temp_store": temp_store,
            "cache_size": cache_size,
        }

    def warm_registry_cache(self) -> dict[str, Any]:
        """Preload active trusted and blocked domain registries into TTL cache."""
        bind_id = id(self.session.get_bind())
        prefix = f"src:{bind_id}:"
        trusted_rows = list(
            self.session.scalars(
                select(TrustedDomain).where(TrustedDomain.is_active.is_(True))
            ).all()
        )
        blocked_rows = list(
            self.session.scalars(
                select(BlockedDomain).where(BlockedDomain.is_active.is_(True))
            ).all()
        )
        for td in trusted_rows:
            registry_cache.set(f"{prefix}trusted:{td.domain}", td.id)
        for bd in blocked_rows:
            registry_cache.set(f"{prefix}blocked:{bd.domain}", bd.id)
        return {
            "trusted_warmed": len(trusted_rows),
            "blocked_warmed": len(blocked_rows),
            "cache_stats": registry_cache.stats(),
        }


class BackupAutomationService:
    """Automated snapshot retention pruning and isolated recovery verification drills."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.admin = AdminService(session=session)
        self.audit = AuditService(session=session)

    def create_and_prune(
        self,
        *,
        backup_dir: Path,
        keep_latest: int = 10,
        actor: User | None = None,
    ) -> dict[str, Any]:
        record = self.admin.create_snapshot_backup(
            backup_dir=backup_dir,
            actor=actor,
            notes="Automated scheduled snapshot",
        )
        pruned = self.prune_old_backups(keep_latest=keep_latest)
        return {"created_backup_id": record.id, "filename": record.filename, "pruned": pruned}

    def prune_old_backups(self, *, keep_latest: int = 10) -> int:
        keep_n = max(1, keep_latest)
        records = list(
            self.session.scalars(
                select(BackupRecord).order_by(
                    BackupRecord.created_at.desc(), BackupRecord.id.desc()
                )
            ).all()
        )
        victims = records[keep_n:]
        removed = 0
        for rec in victims:
            path = Path(rec.file_path)
            if path.is_file():
                path.unlink()
            self.session.delete(rec)
            removed += 1
        if removed:
            self.session.commit()
        return removed

    def run_recovery_drill(
        self, backup_id: int, *, actor: User | None = None
    ) -> dict[str, Any]:
        """Verify backup recoverability in an isolated in-memory database."""
        rec = self.session.get(BackupRecord, backup_id)
        if rec is None:
            raise NotFoundError(f"Backup #{backup_id} not found.")

        path = Path(rec.file_path)
        if not path.is_file():
            raise NotFoundError(f"Backup file missing on disk: {rec.filename}")

        raw = path.read_text(encoding="utf-8")
        if sha256_hexdigest(raw) != rec.checksum_sha256:
            raise ValidationError("Recovery drill failed: checksum mismatch.")

        data = json.loads(raw)
        sandbox_engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(sandbox_engine)
        restored_counts = {
            "trusted_domains": 0,
            "blocked_domains": 0,
            "suspicious_keywords": 0,
            "system_settings": 0,
        }
        with Session(sandbox_engine) as sb:
            for item in data.get("trusted_domains", []):
                sb.add(TrustedDomain(**item))
                restored_counts["trusted_domains"] += 1
            for item in data.get("blocked_domains", []):
                sb.add(BlockedDomain(**item))
                restored_counts["blocked_domains"] += 1
            for item in data.get("suspicious_keywords", []):
                sb.add(SuspiciousKeyword(**item))
                restored_counts["suspicious_keywords"] += 1
            for item in data.get("system_settings", []):
                sb.add(SystemSetting(**item))
                restored_counts["system_settings"] += 1
            sb.commit()
        sandbox_engine.dispose()

        self.audit.log(
            action="admin.recovery_drill_passed",
            resource_type="backup",
            resource_id=backup_id,
            actor=actor,
            details=restored_counts,
        )
        return {
            "backup_id": backup_id,
            "filename": rec.filename,
            "checksum_verified": True,
            "isolated_restore_passed": True,
            "restored_counts": restored_counts,
        }

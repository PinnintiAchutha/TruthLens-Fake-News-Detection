"""Administration service: system settings, DB diagnostics, and JSON backup/restore."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    BackupRecord,
    BlockedDomain,
    NewsCategory,
    NewsSource,
    SuspiciousKeyword,
    SystemSetting,
    TrustedDomain,
    User,
    VerificationRule,
)
from truthlens.database.repository import BaseRepository
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import NotFoundError, ValidationError
from truthlens.security.hashing import sha256_hexdigest


class AdminService:
    """System configuration, database inspection, and backup/restore management."""

    def __init__(self, session: Session | None = None) -> None:
        self.setting_repo = BaseRepository(SystemSetting, session=session)
        self.backup_repo = BaseRepository(BackupRecord, session=session)
        self.audit = AuditService(session=session)

    def list_settings(self) -> list[SystemSetting]:
        return self.setting_repo.list_all(order_by=SystemSetting.setting_key.asc())

    def get_setting_value(self, key: str, default: str = "") -> str:
        row = self.setting_repo.session.scalar(
            select(SystemSetting).where(SystemSetting.setting_key == key)
        )
        return row.setting_value if row is not None else default

    def update_setting(
        self,
        *,
        key: str,
        value: str,
        actor: User | None = None,
        ip_address: str | None = None,
    ) -> SystemSetting:
        row = self.setting_repo.session.scalar(
            select(SystemSetting).where(SystemSetting.setting_key == key)
        )
        if row is None:
            raise NotFoundError(f"Setting '{key}' not found.")
        if not row.is_editable:
            raise ValidationError(f"Setting '{key}' is read-only.")

        clean_val = value.strip()
        if row.value_type == "int":
            try:
                int(clean_val)
            except ValueError as exc:
                raise ValidationError(f"Setting '{key}' requires an integer value.") from exc
        elif row.value_type == "float":
            try:
                float(clean_val)
            except ValueError as exc:
                raise ValidationError(f"Setting '{key}' requires a numeric value.") from exc
        elif row.value_type == "bool" and clean_val.lower() not in {"true", "false", "1", "0"}:
            raise ValidationError(f"Setting '{key}' requires a boolean value (true/false).")

        old_val = row.setting_value
        row.setting_value = clean_val
        self.setting_repo.commit()
        self.audit.log(
            action="admin.setting_updated",
            resource_type="system_setting",
            resource_id=key,
            actor=actor,
            ip_address=ip_address,
            details={"old": old_val, "new": clean_val},
        )
        return row

    def get_database_diagnostics(self) -> dict[str, int]:
        """Return exact row counts across key configuration and domain tables."""
        session = self.setting_repo.session
        models = {
            "users": User,
            "categories": NewsCategory,
            "news_sources": NewsSource,
            "trusted_domains": TrustedDomain,
            "blocked_domains": BlockedDomain,
            "suspicious_keywords": SuspiciousKeyword,
            "verification_rules": VerificationRule,
            "system_settings": SystemSetting,
            "backups": BackupRecord,
        }
        return {
            name: int(session.scalar(select(func.count()).select_from(model)) or 0)
            for name, model in models.items()
        }

    def list_backups(self) -> list[BackupRecord]:
        return self.backup_repo.list_all(order_by=BackupRecord.created_at.desc())

    def create_snapshot_backup(
        self,
        *,
        backup_dir: Path,
        actor: User | None = None,
        notes: str = "",
        ip_address: str | None = None,
    ) -> BackupRecord:
        """Export configuration, registries, and rules into a checksummed JSON snapshot."""
        backup_dir.mkdir(parents=True, exist_ok=True)
        session = self.backup_repo.session
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")
        filename = f"truthlens_backup_{stamp}.json"
        target_path = backup_dir / filename

        payload: dict[str, Any] = {
            "schema_version": "1.0",
            "created_at": datetime.now(UTC).isoformat(),
            "trusted_domains": [
                {
                    "domain": d.domain,
                    "organization_name": d.organization_name,
                    "trust_weight": d.trust_weight,
                    "category": d.category,
                    "is_active": d.is_active,
                }
                for d in session.scalars(select(TrustedDomain)).all()
            ],
            "blocked_domains": [
                {
                    "domain": d.domain,
                    "reason": d.reason,
                    "severity": d.severity,
                    "penalty_weight": d.penalty_weight,
                    "is_active": d.is_active,
                }
                for d in session.scalars(select(BlockedDomain)).all()
            ],
            "suspicious_keywords": [
                {
                    "phrase": k.phrase,
                    "category": k.category,
                    "weight": k.weight,
                    "is_regex": k.is_regex,
                    "is_active": k.is_active,
                    "description": k.description,
                }
                for k in session.scalars(select(SuspiciousKeyword)).all()
            ],
            "verification_rules": [
                {
                    "rule_code": r.rule_code,
                    "weight": r.weight,
                    "max_impact": r.max_impact,
                    "threshold_value": r.threshold_value,
                    "is_enabled": r.is_enabled,
                }
                for r in session.scalars(select(VerificationRule)).all()
            ],
            "system_settings": [
                {"setting_key": s.setting_key, "setting_value": s.setting_value}
                for s in session.scalars(select(SystemSetting)).all()
            ],
        }

        serialized = json.dumps(payload, indent=2, ensure_ascii=False)
        target_path.write_text(serialized, encoding="utf-8")
        checksum = sha256_hexdigest(serialized)

        record = BackupRecord(
            filename=filename,
            file_path=str(target_path),
            backup_type="json_snapshot",
            size_bytes=target_path.stat().st_size,
            checksum_sha256=checksum,
            created_by_id=actor.id if actor is not None else None,
            notes=notes[:255],
        )
        self.backup_repo.add(record)
        self.audit.log(
            action="admin.backup_created",
            resource_type="backup",
            resource_id=record.id,
            actor=actor,
            ip_address=ip_address,
            details={"filename": filename, "checksum": checksum},
        )
        return record

    def restore_snapshot_backup(
        self,
        *,
        backup_id: int,
        actor: User | None = None,
        ip_address: str | None = None,
    ) -> dict[str, int]:
        """Verify SHA-256 integrity and restore registries/settings from snapshot."""
        record = self.backup_repo.get(backup_id)
        if record is None:
            raise NotFoundError(f"Backup #{backup_id} not found.")

        path = Path(record.file_path)
        if not path.is_file():
            raise NotFoundError(f"Backup file missing on disk: {record.filename}")

        raw_text = path.read_text(encoding="utf-8")
        if sha256_hexdigest(raw_text) != record.checksum_sha256:
            raise ValidationError("Backup checksum verification failed; file may be corrupted.")

        data = json.loads(raw_text)
        session = self.backup_repo.session
        restored = {"trusted_domains": 0, "blocked_domains": 0, "keywords": 0, "settings": 0}

        for item in data.get("trusted_domains", []):
            row = session.scalar(
                select(TrustedDomain).where(TrustedDomain.domain == item["domain"])
            )
            if row is None:
                session.add(TrustedDomain(**item))
                restored["trusted_domains"] += 1

        for item in data.get("blocked_domains", []):
            row = session.scalar(
                select(BlockedDomain).where(BlockedDomain.domain == item["domain"])
            )
            if row is None:
                session.add(BlockedDomain(**item))
                restored["blocked_domains"] += 1

        for item in data.get("suspicious_keywords", []):
            row = session.scalar(
                select(SuspiciousKeyword).where(SuspiciousKeyword.phrase == item["phrase"])
            )
            if row is None:
                session.add(SuspiciousKeyword(**item))
                restored["keywords"] += 1

        for item in data.get("system_settings", []):
            row = session.scalar(
                select(SystemSetting).where(SystemSetting.setting_key == item["setting_key"])
            )
            if row is not None and row.is_editable:
                row.setting_value = item["setting_value"]
                restored["settings"] += 1

        session.commit()
        self.audit.log(
            action="admin.backup_restored",
            resource_type="backup",
            resource_id=record.id,
            actor=actor,
            ip_address=ip_address,
            details=restored,
        )
        return restored

    def verify_backup_integrity(self, backup_id: int) -> dict[str, object]:
        """Verify backup file presence and SHA-256 digest without mutating database."""
        record = self.backup_repo.get(backup_id)
        if record is None:
            raise NotFoundError(f"Backup #{backup_id} not found.")
        path = Path(record.file_path)
        if not path.is_file():
            return {"backup_id": backup_id, "valid": False, "reason": "file_missing"}
        raw_text = path.read_text(encoding="utf-8")
        actual = sha256_hexdigest(raw_text)
        valid = actual == record.checksum_sha256
        return {
            "backup_id": backup_id,
            "filename": record.filename,
            "valid": valid,
            "expected_checksum": record.checksum_sha256,
            "actual_checksum": actual,
        }

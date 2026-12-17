"""Bulk CSV/JSON trusted & blocked domain importer with dry-run diff preview."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from truthlens.database.models import User
from truthlens.monitoring.exceptions import ConflictError, ValidationError
from truthlens.security.url_guard import extract_registered_domain
from truthlens.sources.service import SourceRegistryService


@dataclass(slots=True)
class BulkDomainImportReport:
    """Summary of dry-run or committed trusted/blocked domain bulk import."""

    dry_run: bool
    total_rows: int
    added_trusted: int = 0
    added_blocked: int = 0
    skipped_existing: int = 0
    errors: list[str] = field(default_factory=list)
    preview_actions: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "total_rows": self.total_rows,
            "added_trusted": self.added_trusted,
            "added_blocked": self.added_blocked,
            "skipped_existing": self.skipped_existing,
            "error_count": len(self.errors),
            "errors": list(self.errors),
            "preview_actions": list(self.preview_actions),
        }


class BulkDomainImporter:
    """Validates and imports trusted/blocked domain entries from CSV or JSON payloads."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.registry = SourceRegistryService(session)

    def parse_rows(self, raw_text: str, *, fmt: str = "csv") -> list[dict[str, Any]]:
        cleaned = (raw_text or "").strip()
        if not cleaned:
            raise ValidationError("Import payload cannot be empty.")
        fmt_norm = fmt.strip().lower()
        if fmt_norm == "json":
            data = json.loads(cleaned)
            if not isinstance(data, list):
                raise ValidationError("JSON domain import must be an array of objects.")
            return [dict(row) for row in data if isinstance(row, dict)]
        if fmt_norm == "csv":
            reader = csv.DictReader(io.StringIO(cleaned))
            return [dict(row) for row in reader]
        raise ValidationError("Unsupported import format; expected csv or json.")

    def import_rows(
        self,
        rows: list[dict[str, Any]],
        *,
        dry_run: bool = False,
        actor: User | None = None,
    ) -> BulkDomainImportReport:
        report = BulkDomainImportReport(dry_run=dry_run, total_rows=len(rows))
        for idx, row in enumerate(rows, start=1):
            raw_dom = str(row.get("domain") or "").strip()
            kind = str(row.get("list_type") or row.get("kind") or "trusted").strip().lower()
            dom = extract_registered_domain(raw_dom)
            if "." not in dom:
                report.errors.append(f"Row {idx}: invalid domain '{raw_dom}'.")
                continue

            if kind == "trusted":
                if self.registry.find_trusted_match(dom) is not None:
                    report.skipped_existing += 1
                    continue
                org = str(row.get("organization_name") or dom)
                weight = float(row.get("weight") or row.get("trust_weight") or 22.0)
                if dry_run:
                    report.added_trusted += 1
                    report.preview_actions.append(
                        {"action": "add_trusted", "domain": dom, "org": org}
                    )
                else:
                    try:
                        self.registry.add_trusted_domain(
                            domain=dom,
                            organization_name=org,
                            trust_weight=weight,
                            category=str(row.get("category") or "News"),
                            actor=actor,
                        )
                        report.added_trusted += 1
                    except (ConflictError, ValidationError) as exc:
                        report.errors.append(f"Row {idx}: {exc.message}")
            elif kind == "blocked":
                if self.registry.find_blocked_match(dom) is not None:
                    report.skipped_existing += 1
                    continue
                reason = str(row.get("reason") or "Imported policy block")
                severity = str(row.get("severity") or "high")
                weight = float(row.get("weight") or row.get("penalty_weight") or 40.0)
                if dry_run:
                    report.added_blocked += 1
                    report.preview_actions.append(
                        {"action": "add_blocked", "domain": dom, "severity": severity}
                    )
                else:
                    try:
                        self.registry.add_blocked_domain(
                            domain=dom,
                            reason=reason,
                            severity=severity,
                            penalty_weight=weight,
                            actor=actor,
                        )
                        report.added_blocked += 1
                    except (ConflictError, ValidationError) as exc:
                        report.errors.append(f"Row {idx}: {exc.message}")
            else:
                report.errors.append(f"Row {idx}: unknown list_type '{kind}'.")
        return report

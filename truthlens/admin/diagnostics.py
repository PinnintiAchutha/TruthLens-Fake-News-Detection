"""Comprehensive runtime, schema, and security configuration diagnostics service."""

from __future__ import annotations

import platform
import sys
from dataclasses import dataclass, field
from typing import Any

from flask import Flask
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session


@dataclass(slots=True)
class DiagnosticCheck:
    """Single runtime or configuration readiness check outcome."""

    name: str
    status: str  # ok | warn | fail
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


@dataclass(slots=True)
class SystemDiagnosticsReport:
    """Consolidated platform readiness and configuration sanity report."""

    overall_status: str
    python_version: str
    platform_system: str
    table_count: int
    checks: list[DiagnosticCheck] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "overall_status": self.overall_status,
            "python_version": self.python_version,
            "platform_system": self.platform_system,
            "table_count": self.table_count,
            "checks": [c.to_dict() for c in self.checks],
        }


class RuntimeDiagnosticsService:
    """Evaluates DB connectivity, schema tables, secret hygiene, and rate-limit settings."""

    def __init__(self, session: Session, app: Flask | None = None) -> None:
        self.session = session
        self.app = app

    def run(self) -> SystemDiagnosticsReport:
        checks: list[DiagnosticCheck] = []

        # 1. Database connectivity
        try:
            self.session.execute(text("SELECT 1"))
            checks.append(DiagnosticCheck("database_connectivity", "ok", "SELECT 1 succeeded."))
        except Exception as exc:  # noqa: BLE001
            checks.append(DiagnosticCheck("database_connectivity", "fail", str(exc)))

        # 2. Schema tables
        table_count = 0
        try:
            insp = inspect(self.session.get_bind())
            tables = insp.get_table_names()
            table_count = len(tables)
            status = "ok" if table_count >= 20 else "warn"
            checks.append(
                DiagnosticCheck(
                    "schema_tables",
                    status,
                    f"Detected {table_count} database tables.",
                )
            )
        except Exception as exc:  # noqa: BLE001
            checks.append(DiagnosticCheck("schema_tables", "fail", str(exc)))

        # 3. Flask configuration sanity
        if self.app is not None:
            secret = str(self.app.config.get("SECRET_KEY") or "")
            if not self.app.testing and len(secret) < 16:
                checks.append(
                    DiagnosticCheck(
                        "secret_key_strength",
                        "warn",
                        "SECRET_KEY is shorter than 16 characters.",
                    )
                )
            else:
                checks.append(
                    DiagnosticCheck("secret_key_strength", "ok", "SECRET_KEY configured.")
                )
            rate_limit = int(self.app.config.get("RATE_LIMIT_DEFAULT_PER_MINUTE", 0))
            checks.append(
                DiagnosticCheck(
                    "rate_limiter_config",
                    "ok" if rate_limit > 0 else "warn",
                    f"RATE_LIMIT_DEFAULT_PER_MINUTE={rate_limit}",
                )
            )

        has_fail = any(c.status == "fail" for c in checks)
        has_warn = any(c.status == "warn" for c in checks)
        overall = "fail" if has_fail else ("warn" if has_warn else "ok")

        return SystemDiagnosticsReport(
            overall_status=overall,
            python_version=sys.version.split()[0],
            platform_system=platform.system(),
            table_count=table_count,
            checks=checks,
        )

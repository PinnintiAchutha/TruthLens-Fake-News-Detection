"""Deterministic SQLite/PostgreSQL query plan & execution latency profiler."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session


@dataclass(slots=True)
class QueryProfileResult:
    """Execution timing and EXPLAIN QUERY PLAN scan diagnostics."""

    label: str
    elapsed_ms: float
    row_count: int
    uses_full_table_scan: bool
    plan_steps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "row_count": self.row_count,
            "uses_full_table_scan": self.uses_full_table_scan,
            "plan_steps": list(self.plan_steps),
        }


class DatabaseQueryProfiler:
    """Profiles SQL queries and inspects query plans for accidental full scans."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def profile_sql(
        self, *, label: str, sql: str, params: dict[str, Any] | None = None
    ) -> QueryProfileResult:
        bound_params = params or {}
        started = time.perf_counter()
        rows = self.session.execute(text(sql), bound_params).fetchall()
        elapsed_ms = (time.perf_counter() - started) * 1000.0

        dialect = self.session.get_bind().dialect.name
        plan_steps: list[str] = []
        full_scan = False

        if dialect == "sqlite":
            plan_rows = self.session.execute(
                text(f"EXPLAIN QUERY PLAN {sql}"), bound_params
            ).fetchall()
            for r in plan_rows:
                detail = str(r[-1])
                plan_steps.append(detail)
                upper = detail.upper()
                if "SCAN " in upper and "USING INDEX" not in upper and (
                    "USING COVERING INDEX" not in upper
                ):
                    full_scan = True
        else:
            plan_rows = self.session.execute(text(f"EXPLAIN {sql}"), bound_params).fetchall()
            for r in plan_rows:
                detail = str(r[0])
                plan_steps.append(detail)
                if "Seq Scan" in detail:
                    full_scan = True

        return QueryProfileResult(
            label=label,
            elapsed_ms=round(elapsed_ms, 3),
            row_count=len(rows),
            uses_full_table_scan=full_scan,
            plan_steps=plan_steps,
        )

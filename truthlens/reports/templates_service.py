"""Phase 29 Report Templates, Historical Comparison Reports & Dashboard Customization."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    DashboardPreference,
    Report,
    ReportTemplate,
    User,
    VerificationResult,
)
from truthlens.database.repository import BaseRepository
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import ConflictError, NotFoundError, ValidationError
from truthlens.reports.builder import ALLOWED_CUSTOM_COLUMNS, CustomReportBuilder
from truthlens.security.sanitizer import sanitize_plain_text

ALLOWED_DASHBOARD_WIDGETS = (
    "kpis",
    "trend_chart",
    "assessment_chart",
    "recent_verifications",
    "top_domains",
    "keyword_hits",
)


class ReportTemplateService:
    """Manages reusable custom report templates and template-driven generation."""

    def __init__(self, session: Session | None = None) -> None:
        self.repo = BaseRepository(ReportTemplate, session=session)
        self.builder = CustomReportBuilder(session=session)
        self.audit = AuditService(session=session)

    def create_template(
        self,
        *,
        name: str,
        report_format: str = "csv",
        columns: list[str] | None = None,
        filters: dict[str, Any] | None = None,
        description: str = "",
        actor: User | None = None,
    ) -> ReportTemplate:
        clean_name = sanitize_plain_text(name, max_length=140)
        if len(clean_name) < 3:
            raise ValidationError("Template name must be at least 3 characters.")
        fmt = report_format.strip().lower()
        if fmt not in {"csv", "pdf", "json"}:
            raise ValidationError("report_format must be csv, pdf, or json.")
        cols = [c for c in (columns or list(ALLOWED_CUSTOM_COLUMNS)) if c in ALLOWED_CUSTOM_COLUMNS]
        if not cols:
            raise ValidationError("Select at least one valid template column.")

        slug = re.sub(r"[^a-z0-9]+", "-", clean_name.lower()).strip("-")
        exists = self.repo.session.scalar(
            select(ReportTemplate).where(
                (ReportTemplate.name == clean_name) | (ReportTemplate.slug == slug)
            )
        )
        if exists is not None:
            raise ConflictError(f"ReportTemplate '{clean_name}' already exists.")

        tpl = ReportTemplate(
            name=clean_name,
            slug=slug,
            report_format=fmt,
            columns_json=json.dumps(cols),
            filters_json=json.dumps(filters or {}),
            description=sanitize_plain_text(description, max_length=255),
            created_by_id=actor.id if actor else None,
        )
        self.repo.add(tpl)
        self.audit.log(
            action="reports.template_created",
            resource_type="report_template",
            resource_id=tpl.id,
            actor=actor,
            details={"name": clean_name, "format": fmt},
        )
        return tpl

    def list_templates(self) -> list[ReportTemplate]:
        return self.repo.list_all(order_by=ReportTemplate.name.asc())

    def execute_template(
        self, *, template_id: int, output_dir: Path, actor: User | None = None
    ) -> Report:
        tpl = self.repo.get(template_id)
        if tpl is None:
            raise NotFoundError(f"ReportTemplate #{template_id} not found.")
        cols = json.loads(tpl.columns_json or "[]")
        filters = json.loads(tpl.filters_json or "{}")
        return self.builder.build_custom_report(
            output_dir=output_dir,
            title=tpl.name,
            columns=cols,
            assessment=filters.get("assessment"),
            domain=filters.get("domain"),
            min_score=filters.get("min_score"),
            max_score=filters.get("max_score"),
            days=filters.get("days"),
            fmt=tpl.report_format,
            actor=actor,
        )


class HistoricalComparisonReportService:
    """Computes and exports period-over-period verification comparison reports."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.builder = CustomReportBuilder(session=session)

    def compare_periods(
        self,
        *,
        recent_days: int = 7,
        previous_days: int = 7,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ref_now = now or datetime.now(UTC)
        recent_start = ref_now - timedelta(days=max(1, recent_days))
        prev_start = recent_start - timedelta(days=max(1, previous_days))

        def _window_stats(start_dt: datetime, end_dt: datetime) -> dict[str, float | int]:
            rows = list(
                self.session.execute(
                    select(VerificationResult.suspicion_score, VerificationResult.assessment).where(
                        VerificationResult.created_at >= start_dt,
                        VerificationResult.created_at < end_dt,
                    )
                ).all()
            )
            if not rows:
                return {"count": 0, "avg_score": 0.0, "high_suspicion_pct": 0.0}
            scores = np.array([float(r[0]) for r in rows], dtype=float)
            high = sum(1 for r in rows if r[1] == "High suspicion")
            return {
                "count": len(rows),
                "avg_score": round(float(np.mean(scores)), 2),
                "high_suspicion_pct": round((high / len(rows)) * 100.0, 2),
            }

        recent = _window_stats(recent_start, ref_now + timedelta(seconds=1))
        previous = _window_stats(prev_start, recent_start)
        return {
            "recent_days": recent_days,
            "previous_days": previous_days,
            "recent": recent,
            "previous": previous,
            "count_delta": int(recent["count"]) - int(previous["count"]),
            "avg_score_delta": round(float(recent["avg_score"]) - float(previous["avg_score"]), 2),
        }

    def export_comparison_report(
        self,
        *,
        output_dir: Path,
        recent_days: int = 7,
        previous_days: int = 7,
        fmt: str = "csv",
        actor: User | None = None,
    ) -> Report:
        clean_fmt = fmt.strip().lower()
        if clean_fmt not in {"csv", "pdf"}:
            raise ValidationError("Historical comparison export format must be csv or pdf.")
        data = self.compare_periods(recent_days=recent_days, previous_days=previous_days)
        rows_dict = [
            {"period": f"Recent ({recent_days}d)", **data["recent"]},
            {"period": f"Previous ({previous_days}d)", **data["previous"]},
        ]
        output_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")
        file_path = output_dir / f"truthlens_period_comparison_{stamp}.{clean_fmt}"

        headers = ["period", "count", "avg_score", "high_suspicion_pct"]
        if clean_fmt == "csv":
            pd.DataFrame(rows_dict, columns=headers).to_csv(
                file_path, index=False, encoding="utf-8"
            )
        else:
            table_rows = [[r[h] for h in headers] for r in rows_dict]
            self.builder._render_table_pdf(
                file_path=file_path,
                title="Historical Verification Period Comparison",
                headers=headers,
                rows=table_rows,
            )

        rep = Report(
            title=f"Historical Period Comparison ({recent_days}d vs {previous_days}d)",
            report_format=clean_fmt,
            file_path=str(file_path),
            file_size_bytes=file_path.stat().st_size,
            generated_by_id=actor.id if actor else None,
        )
        self.session.add(rep)
        self.session.commit()
        return rep


class DashboardCustomizationService:
    """Manages per-user dashboard widget visibility, chart style, and pagination prefs."""

    def __init__(self, session: Session | None = None) -> None:
        self.repo = BaseRepository(DashboardPreference, session=session)

    def get_preferences(self, user_id: int) -> dict[str, Any]:
        pref = self.repo.session.scalar(
            select(DashboardPreference).where(DashboardPreference.user_id == user_id)
        )
        if pref is None:
            return {
                "user_id": user_id,
                "default_window_days": 30,
                "visible_widgets": [
                    "kpis",
                    "trend_chart",
                    "assessment_chart",
                    "recent_verifications",
                ],
                "chart_type": "line",
                "items_per_page": 15,
                "compact_mode": False,
            }
        return {
            "user_id": pref.user_id,
            "default_window_days": pref.default_window_days,
            "visible_widgets": json.loads(pref.visible_widgets_json or "[]"),
            "chart_type": pref.chart_type,
            "items_per_page": pref.items_per_page,
            "compact_mode": pref.compact_mode,
        }

    def update_preferences(
        self,
        *,
        user_id: int,
        default_window_days: int = 30,
        visible_widgets: list[str] | None = None,
        chart_type: str = "line",
        items_per_page: int = 15,
        compact_mode: bool = False,
    ) -> dict[str, Any]:
        if chart_type not in {"line", "bar"}:
            raise ValidationError("chart_type must be line or bar.")
        if not (5 <= items_per_page <= 100):
            raise ValidationError("items_per_page must be between 5 and 100.")
        if not (1 <= default_window_days <= 365):
            raise ValidationError("default_window_days must be between 1 and 365.")

        widgets = [w for w in (visible_widgets or []) if w in ALLOWED_DASHBOARD_WIDGETS]
        if visible_widgets is not None and not widgets:
            raise ValidationError("Select at least one valid dashboard widget.")

        pref = self.repo.session.scalar(
            select(DashboardPreference).where(DashboardPreference.user_id == user_id)
        )
        if pref is None:
            pref = DashboardPreference(
                user_id=user_id,
                default_window_days=default_window_days,
                visible_widgets_json=json.dumps(
                    widgets or ["kpis", "trend_chart", "assessment_chart", "recent_verifications"]
                ),
                chart_type=chart_type,
                items_per_page=items_per_page,
                compact_mode=bool(compact_mode),
            )
            self.repo.add(pref)
        else:
            pref.default_window_days = default_window_days
            if visible_widgets is not None:
                pref.visible_widgets_json = json.dumps(widgets)
            pref.chart_type = chart_type
            pref.items_per_page = items_per_page
            pref.compact_mode = bool(compact_mode)
            self.repo.commit()
        return self.get_preferences(user_id)

"""Phase 23 Custom Report Builder, Trend/Source Reports, and Scheduled Local Reports."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.analytics.trends import AdvancedAnalyticsService
from truthlens.database.models import NewsArticle, Report, ScheduledReport, User, VerificationResult
from truthlens.database.repository import BaseRepository
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import ValidationError
from truthlens.security.sanitizer import escape_html, sanitize_csv_cell, sanitize_plain_text

ALLOWED_CUSTOM_COLUMNS = (
    "result_id",
    "article_id",
    "title",
    "source_domain",
    "author",
    "word_count",
    "suspicion_score",
    "assessment",
    "moderation_status",
    "verified_at",
)


class CustomReportBuilder:
    """Builds filtered custom verification, trend, and source reliability reports."""

    def __init__(self, session: Session | None = None) -> None:
        self.report_repo = BaseRepository(Report, session=session)
        self.audit = AuditService(session=session)

    def _render_table_pdf(
        self,
        *,
        file_path: Path,
        title: str,
        headers: list[str],
        rows: list[list[Any]],
    ) -> None:
        doc = SimpleDocTemplate(
            str(file_path),
            pagesize=LETTER,
            leftMargin=0.55 * inch,
            rightMargin=0.55 * inch,
            topMargin=0.6 * inch,
            bottomMargin=0.6 * inch,
            title=title,
        )
        styles = getSampleStyleSheet()
        elements: list[Any] = [
            Paragraph(escape_html(title), styles["Heading1"]),
            Paragraph(
                f"Generated UTC: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S')} | "
                "TruthLens Deterministic Reporting",
                styles["BodyText"],
            ),
            Spacer(1, 10),
        ]
        table_data = [headers] + [
            [Paragraph(escape_html(str(cell)[:120]), styles["BodyText"]) for cell in r]
            for r in rows
        ]
        avail_width = 7.4 * inch
        col_w = avail_width / max(1, len(headers))
        tbl = Table(table_data, colWidths=[col_w] * len(headers), repeatRows=1)
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        elements.append(tbl)
        doc.build(elements)

    def build_custom_report(
        self,
        *,
        output_dir: Path,
        title: str = "Custom Verification Report",
        columns: list[str] | None = None,
        assessment: str | None = None,
        domain: str | None = None,
        min_score: float | None = None,
        max_score: float | None = None,
        days: int | None = None,
        fmt: str = "csv",
        actor: User | None = None,
    ) -> Report:
        clean_fmt = fmt.strip().lower()
        if clean_fmt not in {"csv", "pdf", "json"}:
            raise ValidationError("Format must be csv, pdf, or json.")

        selected_cols = [
            c for c in (columns or list(ALLOWED_CUSTOM_COLUMNS)) if c in ALLOWED_CUSTOM_COLUMNS
        ]
        if not selected_cols:
            raise ValidationError("Select at least one valid report column.")

        session = self.report_repo.session
        stmt = (
            select(VerificationResult, NewsArticle)
            .join(NewsArticle, VerificationResult.article_id == NewsArticle.id)
            .order_by(VerificationResult.created_at.desc())
        )
        if assessment:
            stmt = stmt.where(VerificationResult.assessment == assessment.strip())
        if domain:
            stmt = stmt.where(NewsArticle.source_domain == domain.strip().lower())
        if min_score is not None:
            stmt = stmt.where(VerificationResult.suspicion_score >= float(min_score))
        if max_score is not None:
            stmt = stmt.where(VerificationResult.suspicion_score <= float(max_score))
        if days is not None and days > 0:
            cutoff = datetime.now(UTC) - timedelta(days=days)
            stmt = stmt.where(VerificationResult.created_at >= cutoff)

        raw_rows = session.execute(stmt).all()
        records: list[dict[str, Any]] = []
        for res, art in raw_rows:
            full_map: dict[str, Any] = {
                "result_id": res.id,
                "article_id": art.id,
                "title": sanitize_csv_cell(art.title) if clean_fmt == "csv" else art.title,
                "source_domain": (
                    sanitize_csv_cell(art.source_domain or "")
                    if clean_fmt == "csv"
                    else (art.source_domain or "")
                ),
                "author": (
                    sanitize_csv_cell(art.author or "")
                    if clean_fmt == "csv"
                    else (art.author or "")
                ),
                "word_count": art.word_count,
                "suspicion_score": res.suspicion_score,
                "assessment": res.assessment,
                "moderation_status": art.moderation_status,
                "verified_at": res.created_at.isoformat() if res.created_at else "",
            }
            records.append({col: full_map[col] for col in selected_cols})

        output_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")
        filename = f"truthlens_custom_{stamp}.{clean_fmt}"
        file_path = output_dir / filename
        clean_title = sanitize_plain_text(title, max_length=180) or "Custom Verification Report"

        if clean_fmt == "csv":
            pd.DataFrame(records, columns=selected_cols).to_csv(
                file_path, index=False, encoding="utf-8"
            )
        elif clean_fmt == "json":
            file_path.write_text(
                json.dumps({"title": clean_title, "rows": records}, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        else:
            pdf_rows = [[rec[col] for col in selected_cols] for rec in records[:200]]
            self._render_table_pdf(
                file_path=file_path, title=clean_title, headers=selected_cols, rows=pdf_rows
            )

        report = Report(
            title=f"{clean_title} ({len(records)} rows)",
            report_format=clean_fmt,
            file_path=str(file_path),
            file_size_bytes=file_path.stat().st_size,
            generated_by_id=actor.id if actor else None,
        )
        self.report_repo.add(report)
        self.audit.log(
            action="reports.custom_built",
            resource_type="report",
            resource_id=report.id,
            actor=actor,
            details={"format": clean_fmt, "rows": len(records)},
        )
        return report

    def generate_trend_report(
        self, *, output_dir: Path, days: int = 30, fmt: str = "pdf", actor: User | None = None
    ) -> Report:
        clean_fmt = fmt.strip().lower()
        if clean_fmt not in {"pdf", "csv"}:
            raise ValidationError("Trend report format must be pdf or csv.")
        trends = AdvancedAnalyticsService(self.report_repo.session).get_verification_trends(
            days=days
        )
        output_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")
        file_path = output_dir / f"truthlens_trends_{days}d_{stamp}.{clean_fmt}"

        series = trends["series"]
        headers = ["day", "count", "avg_score", "rolling_3d_avg", "high_count"]
        if clean_fmt == "csv":
            pd.DataFrame(series, columns=headers).to_csv(file_path, index=False, encoding="utf-8")
        else:
            rows = [[item[h] for h in headers] for item in series]
            self._render_table_pdf(
                file_path=file_path,
                title=f"Verification Trend Report ({days}-Day Window)",
                headers=headers,
                rows=rows,
            )
        report = Report(
            title=f"Verification Trend Report ({days}d)",
            report_format=clean_fmt,
            file_path=str(file_path),
            file_size_bytes=file_path.stat().st_size,
            generated_by_id=actor.id if actor else None,
        )
        self.report_repo.add(report)
        return report

    def generate_source_reliability_report(
        self, *, output_dir: Path, fmt: str = "pdf", actor: User | None = None
    ) -> Report:
        clean_fmt = fmt.strip().lower()
        if clean_fmt not in {"pdf", "csv"}:
            raise ValidationError("Source reliability report format must be pdf or csv.")
        data = AdvancedAnalyticsService(self.report_repo.session).get_source_reliability_analytics()
        output_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")
        file_path = output_dir / f"truthlens_source_reliability_{stamp}.{clean_fmt}"

        domains = data["domains"]
        headers = [
            "domain",
            "articles_verified",
            "avg_suspicion_score",
            "baseline_reliability",
            "is_trusted",
            "is_blocked",
        ]
        if clean_fmt == "csv":
            safe_rows = [
                {
                    **d,
                    "domain": sanitize_csv_cell(d["domain"]),
                }
                for d in domains
            ]
            pd.DataFrame(safe_rows, columns=headers).to_csv(
                file_path, index=False, encoding="utf-8"
            )
        else:
            rows = [[item[h] for h in headers] for item in domains]
            self._render_table_pdf(
                file_path=file_path,
                title="Source Reliability & Domain Risk Report",
                headers=headers,
                rows=rows,
            )
        report = Report(
            title="Source Reliability Report",
            report_format=clean_fmt,
            file_path=str(file_path),
            file_size_bytes=file_path.stat().st_size,
            generated_by_id=actor.id if actor else None,
        )
        self.report_repo.add(report)
        return report


class ScheduledReportService:
    """Manages local recurring report schedules without external cron brokers."""

    def __init__(self, session: Session | None = None) -> None:
        self.repo = BaseRepository(ScheduledReport, session=session)
        self.builder = CustomReportBuilder(session=session)

    def create_schedule(
        self,
        *,
        name: str,
        report_type: str,
        report_format: str = "csv",
        interval_minutes: int = 1440,
        filters: dict[str, Any] | None = None,
        actor: User | None = None,
    ) -> ScheduledReport:
        if report_type not in {"custom_verifications", "verification_trends", "source_reliability"}:
            raise ValidationError("Invalid scheduled report_type.")
        if report_format not in {"csv", "pdf", "json"}:
            raise ValidationError("Invalid scheduled report_format.")
        if interval_minutes < 5:
            raise ValidationError("interval_minutes must be at least 5.")

        sched = ScheduledReport(
            name=sanitize_plain_text(name, max_length=160) or "Scheduled Report",
            report_type=report_type,
            report_format=report_format,
            interval_minutes=interval_minutes,
            filters_json=json.dumps(filters or {}),
            next_run_at=datetime.now(UTC),
            created_by_id=actor.id if actor else None,
        )
        return self.repo.add(sched)

    def list_schedules(self) -> list[ScheduledReport]:
        return self.repo.list_all(order_by=ScheduledReport.id.desc())

    def run_due_schedules(
        self, *, output_dir: Path, now: datetime | None = None
    ) -> list[Report]:
        current_time = now or datetime.now(UTC)
        schedules = list(
            self.repo.session.scalars(
                select(ScheduledReport).where(ScheduledReport.is_active.is_(True))
            ).all()
        )
        generated: list[Report] = []
        for sched in schedules:
            next_at = sched.next_run_at
            if next_at is not None:
                next_utc = (
                    next_at.replace(tzinfo=UTC)
                    if next_at.tzinfo is None
                    else next_at.astimezone(UTC)
                )
                if next_utc > current_time:
                    continue

            filters = json.loads(sched.filters_json or "{}")
            if sched.report_type == "verification_trends":
                rep = self.builder.generate_trend_report(
                    output_dir=output_dir,
                    days=int(filters.get("days", 30)),
                    fmt=sched.report_format,
                )
            elif sched.report_type == "source_reliability":
                rep = self.builder.generate_source_reliability_report(
                    output_dir=output_dir,
                    fmt=sched.report_format,
                )
            else:
                rep = self.builder.build_custom_report(
                    output_dir=output_dir,
                    title=sched.name,
                    assessment=filters.get("assessment"),
                    fmt=sched.report_format,
                )
            sched.last_run_at = current_time
            sched.next_run_at = current_time + timedelta(minutes=sched.interval_minutes)
            self.repo.commit()
            generated.append(rep)
        return generated

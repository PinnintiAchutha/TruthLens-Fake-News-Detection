"""PDF (ReportLab) and CSV (Pandas) report generation service."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import NewsArticle, Report, User, VerificationResult
from truthlens.database.repository import BaseRepository, PageResult
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import NotFoundError
from truthlens.security.sanitizer import escape_html, sanitize_csv_cell


class ReportService:
    """Generates downloadable PDF and CSV verification reports and tracks history."""

    def __init__(self, session: Session | None = None) -> None:
        self.report_repo = BaseRepository(Report, session=session)
        self.result_repo = BaseRepository(VerificationResult, session=session)
        self.audit = AuditService(session=session)

    def list_reports(self, *, page: int = 1, per_page: int = 20) -> PageResult[Report]:
        stmt = select(Report).order_by(Report.created_at.desc(), Report.id.desc())
        return self.report_repo.paginate(stmt, page=page, per_page=per_page)

    def get_report(self, report_id: int) -> Report:
        rep = self.report_repo.get(report_id)
        if rep is None:
            raise NotFoundError(f"Report #{report_id} not found.")
        return rep

    def generate_pdf_report(
        self,
        *,
        verification_result_id: int,
        output_dir: Path,
        actor: User | None = None,
    ) -> Report:
        """Render a detailed ReportLab PDF report for a verification result."""
        result = self.result_repo.get(verification_result_id)
        if result is None:
            raise NotFoundError(f"VerificationResult #{verification_result_id} not found.")

        article: NewsArticle = result.article
        output_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")
        filename = f"truthlens_report_res{result.id}_{stamp}.pdf"
        file_path = output_dir / filename

        doc = SimpleDocTemplate(
            str(file_path),
            pagesize=LETTER,
            leftMargin=0.65 * inch,
            rightMargin=0.65 * inch,
            topMargin=0.65 * inch,
            bottomMargin=0.65 * inch,
            title=f"TruthLens Verification Report #{result.id}",
        )
        styles = getSampleStyleSheet()
        heading_style = ParagraphStyle(
            "TruthLensHeading",
            parent=styles["Heading1"],
            fontSize=16,
            textColor=colors.HexColor("#0f172a"),
            spaceAfter=8,
        )
        sub_style = ParagraphStyle(
            "TruthLensSub",
            parent=styles["Heading2"],
            fontSize=12,
            textColor=colors.HexColor("#1e293b"),
            spaceBefore=10,
            spaceAfter=6,
        )
        body_style = styles["BodyText"]

        elements: list[Any] = [
            Paragraph("TruthLens – Rule-Based Verification Report", heading_style),
            Paragraph(
                f"Generated UTC: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S')} | "
                f"Engine v{escape_html(result.engine_version)}",
                body_style,
            ),
            Spacer(1, 10),
        ]

        summary_rows = [
            ["Article ID", f"#{article.id}"],
            ["Headline", Paragraph(escape_html(article.title), body_style)],
            ["Source Domain", escape_html(article.source_domain or "N/A (Text submission)")],
            ["Author", escape_html(article.author or "Not specified")],
            ["Word Count", str(article.word_count)],
            ["Suspicion Score", f"{result.suspicion_score:.2f} / 100.00"],
            ["Assessment", escape_html(result.assessment)],
            ["Moderation Status", escape_html(article.moderation_status)],
        ]
        summary_table = Table(summary_rows, colWidths=[1.7 * inch, 5.4 * inch])
        summary_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                    ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#0f172a")),
                    ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        elements.extend([summary_table, Spacer(1, 12)])

        elements.append(Paragraph("Assessment Explanation", sub_style))
        explanation_html = escape_html(result.explanation).replace("\n", "<br/>")
        elements.append(Paragraph(explanation_html, body_style))

        indicators: list[str] = json.loads(result.indicators_json or "[]")
        elements.append(Paragraph("Detected Warning Indicators", sub_style))
        if indicators:
            for item in indicators:
                elements.append(Paragraph(f"• {escape_html(item)}", body_style))
        else:
            elements.append(Paragraph("No warning indicators were triggered.", body_style))

        rule_details: list[dict[str, Any]] = json.loads(result.rule_details_json or "[]")
        elements.append(Paragraph("Rule Execution Breakdown", sub_style))
        rule_rows: list[list[Any]] = [["Rule Code", "Category", "Triggered", "Delta", "Notes"]]
        for rd in rule_details:
            rule_rows.append(
                [
                    escape_html(str(rd.get("rule_code", ""))),
                    escape_html(str(rd.get("category", ""))),
                    "Yes" if rd.get("triggered") else "No",
                    f"{float(rd.get('score_delta', 0.0)):+.1f}",
                    Paragraph(escape_html(str(rd.get("explanation", ""))), body_style),
                ]
            )

        rules_table = Table(
            rule_rows,
            colWidths=[1.4 * inch, 0.85 * inch, 0.7 * inch, 0.65 * inch, 3.5 * inch],
            repeatRows=1,
        )
        rules_table.setStyle(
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
        elements.append(rules_table)
        doc.build(elements)

        record = Report(
            title=f"PDF Verification Report: {article.title[:140]}",
            report_format="pdf",
            file_path=str(file_path),
            file_size_bytes=file_path.stat().st_size,
            verification_result_id=result.id,
            generated_by_id=actor.id if actor else None,
        )
        self.report_repo.add(record)
        self.audit.log(
            action="reports.pdf_generated",
            resource_type="report",
            resource_id=record.id,
            actor=actor,
            details={"verification_result_id": result.id, "filename": filename},
        )
        return record

    def generate_csv_export(
        self,
        *,
        output_dir: Path,
        assessment_filter: str | None = None,
        actor: User | None = None,
    ) -> Report:
        """Export verification history to CSV using Pandas and record the export."""
        output_dir.mkdir(parents=True, exist_ok=True)
        stmt = (
            select(VerificationResult, NewsArticle)
            .join(NewsArticle, VerificationResult.article_id == NewsArticle.id)
            .order_by(VerificationResult.created_at.desc())
        )
        if assessment_filter:
            stmt = stmt.where(VerificationResult.assessment == assessment_filter.strip())

        rows = self.result_repo.session.execute(stmt).all()
        records = [
            {
                "result_id": res.id,
                "article_id": art.id,
                "title": sanitize_csv_cell(art.title),
                "source_domain": sanitize_csv_cell(art.source_domain or ""),
                "source_url": sanitize_csv_cell(art.source_url or ""),
                "submission_type": art.submission_type,
                "word_count": art.word_count,
                "suspicion_score": res.suspicion_score,
                "assessment": res.assessment,
                "moderation_status": art.moderation_status,
                "verified_at": res.created_at.isoformat() if res.created_at else "",
            }
            for res, art in rows
        ]

        df = pd.DataFrame(
            records,
            columns=[
                "result_id",
                "article_id",
                "title",
                "source_domain",
                "source_url",
                "submission_type",
                "word_count",
                "suspicion_score",
                "assessment",
                "moderation_status",
                "verified_at",
            ],
        )

        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")
        filename = f"truthlens_verifications_{stamp}.csv"
        file_path = output_dir / filename
        df.to_csv(file_path, index=False, encoding="utf-8")

        report = Report(
            title=f"CSV Verification Export ({len(records)} rows)",
            report_format="csv",
            file_path=str(file_path),
            file_size_bytes=file_path.stat().st_size,
            generated_by_id=actor.id if actor else None,
        )
        self.report_repo.add(report)
        self.audit.log(
            action="reports.csv_generated",
            resource_type="report",
            resource_id=report.id,
            actor=actor,
            details={"row_count": len(records), "filename": filename},
        )
        return report

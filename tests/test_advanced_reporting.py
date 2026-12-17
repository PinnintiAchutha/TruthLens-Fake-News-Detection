"""Tests for Phase 23 custom report builder, trend/source reports, and scheduled reports."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pandas as pd
import pytest

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import ValidationError
from truthlens.news.service import NewsService
from truthlens.reports.builder import CustomReportBuilder, ScheduledReportService
from truthlens.verification.engine import VerificationService


@pytest.fixture()
def seeded_app(tmp_path: Path):
    app = create_app("testing", init_db_tables=True)
    app.config["REPORT_EXPORT_DIR"] = tmp_path / "reports"
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        analyst = db.session.query(User).filter_by(username="analyst").one()
        art = NewsService(db.session).submit_text_article(
            title="=CMD('evil') Reuters Report",
            content=(
                "Central bank policymakers released quarterly credit figures across major "
                "commercial lending institutions following audited reserve inspections."
            ),
            source_url="https://www.reuters.com/markets/credit",
            actor=analyst,
        )
        VerificationService(db.session).verify_article(art, actor=analyst)
        yield app, app.test_client(), tmp_path / "reports"
        db.session.remove()
        db.drop_all()


def test_custom_builder_trend_and_source_reports(seeded_app) -> None:
    app, _, out_dir = seeded_app
    with app.app_context():
        analyst = db.session.query(User).filter_by(username="analyst").one()
        builder = CustomReportBuilder(db.session)

        csv_rep = builder.build_custom_report(
            output_dir=out_dir,
            columns=["title", "source_domain", "suspicion_score", "assessment"],
            domain="reuters.com",
            fmt="csv",
            actor=analyst,
        )
        df = pd.read_csv(csv_rep.file_path)
        assert len(df) == 1
        assert str(df.iloc[0]["title"]).startswith("'=")

        pdf_rep = builder.build_custom_report(
            output_dir=out_dir,
            columns=["article_id", "title", "assessment"],
            fmt="pdf",
            actor=analyst,
        )
        assert Path(pdf_rep.file_path).read_bytes().startswith(b"%PDF-")

        json_rep = builder.build_custom_report(output_dir=out_dir, fmt="json", actor=analyst)
        assert json.loads(Path(json_rep.file_path).read_text(encoding="utf-8"))["rows"]

        trend_pdf = builder.generate_trend_report(output_dir=out_dir, days=30, fmt="pdf")
        assert Path(trend_pdf.file_path).read_bytes().startswith(b"%PDF-")

        src_pdf = builder.generate_source_reliability_report(output_dir=out_dir, fmt="pdf")
        assert Path(src_pdf.file_path).read_bytes().startswith(b"%PDF-")

        with pytest.raises(ValidationError):
            builder.build_custom_report(output_dir=out_dir, columns=["not_a_col"])


def test_scheduled_reports_and_web_routes(seeded_app) -> None:
    app, client, out_dir = seeded_app
    with app.app_context():
        sched_svc = ScheduledReportService(db.session)
        s1 = sched_svc.create_schedule(
            name="Daily Trend CSV",
            report_type="verification_trends",
            report_format="csv",
            interval_minutes=60,
        )
        s2 = sched_svc.create_schedule(
            name="Daily Source Reliability",
            report_type="source_reliability",
            report_format="csv",
            interval_minutes=60,
        )
        assert len(sched_svc.list_schedules()) == 2

        due_runs = sched_svc.run_due_schedules(
            output_dir=out_dir, now=datetime.now(UTC) + timedelta(minutes=1)
        )
        assert len(due_runs) == 2
        assert s1.last_run_at is not None and s2.last_run_at is not None

        # Immediately re-running should skip both since next_run_at is in future
        assert sched_svc.run_due_schedules(output_dir=out_dir) == []

    client.post(
        "/auth/login",
        data={"identifier": "analyst", "password": "AnalystPass!2026"},
        follow_redirects=True,
    )
    assert client.get("/reports").status_code == 200
    assert (
        client.post("/reports/trends", data={"fmt": "pdf"}, follow_redirects=True)
        .data.startswith(b"%PDF-")
    )
    assert (
        client.post("/reports/sources", data={"fmt": "pdf"}, follow_redirects=True)
        .data.startswith(b"%PDF-")
    )
    assert (
        client.post(
            "/reports/custom",
            data={"title": "Web Custom", "fmt": "json"},
            follow_redirects=True,
        ).status_code
        == 200
    )

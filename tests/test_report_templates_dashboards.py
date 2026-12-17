"""Tests for Phase 29 report templates, historical comparison reports, and dashboard prefs."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import ConflictError, ValidationError
from truthlens.news.service import NewsService
from truthlens.reports.templates_service import (
    DashboardCustomizationService,
    HistoricalComparisonReportService,
    ReportTemplateService,
)
from truthlens.verification.engine import VerificationService


@pytest.fixture()
def rep_app(tmp_path: Path):
    app = create_app("testing", init_db_tables=True)
    app.config["REPORT_EXPORT_DIR"] = tmp_path / "reports"
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        analyst = db.session.query(User).filter_by(username="analyst").one()
        art = NewsService(db.session).submit_text_article(
            title="Report Template Sample Article",
            content=(
                "Municipal transit planners completed electric bus route trials across "
                "all primary commuter corridors with audited schedule compliance."
            ),
            source_url="https://www.bbc.com/news/transit",
            actor=analyst,
        )
        VerificationService(db.session).verify_article(art, actor=analyst)
        yield app, app.test_client(), tmp_path / "reports"
        db.session.remove()
        db.drop_all()


def test_report_templates_period_comparison_and_dashboard_prefs(rep_app) -> None:
    app, client, out_dir = rep_app
    with app.app_context():
        analyst = db.session.query(User).filter_by(username="analyst").one()

        tpl_svc = ReportTemplateService(db.session)
        tpl = tpl_svc.create_template(
            name="BBC Low Risk Digest",
            report_format="csv",
            columns=["article_id", "title", "source_domain", "assessment"],
            filters={"domain": "bbc.com"},
            actor=analyst,
        )
        with pytest.raises(ConflictError):
            tpl_svc.create_template(name="BBC Low Risk Digest")

        rep = tpl_svc.execute_template(template_id=tpl.id, output_dir=out_dir, actor=analyst)
        assert len(pd.read_csv(rep.file_path)) == 1

        hist_svc = HistoricalComparisonReportService(db.session)
        cmp = hist_svc.compare_periods(recent_days=7, previous_days=7)
        assert cmp["recent"]["count"] == 1
        assert cmp["previous"]["count"] == 0

        pdf_cmp = hist_svc.export_comparison_report(output_dir=out_dir, fmt="pdf", actor=analyst)
        assert Path(pdf_cmp.file_path).read_bytes().startswith(b"%PDF-")

        dash = DashboardCustomizationService(db.session)
        assert dash.get_preferences(analyst.id)["chart_type"] == "line"
        with pytest.raises(ValidationError):
            dash.update_preferences(user_id=analyst.id, chart_type="pie")
        updated = dash.update_preferences(
            user_id=analyst.id,
            default_window_days=14,
            visible_widgets=["kpis", "trend_chart"],
            chart_type="bar",
            items_per_page=25,
            compact_mode=True,
        )
        assert updated["chart_type"] == "bar"
        assert updated["compact_mode"] is True

    client.post(
        "/api/v1/auth/login",
        json={"identifier": "analyst", "password": "AnalystPass!2026"},
    )
    t_resp = client.post(
        "/api/v1/reports/templates",
        json={"name": "API Template", "report_format": "json"},
    )
    assert t_resp.status_code == 201
    tid = t_resp.get_json()["id"]
    assert client.post(f"/api/v1/reports/templates/{tid}/run").status_code == 201
    comp_resp = client.post(
        "/api/v1/reports/historical-comparison",
        json={"fmt": "csv"},
    )
    assert comp_resp.status_code == 201
    assert client.get("/api/v1/dashboard/preferences").status_code == 200
    put_resp = client.put(
        "/api/v1/dashboard/preferences",
        json={"chart_type": "bar"},
    )
    assert put_resp.status_code == 200

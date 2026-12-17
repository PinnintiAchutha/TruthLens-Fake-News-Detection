"""Tests for PDF/CSV reports, Pandas/NumPy analytics, notifications, jobs, and REST API."""

from __future__ import annotations

import time
from pathlib import Path

import pandas as pd
import pytest

from truthlens.analytics.service import AnalyticsService
from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.jobs.runner import LocalJobRunner
from truthlens.news.service import NewsService
from truthlens.notifications.service import NotificationService
from truthlens.reports.service import ReportService
from truthlens.verification.engine import VerificationService


@pytest.fixture()
def app_client():
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        yield app, app.test_client()
        db.session.remove()
        db.drop_all()


def test_pdf_and_csv_reports_and_analytics(app_client, tmp_path: Path) -> None:
    app, _ = app_client
    with app.app_context():
        analyst = db.session.query(User).filter_by(username="analyst").one()
        news = NewsService(session=db.session)
        verifier = VerificationService(session=db.session)

        article = news.submit_text_article(
            title="Public Transit Authority Expands Electric Bus Fleet",
            content=(
                "The metropolitan transit authority added forty battery-electric buses to "
                "its downtown express corridors following a multi-year engineering pilot "
                "documented in audited operational reports."
            ),
            source_url="https://www.npr.org/2026/transit-electric-buses",
            author="Samira Patel",
            actor=analyst,
        )
        result = verifier.verify_article(article, actor=analyst)

        rep_svc = ReportService(session=db.session)
        pdf_rep = rep_svc.generate_pdf_report(
            verification_result_id=result.id,
            output_dir=tmp_path,
            actor=analyst,
        )
        pdf_bytes = Path(pdf_rep.file_path).read_bytes()
        assert pdf_bytes.startswith(b"%PDF-")

        csv_rep = rep_svc.generate_csv_export(output_dir=tmp_path, actor=analyst)
        df = pd.read_csv(csv_rep.file_path)
        assert len(df) == 1
        assert df.iloc[0]["title"] == article.title

        summary = AnalyticsService(db.session).get_dashboard_summary()
        assert summary["kpis"]["total_articles"] == 1
        assert summary["kpis"]["total_verifications"] == 1
        assert len(summary["daily_trend"]["labels"]) == 1


def test_notifications_and_local_job_runner(app_client) -> None:
    app, _ = app_client
    with app.app_context():
        analyst = db.session.query(User).filter_by(username="analyst").one()
        note_svc = NotificationService(session=db.session)
        n1 = note_svc.create(user_id=analyst.id, title="Alert 1", message="First message")
        note_svc.create(user_id=analyst.id, title="Alert 2", message="Second message")
        assert note_svc.unread_count(analyst.id) == 2

        note_svc.mark_read(notification_id=n1.id, user_id=analyst.id)
        assert note_svc.unread_count(analyst.id) == 1
        assert note_svc.mark_all_read(analyst.id) == 1
        assert note_svc.unread_count(analyst.id) == 0

    runner = LocalJobRunner(max_workers=1)
    job = runner.submit("compute-sum", lambda a, b: a + b, 19, 23)
    for _ in range(30):
        current = runner.get_job(job.job_id)
        if current and current.status == "completed":
            break
        time.sleep(0.02)
    finished = runner.get_job(job.job_id)
    assert finished is not None
    assert finished.status == "completed"
    assert finished.result == 42


def test_api_endpoints_auth_rbac_and_verification_flow(app_client) -> None:
    app, client = app_client

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.get_json()["mode"] == "rule-based-zero-ai"

    unauth = client.get("/api/v1/articles")
    assert unauth.status_code == 401

    login_res = client.post(
        "/api/v1/auth/login",
        json={"identifier": "analyst", "password": "AnalystPass!2026"},
    )
    assert login_res.status_code == 200
    assert login_res.get_json()["role"] == "analyst"

    post_res = client.post(
        "/api/v1/verify/text",
        json={
            "title": "SHOCKING SECRET ELITES EXPOSED!!",
            "content": (
                "Share before it gets deleted!! Doctors hate this 100% proven miracle cure "
                "guaranteed overnight!! Forward this to everyone right now!!!"
            ),
            "source_url": "http://clickbait-alerts.example/post",
        },
    )
    assert post_res.status_code == 201
    body = post_res.get_json()
    assert body["assessment"] == "High suspicion"
    assert "NEVER proves" in body["disclaimer"]

    art_list = client.get("/api/v1/articles")
    assert art_list.status_code == 200
    assert art_list.get_json()["total"] == 1

    analytics = client.get("/api/v1/analytics/summary")
    assert analytics.status_code == 200
    assert analytics.get_json()["kpis"]["total_verifications"] == 1

    trusted = client.get("/api/v1/sources/trusted")
    assert trusted.status_code == 200
    assert trusted.get_json()["total"] >= 5

    forbidden = client.get("/api/v1/monitoring/performance")
    assert forbidden.status_code == 403

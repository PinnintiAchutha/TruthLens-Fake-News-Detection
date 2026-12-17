"""Tests for Phase 32 deterministic batch CSV and JSON news ingestion."""

from __future__ import annotations

import io
import json

import pytest

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import ValidationError
from truthlens.news.batch_ingestion import BatchIngestionService


@pytest.fixture()
def batch_app():
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        yield app, app.test_client()
        db.session.remove()
        db.drop_all()


def test_batch_service_csv_and_json_with_partial_validation_errors(batch_app) -> None:
    app, _client = batch_app
    with app.app_context():
        analyst = db.session.query(User).filter_by(username="analyst").one()
        svc = BatchIngestionService(db.session)

        csv_text = (
            "title,content,source_url,author\n"
            "Valid Infrastructure Notice,"
            "Engineers completed annual substation maintenance across all regions cleanly.,"
            "https://www.reuters.com/world/grid-1,Desk A\n"
            "Bad,Too short,https://www.reuters.com/bad,Desk B\n"
        )
        res = svc.ingest_payload(csv_text, fmt="csv", verify_immediately=True, actor=analyst)
        assert res["total_rows"] == 2
        assert res["succeeded"] == 1
        assert res["failed"] == 1
        assert res["results"][0]["status"] == "created"
        assert res["results"][0]["assessment"] is not None
        assert res["results"][1]["status"] == "error"

        json_payload = json.dumps(
            {
                "articles": [
                    {
                        "title": "JSON Batch Transit Update",
                        "content": (
                            "Municipal rail operators published audited timetable statistics "
                            "covering all weekday commuter lines."
                        ),
                        "source_url": "https://www.bbc.com/news/rail-1",
                        "published_at": "2026-12-16",
                    }
                ]
            }
        )
        jres = svc.ingest_payload(
            json_payload,
            fmt="json",
            verify_immediately=True,
            policy_slug="balanced-editorial",
            actor=analyst,
        )
        assert jres["succeeded"] == 1
        assert jres["failed"] == 0

        with pytest.raises(ValidationError):
            svc.parse_csv("headline,body\nA,B\n")
        with pytest.raises(ValidationError):
            svc.parse_json("{invalid")


def test_batch_ingestion_api_and_web_ui(batch_app) -> None:
    _app, client = batch_app
    client.post(
        "/api/v1/auth/login",
        json={"identifier": "analyst", "password": "AnalystPass!2026"},
    )

    api_json = client.post(
        "/api/v1/news/batch",
        json={
            "articles": [
                {
                    "title": "API JSON Batch Article",
                    "content": (
                        "Meteorological stations verified rainfall gauges across twelve "
                        "watershed reporting basins cleanly."
                    ),
                    "source_url": "https://www.bbc.com/news/weather-9",
                }
            ]
        },
    )
    assert api_json.status_code == 201
    assert api_json.get_json()["succeeded"] == 1

    csv_bytes = (
        b"title,content,source_url\n"
        b"CSV Upload Report,"
        b"Port authorities confirmed cargo crane inspection completion ahead of winter storms.,"
        b"https://www.reuters.com/world/ports\n"
    )
    api_file = client.post(
        "/api/v1/news/batch",
        data={"format": "csv", "file": (io.BytesIO(csv_bytes), "articles.csv")},
        content_type="multipart/form-data",
    )
    assert api_file.status_code == 201
    assert api_file.get_json()["succeeded"] == 1

    page = client.get("/verify/batch")
    assert page.status_code == 200
    assert b"Batch CSV" in page.data

    web_post = client.post(
        "/verify/batch",
        data={
            "format": "csv",
            "verify_immediately": "1",
            "payload_text": (
                "title,content,source_url\n"
                "Web Paste Batch Article,"
                "University researchers released public hydrological survey tables today.,"
                "https://www.reuters.com/science/hydro"
            ),
        },
    )
    assert web_post.status_code == 200
    assert b"Web Paste Batch Article" in web_post.data

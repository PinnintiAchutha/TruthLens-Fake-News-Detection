"""Tests for Phase 38 Publisher Fact-Check Cross-Reference Registry."""

from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import SSRFBlockedError
from truthlens.verification.factcheck import (
    FactCheckRegistryService,
    compute_claim_fingerprint,
    normalize_verdict,
)


def test_verdict_normalization_and_fingerprint() -> None:
    assert normalize_verdict("Pants on Fire!") == "fabricated"
    assert normalize_verdict("Out of Context") == "missing_context"
    assert normalize_verdict("Accurate") == "true"
    assert normalize_verdict("unknown label") == "unproven"
    assert compute_claim_fingerprint("Moon is made of cheese") == compute_claim_fingerprint(
        "moon made cheese"
    )


def test_factcheck_registry_api_and_alembic_roundtrip(tmp_path: Path) -> None:
    db_path = tmp_path / "fc_roundtrip.db"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_path.as_posix()}")
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")

    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        svc = FactCheckRegistryService(db.session)
        with pytest.raises(SSRFBlockedError):
            svc.register_factcheck(
                claim_text="Local network metadata claim check.",
                raw_rating="false",
                publisher_name="Internal",
                reference_url="http://127.0.0.1/check",
            )

        client = app.test_client()
        client.post(
            "/api/v1/auth/login",
            json={"identifier": "analyst", "password": "AnalystPass!2026"},
        )
        # Analyst lacks manage:sources -> 403 on POST
        resp_forbidden = client.post(
            "/api/v1/factchecks",
            json={
                "claim_text": "Drinking saltwater cures viral infections overnight",
                "raw_rating": "False",
                "publisher_name": "Reuters Fact Check",
                "reference_url": "https://www.reuters.com/fact-check/saltwater-claim",
            },
        )
        assert resp_forbidden.status_code == 403

        client.post(
            "/api/v1/auth/login",
            json={"identifier": "admin", "password": "AdminPass!2026"},
        )
        created = client.post(
            "/api/v1/factchecks",
            json={
                "claim_text": "Drinking saltwater cures viral infections overnight",
                "raw_rating": "False",
                "publisher_name": "Reuters Fact Check",
                "reference_url": "https://www.reuters.com/fact-check/saltwater-claim",
            },
        )
        assert created.status_code == 201
        assert created.get_json()["normalized_verdict"] == "false"

        listed = client.get("/api/v1/factchecks?verdict=false")
        assert listed.status_code == 200
        assert listed.get_json()["total"] == 1

        matched = client.post(
            "/api/v1/factchecks/match",
            json={
                "title": "Drinking saltwater cures viral infections overnight",
                "content": "A viral post claims drinking saltwater cures viral infections.",
                "min_similarity": 0.2,
            },
        )
        assert matched.status_code == 200
        data = matched.get_json()
        assert data["count"] == 1
        assert data["matches"][0]["normalized_verdict"] == "false"
        assert data["matches"][0]["score_delta"] > 0

        db.session.remove()
        db.drop_all()

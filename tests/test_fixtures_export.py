"""Unit tests for Phase 89 anonymized fixture snapshot exporter."""

from __future__ import annotations

import json
from pathlib import Path

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.fixtures_export import FixtureSnapshotExporter
from truthlens.database.models import NewsArticle
from truthlens.database.seed import seed_defaults


def test_fixtures_export_anonymizes_authors(tmp_path: Path) -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=False)
        db.session.add(
            NewsArticle(
                title="Public Budget Report",
                content="Budget numbers released today.",
                content_hash="fx-ch-1",
                title_hash="fx-th-1",
                author="Sensitive Reporter Name",
                source_domain="reuters.com",
                submission_type="url",
                word_count=4,
            )
        )
        db.session.commit()

        out_path = FixtureSnapshotExporter(db.session).write_snapshot(tmp_path / "fixture.json")
        data = json.loads(out_path.read_text(encoding="utf-8"))
        assert len(data["trusted_domains"]) >= 5
        assert data["articles"][0]["author_token"].startswith("anon_")
        assert "Sensitive Reporter Name" not in out_path.read_text(encoding="utf-8")

        db.session.remove()
        db.drop_all()

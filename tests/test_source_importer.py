"""Unit tests for Phase 62 bulk trusted/blocked domain importer."""

from __future__ import annotations

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.seed import seed_defaults
from truthlens.sources.importer import BulkDomainImporter


def test_bulk_domain_importer_dry_run_and_commit() -> None:
    csv_payload = (
        "domain,list_type,organization_name,reason,severity,weight\n"
        "pbs.org,trusted,PBS,,,20\n"
        "verified-wire.org,trusted,Verified Wire,,,24\n"
        "fake-alerts.example,blocked,,Synthetic hoax farm,critical,45\n"
        "invalid_host,trusted,Bad,,,10\n"
    )
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=False)
        imp = BulkDomainImporter(db.session)
        rows = imp.parse_rows(csv_payload, fmt="csv")

        dry = imp.import_rows(rows, dry_run=True)
        assert dry.dry_run is True
        assert dry.skipped_existing == 1
        assert dry.added_trusted == 1
        assert dry.added_blocked == 1
        assert len(dry.errors) == 1

        committed = imp.import_rows(rows, dry_run=False)
        assert committed.added_trusted == 1
        assert committed.added_blocked == 1
        assert committed.to_dict()["dry_run"] is False

        db.session.remove()
        db.drop_all()

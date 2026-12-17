"""Unit tests for Phase 88 SQLite/PostgreSQL query profiler."""

from __future__ import annotations

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.query_profiler import DatabaseQueryProfiler
from truthlens.database.seed import seed_defaults


def test_database_query_profiler_index_vs_scan() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        profiler = DatabaseQueryProfiler(db.session)
        indexed = profiler.profile_sql(
            label="user_by_username",
            sql="SELECT id, username FROM users WHERE username = :u",
            params={"u": "admin"},
        )
        assert indexed.row_count == 1
        assert indexed.uses_full_table_scan is False
        assert len(indexed.plan_steps) >= 1
        assert indexed.to_dict()["label"] == "user_by_username"

        db.session.remove()
        db.drop_all()

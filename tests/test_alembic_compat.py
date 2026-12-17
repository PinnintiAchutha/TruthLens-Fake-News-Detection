"""Regression test verifying full Alembic head -> base -> head roundtrip integrity."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect


def test_alembic_full_schema_tables_and_downgrade_clean(tmp_path: Path) -> None:
    db_path = tmp_path / "full_roundtrip.db"
    url = f"sqlite:///{db_path.as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", url)

    command.upgrade(cfg, "head")
    engine = create_engine(url)
    tables_up = set(inspect(engine).get_table_names())
    assert "fact_check_references" in tables_up
    assert "verification_results" in tables_up
    assert len(tables_up) >= 40
    engine.dispose()

    command.downgrade(cfg, "base")
    engine_down = create_engine(url)
    tables_down = set(inspect(engine_down).get_table_names()) - {"alembic_version"}
    assert tables_down == set()
    engine_down.dispose()

    command.upgrade(cfg, "head")

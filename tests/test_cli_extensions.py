"""Unit tests for Phase 102 extended TruthLens CLI subcommands."""

from __future__ import annotations

import json
from pathlib import Path

from truthlens import cli
from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.seed import seed_defaults


def test_cli_diagnostics_metrics_coverage_and_fixtures(
    monkeypatch, capsys, tmp_path: Path
) -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=False)

        monkeypatch.setattr(cli, "create_app", lambda: app)

        assert cli.main(["diagnostics"]) == 0
        diag_out = json.loads(capsys.readouterr().out)
        assert diag_out["overall_status"] == "ok"

        assert cli.main(["rule-coverage"]) == 0
        cov_out = json.loads(capsys.readouterr().out)
        assert cov_out["enabled_rules"] >= 10

        assert cli.main(["metrics"]) == 0
        prom_out = capsys.readouterr().out
        assert "truthlens_articles_total" in prom_out

        out_json = tmp_path / "cli_fixtures.json"
        assert cli.main(["export-fixtures", "--output", str(out_json)]) == 0
        assert out_json.exists()

        db.session.remove()
        db.drop_all()

"""Command-line management utilities for TruthLens."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from truthlens.admin.diagnostics import RuntimeDiagnosticsService
from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.fixtures_export import FixtureSnapshotExporter
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.metrics_exporter import PrometheusMetricsExporter
from truthlens.verification.coverage_auditor import RuleCoverageAuditor


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TruthLens CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init-db", help="Create database tables if missing")

    seed_parser = sub.add_parser("seed", help="Seed default roles, rules, sources, and keywords")
    seed_parser.add_argument(
        "--demo-users",
        action="store_true",
        help="Also create demo admin/moderator/analyst accounts",
    )

    sub.add_parser("diagnostics", help="Run database, schema, and config readiness diagnostics")
    sub.add_parser("rule-coverage", help="Audit rule trigger coverage across verification results")
    sub.add_parser("metrics", help="Print Prometheus/OpenMetrics telemetry snapshot")

    fix_parser = sub.add_parser("export-fixtures", help="Export anonymized QA fixture JSON")
    fix_parser.add_argument("--output", required=True, help="Destination JSON file path")
    fix_parser.add_argument("--max-articles", type=int, default=100)

    args = parser.parse_args(argv)
    app = create_app()
    with app.app_context():
        if args.command == "init-db":
            db.create_all()
            print("Database schema initialized.")
        elif args.command == "seed":
            db.create_all()
            counts = seed_defaults(db.session, create_demo_users=bool(args.demo_users))
            print(f"Seed complete: {counts}")
        elif args.command == "diagnostics":
            report = RuntimeDiagnosticsService(db.session, app=app).run()
            print(json.dumps(report.to_dict(), indent=2))
            return 0 if report.overall_status != "fail" else 1
        elif args.command == "rule-coverage":
            report = RuleCoverageAuditor(db.session).audit()
            print(json.dumps(report.to_dict(), indent=2))
        elif args.command == "metrics":
            print(PrometheusMetricsExporter(db.session).render_text(), end="")
        elif args.command == "export-fixtures":
            dest = Path(args.output)
            FixtureSnapshotExporter(db.session).write_snapshot(
                dest, max_articles=args.max_articles
            )
            print(f"Exported anonymized fixtures to {dest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

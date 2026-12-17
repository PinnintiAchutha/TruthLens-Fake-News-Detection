"""Command-line management utilities for TruthLens."""

from __future__ import annotations

import argparse

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.seed import seed_defaults


def main() -> int:
    parser = argparse.ArgumentParser(description="TruthLens CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init-db", help="Create database tables if missing")
    seed_parser = sub.add_parser("seed", help="Seed default roles, rules, sources, and keywords")
    seed_parser.add_argument(
        "--demo-users",
        action="store_true",
        help="Also create demo admin/moderator/analyst accounts",
    )

    args = parser.parse_args()
    app = create_app()
    with app.app_context():
        if args.command == "init-db":
            db.create_all()
            print("Database schema initialized.")
        elif args.command == "seed":
            db.create_all()
            counts = seed_defaults(db.session, create_demo_users=bool(args.demo_users))
            print(f"Seed complete: {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

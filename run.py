"""Local WSGI entry point for running the TruthLens Flask server."""

from __future__ import annotations

import os

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.seed import seed_defaults

app = create_app()

with app.app_context():
    db.create_all()
    seed_defaults(db.session, create_demo_users=True)

if __name__ == "__main__":
    host = os.getenv("TRUTHLENS_HOST", "127.0.0.1")
    port = int(os.getenv("TRUTHLENS_PORT", "5000"))
    app.run(host=host, port=port, debug=False)

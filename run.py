"""Local WSGI entry point for running the TruthLens Flask server."""

from __future__ import annotations

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.seed import seed_defaults

app = create_app()

with app.app_context():
    db.create_all()
    seed_defaults(db.session, create_demo_users=True)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)

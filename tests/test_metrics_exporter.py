"""Unit tests for Phase 90 Prometheus/OpenMetrics text exporter."""

from __future__ import annotations

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.metrics_exporter import PrometheusMetricsExporter


def test_prometheus_metrics_exporter() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=False)
        text = PrometheusMetricsExporter(db.session).render_text()
        assert "# TYPE truthlens_articles_total counter" in text
        assert 'truthlens_registry_domains_total{list="trusted"}' in text
        assert 'truthlens_registry_domains_total{list="blocked"}' in text

        db.session.remove()
        db.drop_all()

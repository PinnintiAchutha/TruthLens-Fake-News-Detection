"""Phase 99 end-to-end integration suite uniting verification, packs, bundles, and metrics."""

from __future__ import annotations

from pathlib import Path

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.metrics_exporter import PrometheusMetricsExporter
from truthlens.reports.compliance_pack import ComplianceEvidencePacker
from truthlens.reports.html_dossier import HTMLDossierGenerator
from truthlens.reports.markdown_digest import MarkdownDigestGenerator
from truthlens.reports.sarif_export import StructuredBundleExporter
from truthlens.verification.claim_consistency import ClaimConsistencyAnalyzer
from truthlens.verification.factcheck import FactCheckRegistryService
from truthlens.verification.rule_packs import RulePackEvaluator


def test_end_to_end_verification_to_compliance_bundle(tmp_path: Path) -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        FactCheckRegistryService(db.session).register_factcheck(
            claim_text="Drinking silver water prevents respiratory illness",
            raw_rating="False",
            publisher_name="Reuters Fact Check",
            reference_url="https://www.reuters.com/fact-check/silver-water",
        )

        pack_out = RulePackEvaluator().evaluate(
            title="Miracle cure silver water prevents all illness!",
            content="Anonymous sources say drinking silver water cures 100% of cases.",
            source_url="https://clickbait-alerts.example/silver-cure",
            pack_slug="health_medical",
        )
        assert pack_out.composite_risk_score >= 40.0

        consistency = ClaimConsistencyAnalyzer().analyze_article(
            title="Clinic approved silver cure treatment",
            content="Clinic never approved silver cure treatment.",
        )
        assert consistency.risk_score >= 18.0

        sarif = StructuredBundleExporter().to_sarif(
            article_id=1,
            title="Miracle cure silver water",
            source_url="https://clickbait-alerts.example/silver-cure",
            suspicion_score=pack_out.composite_risk_score,
            assessment=pack_out.risk_band,
            rule_details=[],
        )
        html = HTMLDossierGenerator().render(
            article_id=1,
            title="Miracle cure silver water",
            source_domain="clickbait-alerts.example",
            author=None,
            suspicion_score=pack_out.composite_risk_score,
            assessment=pack_out.risk_band,
            explanation="Rule pack triggered.",
            indicators=pack_out.findings,
            rule_details=[],
        )
        md = MarkdownDigestGenerator().render_article_brief(
            article_id=1,
            title="Miracle cure silver water",
            source_domain="clickbait-alerts.example",
            suspicion_score=pack_out.composite_risk_score,
            assessment=pack_out.risk_band,
            explanation="Rule pack triggered.",
            indicators=pack_out.findings,
            rule_details=[],
        )
        metrics_txt = PrometheusMetricsExporter(db.session).render_text()

        bundle = ComplianceEvidencePacker().create_bundle(
            output_zip=tmp_path / "e2e_bundle.zip",
            artifacts={
                "dossier.html": html,
                "brief.md": md,
                "metrics.prom": metrics_txt,
                "sarif.json": str(sarif),
            },
        )
        assert bundle.file_count == 4
        assert ComplianceEvidencePacker().verify_bundle_integrity(bundle.bundle_path) is True

        db.session.remove()
        db.drop_all()

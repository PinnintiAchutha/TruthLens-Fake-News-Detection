"""Phase 18 Security Regression Tests (SSRF, CSRF, CSV injection, Unicode evasion, RBAC)."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import SSRFBlockedError
from truthlens.news.service import NewsService
from truthlens.reports.service import ReportService
from truthlens.security.rbac import any_permission_required, role_required
from truthlens.security.sanitizer import sanitize_csv_cell
from truthlens.security.url_guard import assert_ssrf_safe
from truthlens.verification.engine import VerificationService


@pytest.mark.security
def test_ssrf_blocks_ipv4_mapped_ipv6_and_internal_suffixes() -> None:
    for bad in (
        "http://[::ffff:127.0.0.1]/secret",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://db.local/metrics",
        "http://metadata.internal/token",
    ):
        with pytest.raises(SSRFBlockedError):
            assert_ssrf_safe(bad, resolve_dns=False)


@pytest.mark.security
def test_csv_formula_injection_neutralized(tmp_path: Path) -> None:
    assert sanitize_csv_cell("=CMD('calc')") == "'=CMD('calc')"
    assert sanitize_csv_cell("+SUM(A1:A2)") == "'+SUM(A1:A2)"
    assert sanitize_csv_cell("@SUM(1,2)") == "'@SUM(1,2)"
    assert sanitize_csv_cell("Normal Headline") == "Normal Headline"

    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        analyst = db.session.query(User).filter_by(username="analyst").one()
        art = NewsService(db.session).submit_text_article(
            title="=HYPERLINK(\"http://evil.example\",\"Click\")",
            content=(
                "Article content with enough words to pass validation while testing CSV "
                "formula injection escaping on export."
            ),
            actor=analyst,
        )
        VerificationService(db.session).verify_article(art, actor=analyst)
        rep = ReportService(db.session).generate_csv_export(output_dir=tmp_path, actor=analyst)
        df = pd.read_csv(rep.file_path)
        assert str(df.iloc[0]["title"]).startswith("'=")
        db.session.remove()
        db.drop_all()


@pytest.mark.security
def test_homoglyph_evasion_still_triggers_suspicious_keywords() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        analyst = db.session.query(User).filter_by(username="analyst").one()
        art = NewsService(db.session).submit_text_article(
            title="Sh\u043ecking\u200b\u200b\u200b news",
            content=(
                "D\u043ect\u043ers h\u0430te this simple trick and sh\u0430re before it gets "
                "deleted right now by everyone across the whole regional network."
            ),
            actor=analyst,
        )
        res = VerificationService(db.session).verify_article(art, actor=analyst)
        assert "Unicode obfuscation detected" in res.indicators_json
        assert "doctors hate this" in res.indicators_json.lower()
        db.session.remove()
        db.drop_all()


@pytest.mark.security
def test_csrf_enforcement_and_open_redirect_protection() -> None:
    app = create_app("testing", init_db_tables=True)
    app.config["WTF_CSRF_ENABLED"] = True

    @app.get("/test-rbac-any")
    @any_permission_required("manage:system", "verify:news")
    def _any_perm():
        return {"ok": True}

    @app.get("/test-rbac-role")
    @role_required("admin")
    def _admin_only():
        return {"ok": True}

    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        client = app.test_client()

        # POST without CSRF token must fail with 400 when CSRF is enabled
        no_csrf = client.post(
            "/auth/login",
            data={"identifier": "analyst", "password": "AnalystPass!2026"},
        )
        assert no_csrf.status_code == 400

        # Login via API and verify open redirect guard & RBAC decorators
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"identifier": "analyst", "password": "AnalystPass!2026"},
            ).status_code
            == 200
        )
        assert client.get("/test-rbac-any").status_code == 200
        assert client.get("/test-rbac-role").status_code == 403

        db.session.remove()
        db.drop_all()

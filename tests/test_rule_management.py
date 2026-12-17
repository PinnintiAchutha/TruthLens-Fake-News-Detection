"""Tests for Phase 20 rule versioning, dependencies, execution logs, and sandbox testing."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from truthlens.app import create_app
from truthlens.database.extensions import Base, db
from truthlens.database.models import RuleExecutionLog, User, VerificationRule
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import ValidationError
from truthlens.news.service import NewsService
from truthlens.verification.engine import VerificationService
from truthlens.verification.rule_management import RuleManagementService


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s, create_demo_users=True)
        yield s
    engine.dispose()


def test_rule_versioning_and_rollback(session: Session) -> None:
    mgr = RuleManagementService(session=session)
    admin = session.query(User).filter_by(username="admin").one()
    rule = session.scalar(
        select(VerificationRule).where(VerificationRule.rule_code == "SUSPICIOUS_KEYWORDS")
    )
    assert rule is not None
    orig_weight = rule.weight

    updated, v2 = mgr.update_rule_versioned(
        rule_id=rule.id,
        weight=22.0,
        max_impact=40.0,
        threshold_value=1.0,
        is_enabled=True,
        change_note="Boost keyword sensitivity",
        actor=admin,
    )
    assert v2.version_number == 2
    assert updated.weight == 22.0

    versions = mgr.list_versions(rule.id)
    assert [v.version_number for v in versions] == [2, 1]

    rolled, v3 = mgr.rollback_to_version(rule_id=rule.id, version_number=1, actor=admin)
    assert v3.version_number == 3
    assert rolled.weight == orig_weight


def test_rule_dependencies_and_cycle_prevention(session: Session) -> None:
    mgr = RuleManagementService(session=session)
    dep = mgr.add_dependency(
        rule_code="DOMAIN_WHITELIST",
        depends_on_code="DOMAIN_BLACKLIST",
        condition_mode="skip_if_triggered",
    )
    assert dep.id is not None

    with pytest.raises(ValidationError, match="Circular dependency"):
        mgr.add_dependency(
            rule_code="DOMAIN_BLACKLIST",
            depends_on_code="DOMAIN_WHITELIST",
        )

    pipeline = mgr.build_db_pipeline("custom")
    assert pipeline.execution_order.index("DOMAIN_BLACKLIST") < pipeline.execution_order.index(
        "DOMAIN_WHITELIST"
    )
    mgr.delete_dependency(dep.id)


def test_rule_execution_logs_and_sandbox_suite(session: Session) -> None:
    mgr = RuleManagementService(session=session)
    suite = mgr.run_builtin_rule_suite()
    assert len(suite) == 4
    assert all(item["passed"] for item in suite)

    news = NewsService(session=session)
    art = news.submit_text_article(
        title="Execution History Sample Article",
        content=(
            "Regional energy regulators published annual grid reliability metrics and "
            "scheduled maintenance reports across northern transmission corridors."
        ),
        source_url="https://www.reuters.com/energy/grid-report",
    )
    VerificationService(session=session).verify_article(art)
    logs = mgr.list_execution_history(rule_code="DOMAIN_WHITELIST")
    assert logs.total == 1
    assert session.query(RuleExecutionLog).count() == 11


def test_admin_rules_dashboard_web_and_api() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=True)
        client = app.test_client()
        client.post(
            "/auth/login",
            data={"identifier": "admin", "password": "AdminPass!2026"},
            follow_redirects=True,
        )
        assert client.get("/admin/rules").status_code == 200
        suite_resp = client.post("/admin/rules/self-test", follow_redirects=True)
        assert suite_resp.status_code == 200
        assert b"Built-In Rule Suite Results" in suite_resp.data
        assert client.get("/api/v1/admin/rules/suite").status_code == 200
        db.session.remove()
        db.drop_all()

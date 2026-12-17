"""Database schema, constraint, repository, and seeding tests."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from truthlens.database.extensions import Base
from truthlens.database.models import (
    NewsArticle,
    NewsCategory,
    NewsSource,
    Role,
    User,
    UserFeedback,
    VerificationResult,
)
from truthlens.database.repository import BaseRepository
from truthlens.database.seed import seed_defaults
from truthlens.security.hashing import hash_password, sha256_hexdigest


@pytest.fixture()
def db_session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session
    engine.dispose()


def test_all_expected_tables_exist(db_session: Session) -> None:
    inspector = inspect(db_session.bind)
    tables = set(inspector.get_table_names())
    expected = {
        "users",
        "roles",
        "permissions",
        "role_permissions",
        "news_categories",
        "news_articles",
        "news_sources",
        "trusted_domains",
        "blocked_domains",
        "suspicious_keywords",
        "verification_results",
        "verification_rules",
        "verification_history",
        "duplicate_records",
        "user_feedback",
        "notifications",
        "audit_logs",
        "reports",
        "system_settings",
        "backups",
        "error_logs",
        "request_metrics",
    }
    assert expected.issubset(tables)


def test_seed_defaults_is_idempotent(db_session: Session) -> None:
    first = seed_defaults(db_session, create_demo_users=True)
    assert first["roles"] == 4
    assert first["permissions"] == 10
    assert first["verification_rules"] == 11
    assert first["users"] == 3

    second = seed_defaults(db_session, create_demo_users=True)
    assert all(count == 0 for count in second.values())


def test_user_rbac_permissions_and_repository_pagination(db_session: Session) -> None:
    seed_defaults(db_session, create_demo_users=True)
    user_repo = BaseRepository(User, session=db_session)
    assert user_repo.count() == 3

    admin = db_session.query(User).filter_by(username="admin").one()
    analyst = db_session.query(User).filter_by(username="analyst").one()
    assert admin.has_permission("manage:system") is True
    assert analyst.has_permission("verify:news") is True
    assert analyst.has_permission("manage:system") is False

    from sqlalchemy import select

    page1 = user_repo.paginate(select(User).order_by(User.id), page=1, per_page=2)
    assert len(page1.items) == 2
    assert page1.total == 3
    assert page1.pages == 2
    assert page1.has_next is True
    assert page1.has_prev is False


def test_database_constraints_reject_invalid_scores_and_ratings(db_session: Session) -> None:
    seed_defaults(db_session)
    role = db_session.query(Role).filter_by(name="analyst").one()
    user = User(
        username="tester",
        email="tester@truthlens.local",
        password_hash=hash_password("ValidPass!2026"),
        role_id=role.id,
    )
    db_session.add(user)
    db_session.flush()

    cat = db_session.query(NewsCategory).first()
    article = NewsArticle(
        title="Sample Headline",
        content="Sample content body with enough characters.",
        content_hash=sha256_hexdigest("sample"),
        title_hash=sha256_hexdigest("sample headline"),
        word_count=7,
        category_id=cat.id if cat else None,
        submitted_by_id=user.id,
    )
    db_session.add(article)
    db_session.flush()

    bad_result = VerificationResult(
        article_id=article.id,
        suspicion_score=120.0,
        assessment="High suspicion",
        confidence_note="Rule-based indicator score only.",
        explanation="Out of range test",
    )
    db_session.add(bad_result)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    bad_source = NewsSource(name="Bad", domain="bad.example", reliability_score=-5.0)
    db_session.add(bad_source)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    bad_feedback = UserFeedback(article_id=article.id, user_id=user.id, rating=9, comment="Invalid")
    db_session.add(bad_feedback)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

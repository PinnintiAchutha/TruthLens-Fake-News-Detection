"""Unit tests for Phase 95 DB-backed ArticleDeduplicationService."""

from __future__ import annotations

from truthlens.app import create_app
from truthlens.database.extensions import db
from truthlens.database.models import NewsArticle
from truthlens.database.seed import seed_defaults
from truthlens.news.dedup_service import ArticleDeduplicationService


def test_article_deduplication_service() -> None:
    app = create_app("testing", init_db_tables=True)
    with app.app_context():
        seed_defaults(db.session, create_demo_users=False)
        a1 = NewsArticle(
            title="Parliament approves regional rail funding",
            content="Parliament approves regional rail funding for twelve northern commuter lines.",
            content_hash="dd-ch-1",
            title_hash="dd-th-1",
            submission_type="text",
            word_count=10,
        )
        a2 = NewsArticle(
            title="Coral reef survey completed",
            content="Marine researchers documented reef recovery across southern atolls.",
            content_hash="dd-ch-2",
            title_hash="dd-th-2",
            submission_type="text",
            word_count=8,
        )
        db.session.add_all([a1, a2])
        db.session.commit()

        svc = ArticleDeduplicationService(db.session)
        hits = svc.find_near_duplicates(
            title="Parliament approves regional rail funding",
            content=(
                "Parliament approves regional rail funding for fourteen northern commuter lines."
            ),
            exclude_article_id=a2.id,
            min_jaccard=0.40,
        )
        assert len(hits) == 1
        assert hits[0]["doc_id"] == a1.id

        db.session.remove()
        db.drop_all()

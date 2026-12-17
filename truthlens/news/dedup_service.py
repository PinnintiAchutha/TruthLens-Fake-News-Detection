"""Database-backed SimHash LSH & Jaccard near-duplicate article lookup service."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import NewsArticle
from truthlens.news.dedup_index import DuplicateCandidate, SimHashIndex


class ArticleDeduplicationService:
    """Indexes persisted NewsArticle rows into SimHashIndex for fast near-duplicate queries."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def build_index(self, *, limit: int = 500) -> SimHashIndex:
        idx = SimHashIndex(bands=8, ngram_size=3)
        articles = list(
            self.session.scalars(
                select(NewsArticle).order_by(NewsArticle.id.desc()).limit(limit)
            ).all()
        )
        for art in articles:
            idx.add_document(doc_id=art.id, title=art.title, content=art.content)
        return idx

    def find_near_duplicates(
        self,
        *,
        title: str,
        content: str,
        exclude_article_id: int | None = None,
        max_hamming: int = 24,
        min_jaccard: float = 0.35,
    ) -> list[dict[str, Any]]:
        idx = self.build_index()
        matches: list[DuplicateCandidate] = idx.query(
            title=title,
            content=content,
            max_hamming=max_hamming,
            min_jaccard=min_jaccard,
            exclude_doc_id=exclude_article_id,
        )
        return [m.to_dict() for m in matches]

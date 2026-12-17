"""News article submission, history querying, moderation, and user feedback service."""

from __future__ import annotations

import json
import re
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from truthlens.database.models import NewsArticle, User, UserFeedback
from truthlens.database.repository import BaseRepository, PageResult
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import NotFoundError, ValidationError
from truthlens.news.extractor import ExtractedArticle, URLExtractor
from truthlens.security.hashing import sha256_hexdigest
from truthlens.security.sanitizer import sanitize_plain_text
from truthlens.security.url_guard import validate_url_structure

_NON_ALNUM_RE = re.compile(r"[^a-z0-9\s]+")
_SPACE_RE = re.compile(r"\s+")


def normalize_for_hashing(text: str) -> str:
    """Lowercase, strip punctuation, and collapse whitespace for deterministic hashing."""
    lowered = _NON_ALNUM_RE.sub(" ", (text or "").lower())
    return _SPACE_RE.sub(" ", lowered).strip()


class NewsService:
    """Manages article persistence, URL ingestion, search, moderation, and feedback."""

    def __init__(
        self,
        session: Session | None = None,
        extractor: URLExtractor | None = None,
    ) -> None:
        self.article_repo = BaseRepository(NewsArticle, session=session)
        self.feedback_repo = BaseRepository(UserFeedback, session=session)
        self.audit = AuditService(session=session)
        self.extractor = extractor or URLExtractor()

    def submit_text_article(
        self,
        *,
        title: str,
        content: str,
        source_url: str | None = None,
        author: str | None = None,
        published_at: datetime | None = None,
        category_id: int | None = None,
        actor: User | None = None,
        ip_address: str | None = None,
    ) -> NewsArticle:
        clean_title = sanitize_plain_text(title, max_length=400)
        clean_content = sanitize_plain_text(content)
        if len(clean_title) < 5:
            raise ValidationError("Headline/title must be at least 5 characters.")
        if len(clean_content) < 20:
            raise ValidationError("Article content must be at least 20 characters.")

        normalized_url: str | None = None
        domain: str | None = None
        if source_url and source_url.strip():
            validated = validate_url_structure(source_url.strip())
            normalized_url = validated.normalized_url
            domain = validated.domain

        words = [w for w in clean_content.split() if w]
        article = NewsArticle(
            title=clean_title,
            content=clean_content,
            source_url=normalized_url,
            canonical_url=normalized_url,
            source_domain=domain,
            author=sanitize_plain_text(author, max_length=160) if author else None,
            published_at=published_at,
            submission_type="text",
            content_hash=sha256_hexdigest(normalize_for_hashing(clean_content)),
            title_hash=sha256_hexdigest(normalize_for_hashing(clean_title)),
            word_count=len(words),
            metadata_json=json.dumps({}),
            category_id=category_id,
            submitted_by_id=actor.id if actor else None,
        )
        self.article_repo.add(article)
        self.audit.log(
            action="news.submitted_text",
            resource_type="news_article",
            resource_id=article.id,
            actor=actor,
            ip_address=ip_address,
            details={"domain": domain, "word_count": article.word_count},
        )
        return article

    def submit_url_article(
        self,
        *,
        url: str,
        category_id: int | None = None,
        actor: User | None = None,
        ip_address: str | None = None,
        resolve_dns: bool = True,
    ) -> NewsArticle:
        extracted: ExtractedArticle = self.extractor.fetch_and_extract(
            url, resolve_dns=resolve_dns
        )
        words = [w for w in extracted.content.split() if w]
        article = NewsArticle(
            title=extracted.title,
            content=extracted.content or extracted.title,
            source_url=extracted.source_url,
            canonical_url=extracted.canonical_url,
            source_domain=extracted.domain,
            author=extracted.author,
            published_at=extracted.published_at,
            submission_type="url",
            content_hash=sha256_hexdigest(normalize_for_hashing(extracted.content)),
            title_hash=sha256_hexdigest(normalize_for_hashing(extracted.title)),
            word_count=len(words),
            metadata_json=json.dumps(extracted.metadata, ensure_ascii=False),
            category_id=category_id,
            submitted_by_id=actor.id if actor else None,
        )
        self.article_repo.add(article)
        self.audit.log(
            action="news.submitted_url",
            resource_type="news_article",
            resource_id=article.id,
            actor=actor,
            ip_address=ip_address,
            details={"url": extracted.source_url, "domain": extracted.domain},
        )
        return article

    def get_article(self, article_id: int) -> NewsArticle:
        article = self.article_repo.get(article_id)
        if article is None:
            raise NotFoundError(f"NewsArticle #{article_id} not found.")
        return article

    def list_articles(
        self,
        *,
        search: str | None = None,
        moderation_status: str | None = None,
        domain: str | None = None,
        category_id: int | None = None,
        page: int = 1,
        per_page: int = 20,
    ) -> PageResult[NewsArticle]:
        stmt = (
            select(NewsArticle)
            .options(selectinload(NewsArticle.verification_results))
            .order_by(NewsArticle.created_at.desc(), NewsArticle.id.desc())
        )
        if search:
            pat = f"%{search.strip()}%"
            stmt = stmt.where(
                (NewsArticle.title.ilike(pat))
                | (NewsArticle.source_domain.ilike(pat))
                | (NewsArticle.content.ilike(pat))
            )
        if moderation_status:
            stmt = stmt.where(NewsArticle.moderation_status == moderation_status.strip())
        if domain:
            stmt = stmt.where(NewsArticle.source_domain == domain.strip().lower())
        if category_id is not None:
            stmt = stmt.where(NewsArticle.category_id == category_id)
        return self.article_repo.paginate(stmt, page=page, per_page=per_page)

    def moderate_article(
        self,
        *,
        article_id: int,
        status: str,
        notes: str = "",
        actor: User | None = None,
        ip_address: str | None = None,
    ) -> NewsArticle:
        allowed = {"pending_review", "approved", "flagged", "rejected"}
        if status not in allowed:
            raise ValidationError(
                f"Invalid moderation status '{status}'. Allowed: {sorted(allowed)}"
            )
        article = self.get_article(article_id)
        article.moderation_status = status
        article.moderation_notes = sanitize_plain_text(notes, max_length=2000)
        self.article_repo.commit()
        self.audit.log(
            action="news.moderated",
            resource_type="news_article",
            resource_id=article.id,
            actor=actor,
            ip_address=ip_address,
            details={"status": status},
        )
        return article

    def submit_feedback(
        self,
        *,
        article_id: int,
        rating: int,
        comment: str,
        feedback_type: str = "accuracy_note",
        actor: User | None = None,
    ) -> UserFeedback:
        self.get_article(article_id)
        if not (1 <= rating <= 5):
            raise ValidationError("Rating must be between 1 and 5.")
        clean_comment = sanitize_plain_text(comment, max_length=2000)
        if len(clean_comment) < 5:
            raise ValidationError("Feedback comment must be at least 5 characters.")

        fb = UserFeedback(
            article_id=article_id,
            user_id=actor.id if actor else None,
            feedback_type=sanitize_plain_text(feedback_type, max_length=40) or "accuracy_note",
            rating=rating,
            comment=clean_comment,
            status="open",
        )
        self.feedback_repo.add(fb)
        self.audit.log(
            action="feedback.submitted",
            resource_type="user_feedback",
            resource_id=fb.id,
            actor=actor,
            details={"article_id": article_id, "rating": rating},
        )
        return fb

    def list_feedback(
        self, *, status: str | None = None, page: int = 1, per_page: int = 20
    ) -> PageResult[UserFeedback]:
        stmt = select(UserFeedback).order_by(UserFeedback.created_at.desc(), UserFeedback.id.desc())
        if status:
            stmt = stmt.where(UserFeedback.status == status.strip())
        return self.feedback_repo.paginate(stmt, page=page, per_page=per_page)

    def resolve_feedback(
        self, *, feedback_id: int, status: str, actor: User | None = None
    ) -> UserFeedback:
        if status not in {"open", "reviewed", "dismissed"}:
            raise ValidationError("Feedback status must be open, reviewed, or dismissed.")
        fb = self.feedback_repo.get(feedback_id)
        if fb is None:
            raise NotFoundError(f"UserFeedback #{feedback_id} not found.")
        fb.status = status
        fb.reviewed_by_id = actor.id if actor else None
        self.feedback_repo.commit()
        return fb

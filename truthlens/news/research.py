"""Phase 27 News Research Management: events, evidence citations, and source lineage."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    ArticleEvidence,
    ArticleVersion,
    NewsArticle,
    NewsEvent,
    NewsEventArticle,
    User,
)
from truthlens.database.repository import BaseRepository, PageResult
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import ConflictError, NotFoundError, ValidationError
from truthlens.security.sanitizer import sanitize_plain_text
from truthlens.security.url_guard import assert_ssrf_safe
from truthlens.sources.service import SourceRegistryService

EVENT_ROLES = {"origin", "corroborating", "syndication", "disputed"}
EVIDENCE_TYPES = {
    "primary_document",
    "official_dataset",
    "archive_snapshot",
    "publisher_correction",
}
EVIDENCE_STANCES = {"supporting", "contradicting", "contextual"}


class NewsResearchService:
    """Manages news event grouping, primary-source evidence, and source lineage."""

    def __init__(self, session: Session | None = None) -> None:
        self.event_repo = BaseRepository(NewsEvent, session=session)
        self.link_repo = BaseRepository(NewsEventArticle, session=session)
        self.evidence_repo = BaseRepository(ArticleEvidence, session=session)
        self.sources = SourceRegistryService(session=session)
        self.audit = AuditService(session=session)

    # --- News Events ---
    def create_event(
        self,
        *,
        title: str,
        summary: str = "",
        event_date: datetime | None = None,
        actor: User | None = None,
    ) -> NewsEvent:
        clean_title = sanitize_plain_text(title, max_length=200)
        if len(clean_title) < 4:
            raise ValidationError("Event title must be at least 4 characters.")

        slug = re.sub(r"[^a-z0-9]+", "-", clean_title.lower()).strip("-")
        exists = self.event_repo.session.scalar(
            select(NewsEvent).where(NewsEvent.slug == slug)
        )
        if exists is not None:
            raise ConflictError(f"NewsEvent '{clean_title}' already exists.")

        event = NewsEvent(
            title=clean_title,
            slug=slug,
            summary=sanitize_plain_text(summary, max_length=2000),
            event_date=event_date,
            created_by_id=actor.id if actor else None,
        )
        self.event_repo.add(event)
        self.audit.log(
            action="research.event_created",
            resource_type="news_event",
            resource_id=event.id,
            actor=actor,
            details={"title": clean_title},
        )
        return event

    def list_events(self, *, page: int = 1, per_page: int = 20) -> PageResult[NewsEvent]:
        stmt = select(NewsEvent).order_by(NewsEvent.created_at.desc(), NewsEvent.id.desc())
        return self.event_repo.paginate(stmt, page=page, per_page=per_page)

    def link_article_to_event(
        self,
        *,
        event_id: int,
        article_id: int,
        role_in_event: str = "corroborating",
        actor: User | None = None,
    ) -> NewsEventArticle:
        if role_in_event not in EVENT_ROLES:
            raise ValidationError(f"role_in_event must be one of {sorted(EVENT_ROLES)}")
        session = self.link_repo.session
        if session.get(NewsEvent, event_id) is None:
            raise NotFoundError(f"NewsEvent #{event_id} not found.")
        if session.get(NewsArticle, article_id) is None:
            raise NotFoundError(f"NewsArticle #{article_id} not found.")

        existing = session.scalar(
            select(NewsEventArticle).where(
                NewsEventArticle.event_id == event_id,
                NewsEventArticle.article_id == article_id,
            )
        )
        if existing is not None:
            raise ConflictError("Article is already linked to this news event.")

        link = NewsEventArticle(
            event_id=event_id, article_id=article_id, role_in_event=role_in_event
        )
        self.link_repo.add(link)
        self.audit.log(
            action="research.event_article_linked",
            resource_type="news_event",
            resource_id=event_id,
            actor=actor,
            details={"article_id": article_id, "role": role_in_event},
        )
        return link

    def get_event_dossier(self, event_id: int) -> dict[str, Any]:
        event = self.event_repo.get(event_id)
        if event is None:
            raise NotFoundError(f"NewsEvent #{event_id} not found.")

        session = self.event_repo.session
        links = list(
            session.scalars(
                select(NewsEventArticle).where(NewsEventArticle.event_id == event.id)
            ).all()
        )
        articles_info: list[dict[str, Any]] = []
        domains: set[str] = set()
        scores: list[float] = []

        for link in links:
            art = session.get(NewsArticle, link.article_id)
            if art is None:
                continue
            if art.source_domain:
                domains.add(art.source_domain)
            latest = art.verification_results[-1] if art.verification_results else None
            if latest:
                scores.append(latest.suspicion_score)
            articles_info.append(
                {
                    "article_id": art.id,
                    "title": art.title,
                    "domain": art.source_domain,
                    "role_in_event": link.role_in_event,
                    "suspicion_score": latest.suspicion_score if latest else None,
                    "assessment": latest.assessment if latest else None,
                }
            )

        return {
            "event_id": event.id,
            "title": event.title,
            "status": event.status,
            "article_count": len(articles_info),
            "distinct_domains": sorted(domains),
            "avg_suspicion_score": round(sum(scores) / len(scores), 2) if scores else None,
            "articles": articles_info,
        }

    # --- Evidence & References ---
    def add_evidence(
        self,
        *,
        article_id: int,
        citation_title: str,
        reference_url: str | None = None,
        evidence_type: str = "primary_document",
        stance: str = "supporting",
        notes: str = "",
        actor: User | None = None,
    ) -> ArticleEvidence:
        session = self.evidence_repo.session
        if session.get(NewsArticle, article_id) is None:
            raise NotFoundError(f"NewsArticle #{article_id} not found.")
        if evidence_type not in EVIDENCE_TYPES:
            raise ValidationError(f"evidence_type must be one of {sorted(EVIDENCE_TYPES)}")
        if stance not in EVIDENCE_STANCES:
            raise ValidationError(f"stance must be one of {sorted(EVIDENCE_STANCES)}")

        clean_title = sanitize_plain_text(citation_title, max_length=240)
        if len(clean_title) < 3:
            raise ValidationError("Citation title must be at least 3 characters.")

        normalized_url: str | None = None
        domain: str | None = None
        if reference_url and reference_url.strip():
            validated = assert_ssrf_safe(reference_url.strip(), resolve_dns=False)
            normalized_url = validated.normalized_url
            domain = validated.domain

        ev = ArticleEvidence(
            article_id=article_id,
            reference_url=normalized_url,
            source_domain=domain,
            citation_title=clean_title,
            evidence_type=evidence_type,
            stance=stance,
            notes=sanitize_plain_text(notes, max_length=2000),
            added_by_id=actor.id if actor else None,
        )
        self.evidence_repo.add(ev)
        self.audit.log(
            action="research.evidence_added",
            resource_type="article_evidence",
            resource_id=ev.id,
            actor=actor,
            details={"article_id": article_id, "stance": stance, "domain": domain},
        )
        return ev

    def verify_evidence(
        self, *, evidence_id: int, status: str, actor: User | None = None
    ) -> ArticleEvidence:
        if status not in {"pending", "verified", "disputed"}:
            raise ValidationError("status must be pending, verified, or disputed.")
        ev = self.evidence_repo.get(evidence_id)
        if ev is None:
            raise NotFoundError(f"ArticleEvidence #{evidence_id} not found.")
        ev.verification_status = status
        self.evidence_repo.commit()
        return ev

    def list_evidence(self, article_id: int) -> list[ArticleEvidence]:
        stmt = (
            select(ArticleEvidence)
            .where(ArticleEvidence.article_id == article_id)
            .order_by(ArticleEvidence.id.desc())
        )
        return list(self.evidence_repo.session.scalars(stmt).all())

    # --- Source Lineage ---
    def get_article_source_lineage(self, article_id: int) -> dict[str, Any]:
        session = self.evidence_repo.session
        art = session.get(NewsArticle, article_id)
        if art is None:
            raise NotFoundError(f"NewsArticle #{article_id} not found.")

        trusted = self.sources.find_trusted_match(art.source_domain)
        blocked = self.sources.find_blocked_match(art.source_domain)
        publisher = self.sources.find_source_by_domain(art.source_domain)
        revisions = list(
            session.scalars(
                select(ArticleVersion).where(ArticleVersion.article_id == art.id)
            ).all()
        )
        evidence = self.list_evidence(art.id)

        canonical_mismatch = bool(
            art.source_url and art.canonical_url and art.source_url != art.canonical_url
        )
        return {
            "article_id": art.id,
            "source_url": art.source_url,
            "canonical_url": art.canonical_url,
            "canonical_mismatch": canonical_mismatch,
            "source_domain": art.source_domain,
            "is_trusted": trusted is not None,
            "is_blocked": blocked is not None,
            "cataloged_publisher": publisher.name if publisher else None,
            "revision_count": len(revisions),
            "evidence_count": len(evidence),
            "verified_supporting_evidence": sum(
                1
                for e in evidence
                if e.verification_status == "verified" and e.stance == "supporting"
            ),
        }

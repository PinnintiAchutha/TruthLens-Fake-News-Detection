"""Phase 21 News Intelligence: article versions, clusters, headline & timeline analysis."""

from __future__ import annotations

import difflib
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from truthlens.database.models import ArticleVersion, DuplicateRecord, NewsArticle, User
from truthlens.database.repository import BaseRepository
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import NotFoundError, ValidationError
from truthlens.news.service import normalize_for_hashing
from truthlens.security.hashing import sha256_hexdigest
from truthlens.security.sanitizer import sanitize_plain_text
from truthlens.verification.historical import HistoricalComparisonService
from truthlens.verification.similarity import content_tokens, headline_body_overlap

_NUMBER_TOKEN_RE = re.compile(r"\b\d+(?:[.,]\d+)?%?")
_NEGATION_WORDS = frozenset({"not", "never", "no", "false", "denied", "denies", "debunked", "hoax"})


@dataclass(frozen=True, slots=True)
class HeadlineAnalysisReport:
    """Deep deterministic headline-vs-body consistency breakdown."""

    overlap_ratio: float
    matched_terms: list[str]
    missing_terms: list[str]
    headline_numbers: list[str]
    unverified_headline_numbers: list[str]
    negation_mismatch: bool
    headline_caps_ratio: float
    consistency_assessment: str


class NewsIntelligenceService:
    """Handles article versioning, duplicate clustering, headline & timeline analytics."""

    def __init__(self, session: Session | None = None) -> None:
        self.article_repo = BaseRepository(NewsArticle, session=session)
        self.version_repo = BaseRepository(ArticleVersion, session=session)
        self.audit = AuditService(session=session)

    # --- Article Version Tracking ---
    def ensure_baseline_version(
        self, article: NewsArticle, *, actor: User | None = None
    ) -> ArticleVersion:
        session = self.version_repo.session
        existing = session.scalar(
            select(ArticleVersion).where(
                ArticleVersion.article_id == article.id,
                ArticleVersion.version_number == 1,
            )
        )
        if existing is not None:
            return existing
        ver = ArticleVersion(
            article_id=article.id,
            version_number=1,
            title=article.title,
            content=article.content,
            content_hash=article.content_hash,
            title_hash=article.title_hash,
            word_count=article.word_count,
            change_summary="Initial submission",
            edited_by_id=article.submitted_by_id or (actor.id if actor else None),
        )
        return self.version_repo.add(ver)

    def create_article_revision(
        self,
        *,
        article_id: int,
        new_title: str,
        new_content: str,
        change_summary: str = "Content revision",
        actor: User | None = None,
    ) -> ArticleVersion:
        article = self.article_repo.get(article_id)
        if article is None:
            raise NotFoundError(f"NewsArticle #{article_id} not found.")

        clean_title = sanitize_plain_text(new_title, max_length=400)
        clean_content = sanitize_plain_text(new_content)
        if len(clean_title) < 5 or len(clean_content) < 20:
            raise ValidationError("Revised title (>=5 chars) and content (>=20 chars) required.")

        self.ensure_baseline_version(article, actor=actor)
        session = self.version_repo.session
        max_ver = session.scalar(
            select(func.max(ArticleVersion.version_number)).where(
                ArticleVersion.article_id == article.id
            )
        )
        next_ver = int(max_ver or 1) + 1

        article.title = clean_title
        article.content = clean_content
        article.content_hash = sha256_hexdigest(normalize_for_hashing(clean_content))
        article.title_hash = sha256_hexdigest(normalize_for_hashing(clean_title))
        article.word_count = len(clean_content.split())

        ver = ArticleVersion(
            article_id=article.id,
            version_number=next_ver,
            title=clean_title,
            content=clean_content,
            content_hash=article.content_hash,
            title_hash=article.title_hash,
            word_count=article.word_count,
            change_summary=sanitize_plain_text(change_summary, max_length=255) or "Revision",
            edited_by_id=actor.id if actor else None,
        )
        session.add(ver)
        session.commit()
        self.audit.log(
            action="news.version_created",
            resource_type="news_article",
            resource_id=article.id,
            actor=actor,
            details={"version": next_ver, "summary": ver.change_summary},
        )
        return ver

    def list_versions(self, article_id: int) -> list[ArticleVersion]:
        stmt = (
            select(ArticleVersion)
            .where(ArticleVersion.article_id == article_id)
            .order_by(ArticleVersion.version_number.desc())
        )
        return list(self.version_repo.session.scalars(stmt).all())

    def compare_versions(self, *, article_id: int, v1: int, v2: int) -> dict[str, Any]:
        ver1 = self.version_repo.session.scalar(
            select(ArticleVersion).where(
                ArticleVersion.article_id == article_id, ArticleVersion.version_number == v1
            )
        )
        ver2 = self.version_repo.session.scalar(
            select(ArticleVersion).where(
                ArticleVersion.article_id == article_id, ArticleVersion.version_number == v2
            )
        )
        if ver1 is None or ver2 is None:
            raise NotFoundError("Requested article versions not found.")
        ratio = round(
            difflib.SequenceMatcher(None, ver1.content, ver2.content).ratio(), 4
        )
        return {
            "article_id": article_id,
            "v1": v1,
            "v2": v2,
            "title_changed": ver1.title != ver2.title,
            "content_similarity_ratio": ratio,
            "word_count_delta": ver2.word_count - ver1.word_count,
        }

    # --- Duplicate Article Clusters ---
    def build_duplicate_clusters(self) -> list[dict[str, Any]]:
        """Group connected duplicate/near-duplicate articles into clusters via BFS."""
        session = self.article_repo.session
        edges = list(session.scalars(select(DuplicateRecord)).all())
        if not edges:
            return []

        adj: dict[int, set[int]] = defaultdict(set)
        edge_sims: list[tuple[int, int, float]] = []
        for e in edges:
            adj[e.article_id].add(e.matched_article_id)
            adj[e.matched_article_id].add(e.article_id)
            edge_sims.append((e.article_id, e.matched_article_id, e.similarity_score))

        visited: set[int] = set()
        clusters: list[dict[str, Any]] = []
        cluster_idx = 1

        for node in sorted(adj):
            if node in visited:
                continue
            comp: list[int] = []
            q: deque[int] = deque([node])
            visited.add(node)
            while q:
                cur = q.popleft()
                comp.append(cur)
                for nxt in sorted(adj[cur]):
                    if nxt not in visited:
                        visited.add(nxt)
                        q.append(nxt)

            comp_set = set(comp)
            articles = list(
                session.scalars(
                    select(NewsArticle)
                    .where(NewsArticle.id.in_(comp))
                    .order_by(NewsArticle.created_at.asc(), NewsArticle.id.asc())
                ).all()
            )
            domains = sorted({a.source_domain for a in articles if a.source_domain})
            sims = [
                sim
                for a_id, b_id, sim in edge_sims
                if a_id in comp_set and b_id in comp_set
            ]
            clusters.append(
                {
                    "cluster_id": cluster_idx,
                    "size": len(articles),
                    "article_ids": [a.id for a in articles],
                    "lead_title": articles[0].title if articles else "",
                    "distinct_domains": domains,
                    "avg_similarity": round(sum(sims) / len(sims), 4) if sims else 1.0,
                }
            )
            cluster_idx += 1

        clusters.sort(key=lambda c: c["size"], reverse=True)
        return clusters

    # --- Deep Headline Consistency Analysis ---
    @staticmethod
    def analyze_headline_consistency(title: str, content: str) -> HeadlineAnalysisReport:
        overlap = headline_body_overlap(title, content)
        title_terms = content_tokens(title)
        body_terms_set = set(content_tokens(content))

        matched = sorted({t for t in title_terms if t in body_terms_set})
        missing = sorted({t for t in title_terms if t not in body_terms_set})

        head_nums = _NUMBER_TOKEN_RE.findall(title or "")
        body_nums = set(_NUMBER_TOKEN_RE.findall(content or ""))
        unverified_nums = [n for n in head_nums if n not in body_nums]

        title_neg = any(t in _NEGATION_WORDS for t in title.lower().split())
        body_neg = any(t in _NEGATION_WORDS for t in content.lower().split()[:60])
        negation_mismatch = (not title_neg) and body_neg and float(overlap["overlap_ratio"]) >= 0.3

        alpha_tokens = [tok for tok in title.split() if any(ch.isalpha() for ch in tok)]
        caps_tokens = [tok for tok in alpha_tokens if len(tok) >= 3 and tok.isupper()]
        caps_ratio = round(len(caps_tokens) / max(1, len(alpha_tokens)), 4)

        ratio = float(overlap["overlap_ratio"])
        if ratio < 0.25 or len(unverified_nums) > 0:
            assessment = "inconsistent_or_unsubstantiated"
        elif negation_mismatch:
            assessment = "negation_polarity_warning"
        else:
            assessment = "consistent"

        return HeadlineAnalysisReport(
            overlap_ratio=ratio,
            matched_terms=matched,
            missing_terms=missing,
            headline_numbers=head_nums,
            unverified_headline_numbers=unverified_nums,
            negation_mismatch=negation_mismatch,
            headline_caps_ratio=caps_ratio,
            consistency_assessment=assessment,
        )

    # --- Publication Timeline Analysis ---
    def analyze_publication_timeline(self, article_id: int) -> dict[str, Any]:
        """Reconstruct chronological propagation timeline across related historical articles."""
        article = self.article_repo.get(article_id)
        if article is None:
            raise NotFoundError(f"NewsArticle #{article_id} not found.")

        comp = HistoricalComparisonService(self.article_repo.session).compare_article(
            article, min_similarity=0.40
        )
        events: list[dict[str, Any]] = []

        def _ts(art: NewsArticle) -> str:
            dt = art.published_at or art.created_at
            return dt.isoformat() if dt else ""

        events.append(
            {
                "article_id": article.id,
                "title": article.title,
                "domain": article.source_domain or "direct_text",
                "timestamp": _ts(article),
                "is_target": True,
                "similarity": 1.0,
            }
        )
        for m in comp.matches:
            matched_art = self.article_repo.get(m.article_id)
            if matched_art is None:
                continue
            events.append(
                {
                    "article_id": matched_art.id,
                    "title": matched_art.title,
                    "domain": matched_art.source_domain or "direct_text",
                    "timestamp": _ts(matched_art),
                    "is_target": False,
                    "similarity": max(m.body_jaccard_3gram, m.body_containment),
                }
            )

        events.sort(key=lambda e: e["timestamp"])
        origin = events[0] if events else None
        return {
            "article_id": article.id,
            "timeline_count": len(events),
            "earliest_origin": origin,
            "syndication_cluster_detected": comp.syndication_cluster_detected,
            "events": events,
        }

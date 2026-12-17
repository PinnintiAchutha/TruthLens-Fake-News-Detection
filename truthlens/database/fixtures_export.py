"""Deterministic anonymized dataset fixture exporter for QA and staging."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    BlockedDomain,
    NewsArticle,
    NewsSource,
    TrustedDomain,
    VerificationResult,
)


def anonymize_identifier(raw: str | None) -> str | None:
    if not raw:
        return None
    digest = hashlib.sha256(raw.strip().encode("utf-8")).hexdigest()[:12]
    return f"anon_{digest}"


class FixtureSnapshotExporter:
    """Exports deterministic, PII-free database fixtures for reproducible QA."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def export_payload(self, *, max_articles: int = 100) -> dict[str, Any]:
        trusted = [
            {
                "domain": t.domain,
                "organization_name": t.organization_name,
                "trust_weight": t.trust_weight,
                "category": t.category,
            }
            for t in self.session.scalars(
                select(TrustedDomain).order_by(TrustedDomain.domain)
            ).all()
        ]
        blocked = [
            {
                "domain": b.domain,
                "reason": b.reason,
                "severity": b.severity,
                "penalty_weight": b.penalty_weight,
            }
            for b in self.session.scalars(
                select(BlockedDomain).order_by(BlockedDomain.domain)
            ).all()
        ]
        sources = [
            {
                "name": s.name,
                "domain": s.domain,
                "editorial_tier": s.editorial_tier,
                "reliability_score": s.reliability_score,
            }
            for s in self.session.scalars(select(NewsSource).order_by(NewsSource.domain)).all()
        ]

        articles_out: list[dict[str, Any]] = []
        articles = list(
            self.session.scalars(
                select(NewsArticle).order_by(NewsArticle.id.asc()).limit(max_articles)
            ).all()
        )
        for art in articles:
            latest = self.session.scalar(
                select(VerificationResult)
                .where(VerificationResult.article_id == art.id)
                .order_by(VerificationResult.id.desc())
            )
            articles_out.append(
                {
                    "id": art.id,
                    "title": art.title,
                    "source_domain": art.source_domain,
                    "author_token": anonymize_identifier(art.author),
                    "word_count": art.word_count,
                    "latest_score": latest.suspicion_score if latest else None,
                    "latest_assessment": latest.assessment if latest else None,
                }
            )

        return {
            "schema_version": "1.0",
            "exported_at": datetime.now(UTC).isoformat(),
            "trusted_domains": trusted,
            "blocked_domains": blocked,
            "news_sources": sources,
            "articles": articles_out,
        }

    def write_snapshot(self, output_path: Path, *, max_articles: int = 100) -> Path:
        payload = self.export_payload(max_articles=max_articles)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return output_path

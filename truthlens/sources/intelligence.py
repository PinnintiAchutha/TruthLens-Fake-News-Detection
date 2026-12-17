"""Phase 15 Source Intelligence: reputation timeline, change history, and metadata checks."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from bs4 import BeautifulSoup
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    DomainReputationEvent,
    NewsArticle,
    NewsSource,
    SourceChangeHistory,
    User,
    VerificationResult,
)
from truthlens.database.repository import BaseRepository, PageResult
from truthlens.monitoring.exceptions import ValidationError
from truthlens.security.url_guard import SUSPICIOUS_URL_TLDS, extract_registered_domain
from truthlens.sources.service import SourceRegistryService


@dataclass(frozen=True, slots=True)
class SourceMetadataReport:
    """Deterministic publisher metadata validation result."""

    domain: str
    completeness_score: float
    checks: dict[str, bool]
    warnings: list[str]


class SourceIntelligenceService:
    """Tracks domain reputation history, source edits, and metadata completeness."""

    def __init__(self, session: Session | None = None) -> None:
        self.change_repo = BaseRepository(SourceChangeHistory, session=session)
        self.rep_repo = BaseRepository(DomainReputationEvent, session=session)
        self.registry = SourceRegistryService(session=session)

    def record_source_change(
        self,
        *,
        entity_type: str,
        entity_id: int | None,
        domain: str,
        field_changed: str,
        old_value: Any,
        new_value: Any,
        reason: str = "",
        actor: User | None = None,
        commit: bool = True,
    ) -> SourceChangeHistory:
        entry = SourceChangeHistory(
            entity_type=entity_type[:40],
            entity_id=entity_id,
            domain=extract_registered_domain(domain),
            field_changed=field_changed[:80],
            old_value=str(old_value),
            new_value=str(new_value),
            reason=reason[:255],
            changed_by_id=actor.id if actor else None,
        )
        return self.change_repo.add(entry, commit=commit)

    def list_source_changes(
        self, *, domain: str | None = None, page: int = 1, per_page: int = 25
    ) -> PageResult[SourceChangeHistory]:
        stmt = select(SourceChangeHistory).order_by(
            SourceChangeHistory.created_at.desc(), SourceChangeHistory.id.desc()
        )
        if domain:
            stmt = stmt.where(
                SourceChangeHistory.domain == extract_registered_domain(domain)
            )
        return self.change_repo.paginate(stmt, page=page, per_page=per_page)

    def adjust_domain_reputation(
        self,
        *,
        domain: str,
        delta: float,
        event_type: str,
        details: dict[str, Any] | None = None,
        actor: User | None = None,
    ) -> DomainReputationEvent:
        clean_domain = extract_registered_domain(domain)
        if "." not in clean_domain:
            raise ValidationError("Provide a valid domain name.")

        session = self.rep_repo.session
        source = session.scalar(select(NewsSource).where(NewsSource.domain == clean_domain))
        if source is None:
            source = NewsSource(
                name=clean_domain,
                domain=clean_domain,
                editorial_tier="unverified",
                reliability_score=50.0,
            )
            session.add(source)
            session.flush()

        prev_score = float(source.reliability_score)
        new_score = round(max(0.0, min(100.0, prev_score + delta)), 2)
        source.reliability_score = new_score

        event = DomainReputationEvent(
            domain=clean_domain,
            previous_score=prev_score,
            new_score=new_score,
            delta=round(new_score - prev_score, 2),
            event_type=event_type[:64],
            details_json=json.dumps(details or {}, default=str, ensure_ascii=False),
            actor_id=actor.id if actor else None,
        )
        self.rep_repo.add(event, commit=False)
        self.record_source_change(
            entity_type="news_source",
            entity_id=source.id,
            domain=clean_domain,
            field_changed="reliability_score",
            old_value=prev_score,
            new_value=new_score,
            reason=f"Reputation event: {event_type}",
            actor=actor,
            commit=False,
        )
        session.commit()
        return event

    def get_domain_profile(self, domain: str) -> dict[str, Any]:
        """Return consolidated reputation, registry status, article stats, and history."""
        clean_domain = extract_registered_domain(domain)
        session = self.rep_repo.session
        trusted = self.registry.find_trusted_match(clean_domain)
        blocked = self.registry.find_blocked_match(clean_domain)
        source = self.registry.find_source_by_domain(clean_domain)

        article_stats = session.execute(
            select(
                func.count(VerificationResult.id),
                func.avg(VerificationResult.suspicion_score),
            )
            .join(NewsArticle, VerificationResult.article_id == NewsArticle.id)
            .where(NewsArticle.source_domain == clean_domain)
        ).one()

        events = list(
            session.scalars(
                select(DomainReputationEvent)
                .where(DomainReputationEvent.domain == clean_domain)
                .order_by(DomainReputationEvent.id.desc())
                .limit(20)
            ).all()
        )
        changes = self.list_source_changes(domain=clean_domain, page=1, per_page=20).items

        return {
            "domain": clean_domain,
            "is_trusted": trusted is not None,
            "is_blocked": blocked is not None,
            "trusted_org": trusted.organization_name if trusted else None,
            "blocked_reason": blocked.reason if blocked else None,
            "reliability_score": source.reliability_score if source else None,
            "editorial_tier": source.editorial_tier if source else None,
            "verified_article_count": int(article_stats[0] or 0),
            "avg_suspicion_score": (
                round(float(article_stats[1]), 2) if article_stats[1] is not None else None
            ),
            "reputation_events": [
                {
                    "id": e.id,
                    "event_type": e.event_type,
                    "previous_score": e.previous_score,
                    "new_score": e.new_score,
                    "delta": e.delta,
                    "created_at": e.created_at.isoformat() if e.created_at else None,
                }
                for e in events
            ],
            "change_history": [
                {
                    "field": c.field_changed,
                    "old_value": c.old_value,
                    "new_value": c.new_value,
                    "reason": c.reason,
                    "created_at": c.created_at.isoformat() if c.created_at else None,
                }
                for c in changes
            ],
        }

    def validate_source_metadata(
        self,
        *,
        domain: str,
        html_text: str | None = None,
        uses_https: bool = True,
    ) -> SourceMetadataReport:
        """Validate structural and editorial metadata indicators for a publisher domain."""
        clean_domain = extract_registered_domain(domain)
        source = self.registry.find_source_by_domain(clean_domain)
        warnings: list[str] = []

        is_punycode = "xn--" in clean_domain
        has_suspicious_tld = any(clean_domain.endswith(tld) for tld in SUSPICIOUS_URL_TLDS)
        shallow_subdomain = clean_domain.count(".") <= 2

        if is_punycode:
            warnings.append("Punycode (IDN) domain detected; inspect for homograph spoofing.")
        if has_suspicious_tld:
            warnings.append("Domain uses a high-risk top-level domain.")
        if not uses_https:
            warnings.append("Publisher URL does not enforce HTTPS.")
        if not shallow_subdomain:
            warnings.append("Deeply nested subdomain structure.")

        has_editorial_policy = bool(source and source.has_editorial_policy)
        has_contact_info = bool(source and source.has_contact_info)
        has_og_metadata = False
        has_canonical = False

        if html_text:
            soup = BeautifulSoup(html_text, "lxml")
            has_og_metadata = bool(soup.find("meta", attrs={"property": "og:site_name"}))
            has_canonical = bool(soup.find("link", attrs={"rel": "canonical"}))
            links_text = " ".join(
                (a.get_text(" ", strip=True) + " " + str(a.get("href", ""))).lower()
                for a in soup.find_all("a")
            )
            if "editorial" in links_text or "ethics" in links_text or "corrections" in links_text:
                has_editorial_policy = True
            if "contact" in links_text or "about" in links_text:
                has_contact_info = True

        checks = {
            "https_enabled": uses_https,
            "non_punycode_domain": not is_punycode,
            "standard_tld": not has_suspicious_tld,
            "shallow_subdomain": shallow_subdomain,
            "editorial_policy_present": has_editorial_policy,
            "contact_info_present": has_contact_info,
            "og_metadata_present": has_og_metadata,
            "canonical_link_present": has_canonical,
        }
        passed = sum(1 for v in checks.values() if v)
        completeness = round((passed / len(checks)) * 100.0, 2)
        return SourceMetadataReport(
            domain=clean_domain,
            completeness_score=completeness,
            checks=checks,
            warnings=warnings,
        )

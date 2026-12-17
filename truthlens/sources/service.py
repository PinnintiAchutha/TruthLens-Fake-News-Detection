"""Source, domain reputation, category, and suspicious keyword management service."""

from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.cache import registry_cache
from truthlens.database.models import (
    BlockedDomain,
    NewsCategory,
    NewsSource,
    SourceChangeHistory,
    SuspiciousKeyword,
    TrustedDomain,
    User,
)
from truthlens.database.repository import BaseRepository, PageResult
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import ConflictError, NotFoundError, ValidationError
from truthlens.security.sanitizer import sanitize_plain_text
from truthlens.security.url_guard import extract_registered_domain


def _domain_candidates(domain: str) -> list[str]:
    """Return domain and parent suffix candidates (e.g. sub.bbc.com -> [sub.bbc.com, bbc.com])."""
    clean = extract_registered_domain(domain)
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return [clean] if clean else []
    candidates = []
    for idx in range(len(parts) - 1):
        candidates.append(".".join(parts[idx:]))
    return candidates


class SourceRegistryService:
    """Manages trusted/blocked domains, publisher records, categories, and keywords."""

    def __init__(self, session: Session | None = None) -> None:
        self.trusted_repo = BaseRepository(TrustedDomain, session=session)
        self.blocked_repo = BaseRepository(BlockedDomain, session=session)
        self.source_repo = BaseRepository(NewsSource, session=session)
        self.keyword_repo = BaseRepository(SuspiciousKeyword, session=session)
        self.category_repo = BaseRepository(NewsCategory, session=session)
        self.audit = AuditService(session=session)

    def _cache_prefix(self) -> str:
        try:
            bind_id = id(self.trusted_repo.session.get_bind())
        except Exception:  # noqa: BLE001
            bind_id = 0
        return f"src:{bind_id}:"

    def _invalidate_registry_cache(self) -> None:
        registry_cache.invalidate_prefix(self._cache_prefix())

    # --- Trusted Domains ---
    def list_trusted_domains(
        self, *, search: str | None = None, page: int = 1, per_page: int = 20
    ) -> PageResult[TrustedDomain]:
        stmt = select(TrustedDomain).order_by(TrustedDomain.domain.asc())
        if search:
            pat = f"%{search.strip()}%"
            stmt = stmt.where(
                (TrustedDomain.domain.ilike(pat)) | (TrustedDomain.organization_name.ilike(pat))
            )
        return self.trusted_repo.paginate(stmt, page=page, per_page=per_page)

    def add_trusted_domain(
        self,
        *,
        domain: str,
        organization_name: str,
        trust_weight: float = 25.0,
        category: str = "Mainstream News",
        actor: User | None = None,
    ) -> TrustedDomain:
        clean_domain = extract_registered_domain(domain)
        if "." not in clean_domain:
            raise ValidationError("Provide a valid domain name such as reuters.com.")
        if not (1.0 <= trust_weight <= 50.0):
            raise ValidationError("Trust weight must be between 1.0 and 50.0.")

        existing = self.trusted_repo.session.scalar(
            select(TrustedDomain).where(TrustedDomain.domain == clean_domain)
        )
        if existing is not None:
            raise ConflictError(f"Domain '{clean_domain}' is already in the trusted registry.")

        org_clean = sanitize_plain_text(organization_name, max_length=160) or clean_domain
        entry = TrustedDomain(
            domain=clean_domain,
            organization_name=org_clean,
            trust_weight=float(trust_weight),
            category=sanitize_plain_text(category, max_length=80) or "General",
            added_by_id=actor.id if actor else None,
        )
        self.trusted_repo.add(entry)
        self._invalidate_registry_cache()
        self.audit.log(
            action="sources.trusted_added",
            resource_type="trusted_domain",
            resource_id=entry.id,
            actor=actor,
            details={"domain": clean_domain},
        )
        return entry

    def toggle_trusted_domain(self, domain_id: int, *, actor: User | None = None) -> TrustedDomain:
        entry = self.trusted_repo.get(domain_id)
        if entry is None:
            raise NotFoundError(f"TrustedDomain #{domain_id} not found.")
        entry.is_active = not entry.is_active
        self.trusted_repo.commit()
        self._invalidate_registry_cache()
        self.audit.log(
            action="sources.trusted_toggled",
            resource_type="trusted_domain",
            resource_id=entry.id,
            actor=actor,
            details={"is_active": entry.is_active},
        )
        return entry

    def delete_trusted_domain(self, domain_id: int, *, actor: User | None = None) -> None:
        entry = self.trusted_repo.get(domain_id)
        if entry is None:
            raise NotFoundError(f"TrustedDomain #{domain_id} not found.")
        dom = entry.domain
        self.trusted_repo.delete(entry)
        self._invalidate_registry_cache()
        self.audit.log(
            action="sources.trusted_deleted",
            resource_type="trusted_domain",
            resource_id=domain_id,
            actor=actor,
            details={"domain": dom},
        )

    def find_trusted_match(self, domain: str | None) -> TrustedDomain | None:
        if not domain:
            return None
        candidates = _domain_candidates(domain)
        if not candidates:
            return None
        cache_key = f"{self._cache_prefix()}trusted:{candidates[0]}"
        cached_id = registry_cache.get(cache_key)
        if cached_id == -1:
            return None
        if isinstance(cached_id, int):
            hit = self.trusted_repo.get(cached_id)
            if hit is not None and hit.is_active:
                return hit

        rows = list(
            self.trusted_repo.session.scalars(
                select(TrustedDomain).where(
                    TrustedDomain.domain.in_(candidates), TrustedDomain.is_active.is_(True)
                )
            ).all()
        )
        by_domain = {r.domain: r for r in rows}
        for cand in candidates:
            if cand in by_domain:
                registry_cache.set(cache_key, by_domain[cand].id)
                return by_domain[cand]
        registry_cache.set(cache_key, -1)
        return None

    # --- Blocked Domains ---
    def list_blocked_domains(
        self, *, search: str | None = None, page: int = 1, per_page: int = 20
    ) -> PageResult[BlockedDomain]:
        stmt = select(BlockedDomain).order_by(BlockedDomain.domain.asc())
        if search:
            pat = f"%{search.strip()}%"
            stmt = stmt.where(
                (BlockedDomain.domain.ilike(pat)) | (BlockedDomain.reason.ilike(pat))
            )
        return self.blocked_repo.paginate(stmt, page=page, per_page=per_page)

    def add_blocked_domain(
        self,
        *,
        domain: str,
        reason: str,
        severity: str = "high",
        penalty_weight: float = 40.0,
        actor: User | None = None,
    ) -> BlockedDomain:
        clean_domain = extract_registered_domain(domain)
        if "." not in clean_domain:
            raise ValidationError("Provide a valid domain name.")
        if severity not in {"low", "medium", "high", "critical"}:
            raise ValidationError("Severity must be low, medium, high, or critical.")
        if not (5.0 <= penalty_weight <= 60.0):
            raise ValidationError("Penalty weight must be between 5.0 and 60.0.")

        existing = self.blocked_repo.session.scalar(
            select(BlockedDomain).where(BlockedDomain.domain == clean_domain)
        )
        if existing is not None:
            raise ConflictError(f"Domain '{clean_domain}' is already blocked.")

        entry = BlockedDomain(
            domain=clean_domain,
            reason=sanitize_plain_text(reason, max_length=255) or "Flagged domain",
            severity=severity,
            penalty_weight=float(penalty_weight),
            added_by_id=actor.id if actor else None,
        )
        self.blocked_repo.add(entry)
        self._invalidate_registry_cache()
        self.audit.log(
            action="sources.blocked_added",
            resource_type="blocked_domain",
            resource_id=entry.id,
            actor=actor,
            details={"domain": clean_domain, "severity": severity},
        )
        return entry

    def delete_blocked_domain(self, domain_id: int, *, actor: User | None = None) -> None:
        entry = self.blocked_repo.get(domain_id)
        if entry is None:
            raise NotFoundError(f"BlockedDomain #{domain_id} not found.")
        dom = entry.domain
        self.blocked_repo.delete(entry)
        self._invalidate_registry_cache()
        self.audit.log(
            action="sources.blocked_deleted",
            resource_type="blocked_domain",
            resource_id=domain_id,
            actor=actor,
            details={"domain": dom},
        )

    def find_blocked_match(self, domain: str | None) -> BlockedDomain | None:
        if not domain:
            return None
        candidates = _domain_candidates(domain)
        if not candidates:
            return None
        cache_key = f"{self._cache_prefix()}blocked:{candidates[0]}"
        cached_id = registry_cache.get(cache_key)
        if cached_id == -1:
            return None
        if isinstance(cached_id, int):
            hit = self.blocked_repo.get(cached_id)
            if hit is not None and hit.is_active:
                return hit

        rows = list(
            self.blocked_repo.session.scalars(
                select(BlockedDomain).where(
                    BlockedDomain.domain.in_(candidates), BlockedDomain.is_active.is_(True)
                )
            ).all()
        )
        by_domain = {r.domain: r for r in rows}
        for cand in candidates:
            if cand in by_domain:
                registry_cache.set(cache_key, by_domain[cand].id)
                return by_domain[cand]
        registry_cache.set(cache_key, -1)
        return None

    # --- News Sources ---
    def list_sources(
        self, *, search: str | None = None, page: int = 1, per_page: int = 20
    ) -> PageResult[NewsSource]:
        stmt = select(NewsSource).order_by(
            NewsSource.reliability_score.desc(), NewsSource.name.asc()
        )
        if search:
            pat = f"%{search.strip()}%"
            stmt = stmt.where((NewsSource.name.ilike(pat)) | (NewsSource.domain.ilike(pat)))
        return self.source_repo.paginate(stmt, page=page, per_page=per_page)

    def upsert_source(
        self,
        *,
        name: str,
        domain: str,
        country: str = "Global",
        editorial_tier: str = "standard",
        reliability_score: float = 65.0,
        has_editorial_policy: bool = False,
        has_contact_info: bool = False,
        notes: str = "",
        actor: User | None = None,
    ) -> NewsSource:
        clean_domain = extract_registered_domain(domain)
        if "." not in clean_domain:
            raise ValidationError("Valid publisher domain is required.")
        if not (0.0 <= reliability_score <= 100.0):
            raise ValidationError("Reliability score must be between 0 and 100.")

        source = self.source_repo.session.scalar(
            select(NewsSource).where(NewsSource.domain == clean_domain)
        )
        if source is None:
            source = NewsSource(
                name=sanitize_plain_text(name, max_length=140) or clean_domain,
                domain=clean_domain,
                country=sanitize_plain_text(country, max_length=64) or "Global",
                editorial_tier=sanitize_plain_text(editorial_tier, max_length=40) or "standard",
                reliability_score=float(reliability_score),
                has_editorial_policy=has_editorial_policy,
                has_contact_info=has_contact_info,
                notes=sanitize_plain_text(notes, max_length=2000),
            )
            self.source_repo.add(source)
        else:
            old_score = source.reliability_score
            old_tier = source.editorial_tier
            source.name = sanitize_plain_text(name, max_length=140) or source.name
            source.country = sanitize_plain_text(country, max_length=64) or source.country
            source.editorial_tier = (
                sanitize_plain_text(editorial_tier, max_length=40) or source.editorial_tier
            )
            source.reliability_score = float(reliability_score)
            source.has_editorial_policy = has_editorial_policy
            source.has_contact_info = has_contact_info
            source.notes = sanitize_plain_text(notes, max_length=2000)
            if old_score != source.reliability_score:
                self.source_repo.session.add(
                    SourceChangeHistory(
                        entity_type="news_source",
                        entity_id=source.id,
                        domain=clean_domain,
                        field_changed="reliability_score",
                        old_value=str(old_score),
                        new_value=str(source.reliability_score),
                        reason="Publisher upsert",
                        changed_by_id=actor.id if actor else None,
                    )
                )
            if old_tier != source.editorial_tier:
                self.source_repo.session.add(
                    SourceChangeHistory(
                        entity_type="news_source",
                        entity_id=source.id,
                        domain=clean_domain,
                        field_changed="editorial_tier",
                        old_value=str(old_tier),
                        new_value=str(source.editorial_tier),
                        reason="Publisher upsert",
                        changed_by_id=actor.id if actor else None,
                    )
                )
            self.source_repo.commit()

        self.audit.log(
            action="sources.publisher_upserted",
            resource_type="news_source",
            resource_id=source.id,
            actor=actor,
            details={"domain": clean_domain, "reliability_score": reliability_score},
        )
        return source

    def find_source_by_domain(self, domain: str | None) -> NewsSource | None:
        if not domain:
            return None
        candidates = _domain_candidates(domain)
        if not candidates:
            return None
        rows = list(
            self.source_repo.session.scalars(
                select(NewsSource).where(NewsSource.domain.in_(candidates))
            ).all()
        )
        by_domain = {r.domain: r for r in rows}
        for cand in candidates:
            if cand in by_domain:
                return by_domain[cand]
        return None

    # --- Suspicious Keywords ---
    def list_keywords(
        self,
        *,
        search: str | None = None,
        category: str | None = None,
        page: int = 1,
        per_page: int = 25,
    ) -> PageResult[SuspiciousKeyword]:
        stmt = select(SuspiciousKeyword).order_by(
            SuspiciousKeyword.weight.desc(), SuspiciousKeyword.phrase.asc()
        )
        if search:
            stmt = stmt.where(SuspiciousKeyword.phrase.ilike(f"%{search.strip()}%"))
        if category:
            stmt = stmt.where(SuspiciousKeyword.category == category.strip())
        return self.keyword_repo.paginate(stmt, page=page, per_page=per_page)

    def add_keyword(
        self,
        *,
        phrase: str,
        category: str = "clickbait",
        weight: float = 10.0,
        is_regex: bool = False,
        description: str = "",
        actor: User | None = None,
    ) -> SuspiciousKeyword:
        clean_phrase = phrase.strip() if is_regex else sanitize_plain_text(phrase, max_length=160)
        if len(clean_phrase) < 2:
            raise ValidationError("Keyword phrase must be at least 2 characters.")
        if not (1.0 <= weight <= 40.0):
            raise ValidationError("Keyword weight must be between 1.0 and 40.0.")
        if is_regex:
            try:
                re.compile(clean_phrase)
            except re.error as exc:
                raise ValidationError(f"Invalid regular expression: {exc}") from exc

        existing = self.keyword_repo.session.scalar(
            select(SuspiciousKeyword).where(SuspiciousKeyword.phrase == clean_phrase)
        )
        if existing is not None:
            raise ConflictError(f"Keyword '{clean_phrase}' already exists.")

        kw = SuspiciousKeyword(
            phrase=clean_phrase[:160],
            category=sanitize_plain_text(category, max_length=64) or "clickbait",
            weight=float(weight),
            is_regex=is_regex,
            description=sanitize_plain_text(description, max_length=255),
        )
        self.keyword_repo.add(kw)
        self.audit.log(
            action="keywords.added",
            resource_type="suspicious_keyword",
            resource_id=kw.id,
            actor=actor,
            details={"phrase": kw.phrase, "weight": kw.weight},
        )
        return kw

    def toggle_keyword(self, keyword_id: int, *, actor: User | None = None) -> SuspiciousKeyword:
        kw = self.keyword_repo.get(keyword_id)
        if kw is None:
            raise NotFoundError(f"SuspiciousKeyword #{keyword_id} not found.")
        kw.is_active = not kw.is_active
        self.keyword_repo.commit()
        self.audit.log(
            action="keywords.toggled",
            resource_type="suspicious_keyword",
            resource_id=kw.id,
            actor=actor,
            details={"is_active": kw.is_active},
        )
        return kw

    def delete_keyword(self, keyword_id: int, *, actor: User | None = None) -> None:
        kw = self.keyword_repo.get(keyword_id)
        if kw is None:
            raise NotFoundError(f"SuspiciousKeyword #{keyword_id} not found.")
        phrase = kw.phrase
        self.keyword_repo.delete(kw)
        self.audit.log(
            action="keywords.deleted",
            resource_type="suspicious_keyword",
            resource_id=keyword_id,
            actor=actor,
            details={"phrase": phrase},
        )

    # --- Categories ---
    def list_categories(self, *, active_only: bool = True) -> list[NewsCategory]:
        stmt = select(NewsCategory).order_by(NewsCategory.name.asc())
        if active_only:
            stmt = stmt.where(NewsCategory.is_active.is_(True))
        return list(self.category_repo.session.scalars(stmt).all())

    def add_category(
        self, *, name: str, description: str = "", actor: User | None = None
    ) -> NewsCategory:
        clean_name = sanitize_plain_text(name, max_length=80)
        if len(clean_name) < 2:
            raise ValidationError("Category name must be at least 2 characters.")
        slug = re.sub(r"[^a-z0-9]+", "-", clean_name.lower()).strip("-")
        existing = self.category_repo.session.scalar(
            select(NewsCategory).where(
                (NewsCategory.name == clean_name) | (NewsCategory.slug == slug)
            )
        )
        if existing is not None:
            raise ConflictError(f"Category '{clean_name}' already exists.")
        cat = NewsCategory(
            name=clean_name,
            slug=slug,
            description=sanitize_plain_text(description, max_length=255),
        )
        self.category_repo.add(cat)
        self.audit.log(
            action="categories.added",
            resource_type="news_category",
            resource_id=cat.id,
            actor=actor,
            details={"name": clean_name},
        )
        return cat

"""Custom rule pack registry supporting runtime registration and JSON export."""

from __future__ import annotations

import json
from typing import Any

from truthlens.monitoring.exceptions import ConflictError, NotFoundError, ValidationError
from truthlens.verification.rule_packs import BUILTIN_RULE_PACKS, RulePackProfile


class RulePackRegistry:
    """Manages built-in and custom domain-specific RulePackProfile definitions."""

    def __init__(self) -> None:
        self._packs: dict[str, RulePackProfile] = dict(BUILTIN_RULE_PACKS)

    def list_all(self) -> list[RulePackProfile]:
        return list(self._packs.values())

    def get(self, slug: str) -> RulePackProfile:
        key = (slug or "").strip().lower()
        pack = self._packs.get(key)
        if pack is None:
            raise NotFoundError(f"RulePack '{slug}' not found.")
        return pack

    def register(self, profile: RulePackProfile) -> RulePackProfile:
        slug = (profile.slug or "").strip().lower()
        if len(slug) < 3:
            raise ValidationError("Rule pack slug must be at least 3 characters.")
        if slug in self._packs:
            raise ConflictError(f"RulePack '{slug}' already exists.")
        self._packs[slug] = profile
        return profile

    def export_json(self) -> str:
        return json.dumps([p.to_dict() for p in self.list_all()], indent=2)

    def import_profile(self, payload: dict[str, Any]) -> RulePackProfile:
        weights = payload.get("weights") or {}
        profile = RulePackProfile(
            slug=str(payload.get("slug") or "").strip().lower(),
            name=str(payload.get("name") or "").strip() or "Custom Pack",
            description=str(payload.get("description") or "").strip(),
            temporal_weight=float(weights.get("temporal", 1.0)),
            language_weight=float(weights.get("language", 1.0)),
            citation_weight=float(weights.get("citation", 1.0)),
            archive_weight=float(weights.get("archive", 1.0)),
            clickbait_weight=float(weights.get("clickbait", 1.0)),
            domain_health_weight=float(weights.get("domain_health", 1.0)),
            citation_bonus_weight=float(weights.get("citation_bonus", 1.0)),
            stale_days_threshold=int(payload.get("stale_days_threshold", 365)),
        )
        return self.register(profile)

"""Per-organization daily verification and export quota tracker."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from truthlens.monitoring.exceptions import RateLimitExceededError, ValidationError


@dataclass(frozen=True, slots=True)
class QuotaPolicy:
    """Plan-tier daily quota limits for an enterprise tenant organization."""

    plan_tier: str
    daily_verifications: int
    daily_exports: int
    max_batch_rows: int


PLAN_QUOTAS: dict[str, QuotaPolicy] = {
    "starter": QuotaPolicy(
        "starter", daily_verifications=200, daily_exports=20, max_batch_rows=100
    ),
    "pro": QuotaPolicy("pro", daily_verifications=2000, daily_exports=150, max_batch_rows=500),
    "enterprise": QuotaPolicy(
        "enterprise", daily_verifications=25000, daily_exports=2000, max_batch_rows=2000
    ),
}


@dataclass(frozen=True, slots=True)
class QuotaSnapshot:
    """Current consumption and remaining headroom for an organization."""

    organization_id: int
    plan_tier: str
    verifications_used: int
    verifications_limit: int
    exports_used: int
    exports_limit: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "organization_id": self.organization_id,
            "plan_tier": self.plan_tier,
            "verifications_used": self.verifications_used,
            "verifications_limit": self.verifications_limit,
            "verifications_remaining": max(0, self.verifications_limit - self.verifications_used),
            "exports_used": self.exports_used,
            "exports_limit": self.exports_limit,
            "exports_remaining": max(0, self.exports_limit - self.exports_used),
        }


class OrganizationQuotaTracker:
    """Tracks and enforces per-organization verification and export usage quotas."""

    def __init__(self, plans: dict[str, QuotaPolicy] | None = None) -> None:
        self.plans = dict(plans or PLAN_QUOTAS)
        self._usage: dict[tuple[int, str], int] = {}

    def policy_for_tier(self, plan_tier: str) -> QuotaPolicy:
        key = (plan_tier or "enterprise").strip().lower()
        return self.plans.get(key, self.plans["enterprise"])

    def consume_verification(
        self, *, organization_id: int, plan_tier: str, units: int = 1
    ) -> QuotaSnapshot:
        if units < 1:
            raise ValidationError("Quota units must be >= 1.")
        pol = self.policy_for_tier(plan_tier)
        used = self._usage.get((organization_id, "verify"), 0)
        if used + units > pol.daily_verifications:
            raise RateLimitExceededError(
                f"Organization #{organization_id} exceeded daily verification quota "
                f"({pol.daily_verifications})."
            )
        self._usage[(organization_id, "verify")] = used + units
        return self.snapshot(organization_id=organization_id, plan_tier=pol.plan_tier)

    def consume_export(
        self, *, organization_id: int, plan_tier: str, units: int = 1
    ) -> QuotaSnapshot:
        if units < 1:
            raise ValidationError("Quota units must be >= 1.")
        pol = self.policy_for_tier(plan_tier)
        used = self._usage.get((organization_id, "export"), 0)
        if used + units > pol.daily_exports:
            raise RateLimitExceededError(
                f"Organization #{organization_id} exceeded daily export quota "
                f"({pol.daily_exports})."
            )
        self._usage[(organization_id, "export")] = used + units
        return self.snapshot(organization_id=organization_id, plan_tier=pol.plan_tier)

    def snapshot(self, *, organization_id: int, plan_tier: str) -> QuotaSnapshot:
        pol = self.policy_for_tier(plan_tier)
        return QuotaSnapshot(
            organization_id=organization_id,
            plan_tier=pol.plan_tier,
            verifications_used=self._usage.get((organization_id, "verify"), 0),
            verifications_limit=pol.daily_verifications,
            exports_used=self._usage.get((organization_id, "export"), 0),
            exports_limit=pol.daily_exports,
        )

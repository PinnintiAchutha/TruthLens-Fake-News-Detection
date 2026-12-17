"""Unit tests for Phase 79 organization verification and export quota tracker."""

from __future__ import annotations

import pytest

from truthlens.admin.quotas import OrganizationQuotaTracker
from truthlens.monitoring.exceptions import RateLimitExceededError


def test_organization_quota_enforcement_and_snapshot() -> None:
    tracker = OrganizationQuotaTracker()
    snap = tracker.consume_verification(organization_id=1, plan_tier="starter", units=150)
    assert snap.verifications_used == 150
    assert snap.to_dict()["verifications_remaining"] == 50

    with pytest.raises(RateLimitExceededError):
        tracker.consume_verification(organization_id=1, plan_tier="starter", units=60)

    exp = tracker.consume_export(organization_id=1, plan_tier="starter", units=5)
    assert exp.exports_used == 5

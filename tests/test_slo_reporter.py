"""Unit tests for Phase 91 SLO error-budget reporter."""

from __future__ import annotations

from truthlens.monitoring.slo_reporter import SLOObjective, SLOReporter


def test_slo_reporter_burn_rates() -> None:
    rep = SLOReporter()
    obj = SLOObjective(name="verification_api_availability", target_availability=0.99)

    healthy = rep.evaluate(objective=obj, total_requests=1000, failed_requests=2)
    assert healthy.status == "healthy"
    assert healthy.burn_rate == 0.2

    warning = rep.evaluate(objective=obj, total_requests=1000, failed_requests=8)
    assert warning.status == "warning"

    exhausted = rep.evaluate(objective=obj, total_requests=1000, failed_requests=15)
    assert exhausted.status == "exhausted"
    assert exhausted.to_dict()["status"] == "exhausted"

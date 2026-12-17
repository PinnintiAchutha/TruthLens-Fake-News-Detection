"""Unit tests for Phase 81 SLA compliance latency and error monitor."""

from __future__ import annotations

from truthlens.admin.sla_monitor import SLAComplianceMonitor, SLATargets


def test_sla_compliance_monitor() -> None:
    mon = SLAComplianceMonitor(SLATargets(p95_latency_ms=100.0, p99_latency_ms=200.0))
    ok = mon.evaluate([10.0, 20.0, 30.0, 40.0, 50.0], error_count=0)
    assert ok.sla_compliant is True
    assert ok.p50_ms == 30.0

    bad = mon.evaluate([10.0, 20.0, 300.0], error_count=1)
    assert bad.sla_compliant is False
    assert len(bad.breaches) == 3
    assert bad.to_dict()["sla_compliant"] is False

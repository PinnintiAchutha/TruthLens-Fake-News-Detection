"""Verification latency SLA compliance tracker (p50/p95/p99 and error-budget)."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * pct
    low = math.floor(pos)
    high = math.ceil(pos)
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (pos - low)


@dataclass(frozen=True, slots=True)
class SLATargets:
    """Latency and error-rate SLA thresholds for platform verification."""

    p95_latency_ms: float = 250.0
    p99_latency_ms: float = 600.0
    max_error_rate: float = 0.02


@dataclass(slots=True)
class SLAComplianceReport:
    """Computed latency percentiles, error rate, and SLA pass/fail flags."""

    sample_count: int
    error_count: int
    error_rate: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    sla_compliant: bool
    breaches: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_count": self.sample_count,
            "error_count": self.error_count,
            "error_rate": round(self.error_rate, 4),
            "p50_ms": round(self.p50_ms, 2),
            "p95_ms": round(self.p95_ms, 2),
            "p99_ms": round(self.p99_ms, 2),
            "sla_compliant": self.sla_compliant,
            "breaches": list(self.breaches),
        }


class SLAComplianceMonitor:
    """Evaluates verification and HTTP endpoint samples against SLA targets."""

    def __init__(self, targets: SLATargets | None = None) -> None:
        self.targets = targets or SLATargets()

    def evaluate(self, latencies_ms: list[float], *, error_count: int = 0) -> SLAComplianceReport:
        count = len(latencies_ms)
        if count == 0:
            return SLAComplianceReport(
                sample_count=0,
                error_count=error_count,
                error_rate=0.0,
                p50_ms=0.0,
                p95_ms=0.0,
                p99_ms=0.0,
                sla_compliant=error_count == 0,
                breaches=["Errors recorded with zero latency samples."] if error_count else [],
            )

        p50 = round(percentile(latencies_ms, 0.50), 2)
        p95 = round(percentile(latencies_ms, 0.95), 2)
        p99 = round(percentile(latencies_ms, 0.99), 2)
        err_rate = error_count / count

        breaches: list[str] = []
        if p95 > self.targets.p95_latency_ms:
            breaches.append(f"p95 latency {p95:.1f}ms exceeds {self.targets.p95_latency_ms:.1f}ms.")
        if p99 > self.targets.p99_latency_ms:
            breaches.append(f"p99 latency {p99:.1f}ms exceeds {self.targets.p99_latency_ms:.1f}ms.")
        if err_rate > self.targets.max_error_rate:
            breaches.append(
                f"Error rate {err_rate:.2%} exceeds {self.targets.max_error_rate:.2%}."
            )

        return SLAComplianceReport(
            sample_count=count,
            error_count=error_count,
            error_rate=round(err_rate, 4),
            p50_ms=p50,
            p95_ms=p95,
            p99_ms=p99,
            sla_compliant=len(breaches) == 0,
            breaches=breaches,
        )

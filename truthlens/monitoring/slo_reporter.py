"""Reliability SLO evaluator and error-budget burn-rate reporter."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class SLOObjective:
    """Service-level objective target over a rolling availability window."""

    name: str
    target_availability: float = 0.995  # 99.5%


@dataclass(slots=True)
class SLOReport:
    """Calculated availability, remaining error budget, and burn-rate status."""

    objective_name: str
    total_requests: int
    failed_requests: int
    observed_availability: float
    target_availability: float
    error_budget_total: float
    error_budget_consumed: float
    burn_rate: float
    status: str  # healthy | warning | exhausted
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "objective_name": self.objective_name,
            "total_requests": self.total_requests,
            "failed_requests": self.failed_requests,
            "observed_availability": round(self.observed_availability, 5),
            "target_availability": self.target_availability,
            "error_budget_total": round(self.error_budget_total, 2),
            "error_budget_consumed": round(self.error_budget_consumed, 2),
            "burn_rate": round(self.burn_rate, 3),
            "status": self.status,
            "notes": list(self.notes),
        }


class SLOReporter:
    """Computes availability SLO compliance and error-budget burn rate."""

    def evaluate(
        self,
        *,
        objective: SLOObjective,
        total_requests: int,
        failed_requests: int,
    ) -> SLOReport:
        if total_requests <= 0:
            return SLOReport(
                objective_name=objective.name,
                total_requests=0,
                failed_requests=0,
                observed_availability=1.0,
                target_availability=objective.target_availability,
                error_budget_total=0.0,
                error_budget_consumed=0.0,
                burn_rate=0.0,
                status="healthy",
                notes=["No traffic recorded in evaluation window."],
            )

        observed = max(0.0, (total_requests - failed_requests) / total_requests)
        allowed_error_rate = max(1e-6, 1.0 - objective.target_availability)
        budget_total = total_requests * allowed_error_rate
        burn_rate = failed_requests / max(1e-6, budget_total)

        notes: list[str] = []
        if burn_rate >= 1.0:
            status = "exhausted"
            notes.append("Error budget exhausted; freeze non-critical schema or rule rollouts.")
        elif burn_rate >= 0.70:
            status = "warning"
            notes.append("Error budget consumption exceeded 70% threshold.")
        else:
            status = "healthy"
            notes.append("Service availability is well within SLO error budget.")

        return SLOReport(
            objective_name=objective.name,
            total_requests=total_requests,
            failed_requests=failed_requests,
            observed_availability=round(observed, 5),
            target_availability=objective.target_availability,
            error_budget_total=round(budget_total, 2),
            error_budget_consumed=float(failed_requests),
            burn_rate=round(burn_rate, 3),
            status=status,
            notes=notes,
        )

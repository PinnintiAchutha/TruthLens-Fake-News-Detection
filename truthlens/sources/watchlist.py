"""Automated source watchlist evaluator for volume spikes and suspicion drift."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from truthlens.security.url_guard import extract_registered_domain


@dataclass(frozen=True, slots=True)
class DomainObservation:
    """Aggregated telemetry window for a publisher domain."""

    domain: str
    recent_article_count: int
    baseline_article_count: float
    recent_avg_suspicion: float
    baseline_avg_suspicion: float
    is_blocked: bool = False
    typosquat_similarity: float = 0.0


@dataclass(slots=True)
class WatchlistAlert:
    """Triggered domain monitoring alert with severity and deterministic reasons."""

    domain: str
    severity: str  # critical | high | medium
    risk_index: float
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "severity": self.severity,
            "risk_index": round(self.risk_index, 2),
            "reasons": list(self.reasons),
        }


class SourceWatchlistEvaluator:
    """Evaluates publisher observations to flag emerging high-risk domains."""

    def __init__(
        self,
        *,
        suspicion_jump_threshold: float = 20.0,
        volume_multiplier_threshold: float = 3.0,
    ) -> None:
        self.suspicion_jump_threshold = suspicion_jump_threshold
        self.volume_multiplier_threshold = volume_multiplier_threshold

    def evaluate(self, observations: list[DomainObservation]) -> list[WatchlistAlert]:
        alerts: list[WatchlistAlert] = []
        for obs in observations:
            domain = extract_registered_domain(obs.domain)
            reasons: list[str] = []
            risk = 0.0

            if obs.is_blocked:
                reasons.append("Domain matches blocked-domain registry.")
                risk += 45.0

            jump = obs.recent_avg_suspicion - obs.baseline_avg_suspicion
            if jump >= self.suspicion_jump_threshold and obs.recent_article_count >= 2:
                reasons.append(
                    f"Average suspicion jumped by {jump:+.1f} points "
                    f"(to {obs.recent_avg_suspicion:.1f})."
                )
                risk += min(30.0, jump)

            base_vol = max(1.0, obs.baseline_article_count)
            vol_ratio = obs.recent_article_count / base_vol
            if obs.recent_article_count >= 5 and vol_ratio >= self.volume_multiplier_threshold:
                reasons.append(
                    f"Submission volume surged {vol_ratio:.1f}x above baseline."
                )
                risk += min(20.0, vol_ratio * 3.0)

            if obs.typosquat_similarity >= 0.80:
                reasons.append("High lexical proximity to a protected trusted domain.")
                risk += 25.0

            if not reasons:
                continue

            clamped = round(min(100.0, risk), 2)
            severity = "critical" if clamped >= 60.0 else ("high" if clamped >= 35.0 else "medium")
            alerts.append(
                WatchlistAlert(
                    domain=domain,
                    severity=severity,
                    risk_index=clamped,
                    reasons=reasons,
                )
            )

        alerts.sort(key=lambda a: a.risk_index, reverse=True)
        return alerts

"""Deterministic rule coverage and dead-rule detector across verification history."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import VerificationResult, VerificationRule


@dataclass(slots=True)
class RuleCoverageReport:
    """Identifies configured rules that never execute or never trigger."""

    configured_rules: int
    enabled_rules: int
    results_scanned: int
    never_triggered_rules: list[str] = field(default_factory=list)
    trigger_counts: dict[str, int] = field(default_factory=dict)
    coverage_ratio: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "configured_rules": self.configured_rules,
            "enabled_rules": self.enabled_rules,
            "results_scanned": self.results_scanned,
            "never_triggered_rules": list(self.never_triggered_rules),
            "trigger_counts": dict(self.trigger_counts),
            "coverage_ratio": round(self.coverage_ratio, 3),
        }


class RuleCoverageAuditor:
    """Audits active VerificationRules against VerificationResult breakdowns."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def audit(self, *, sample_limit: int = 500) -> RuleCoverageReport:
        rules = list(self.session.scalars(select(VerificationRule)).all())
        enabled_codes = sorted(r.rule_code for r in rules if r.is_enabled)
        results = list(
            self.session.scalars(
                select(VerificationResult)
                .order_by(VerificationResult.id.desc())
                .limit(sample_limit)
            ).all()
        )

        counts: Counter[str] = Counter()
        for res in results:
            try:
                details = json.loads(res.rule_details_json or "[]")
            except json.JSONDecodeError:
                details = []
            if not isinstance(details, list):
                continue
            for item in details:
                if isinstance(item, dict) and item.get("triggered"):
                    code = str(item.get("rule_code") or "")
                    if code:
                        counts[code] += 1

        never_triggered = [c for c in enabled_codes if counts[c] == 0]
        triggered_enabled = len(enabled_codes) - len(never_triggered)
        cov = (triggered_enabled / len(enabled_codes)) if enabled_codes else 0.0

        return RuleCoverageReport(
            configured_rules=len(rules),
            enabled_rules=len(enabled_codes),
            results_scanned=len(results),
            never_triggered_rules=never_triggered,
            trigger_counts={c: counts[c] for c in enabled_codes},
            coverage_ratio=round(cov, 3),
        )

"""Deterministic rule calibration & feedback correlation telemetry."""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import UserFeedback, VerificationResult


@dataclass(frozen=True, slots=True)
class RuleCalibrationMetric:
    """Trigger frequency, average delta, and dispute correlation for a single rule."""

    rule_code: str
    executions: int
    triggers: int
    trigger_rate: float
    avg_delta_when_triggered: float
    disputed_trigger_count: int
    dispute_rate: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_code": self.rule_code,
            "executions": self.executions,
            "triggers": self.triggers,
            "trigger_rate": round(self.trigger_rate, 3),
            "avg_delta_when_triggered": round(self.avg_delta_when_triggered, 2),
            "disputed_trigger_count": self.disputed_trigger_count,
            "dispute_rate": round(self.dispute_rate, 3),
        }


@dataclass(slots=True)
class CalibrationReport:
    """Platform-wide rule calibration summary."""

    results_analyzed: int
    rules: list[RuleCalibrationMetric] = field(default_factory=list)
    noisy_rule_candidates: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "results_analyzed": self.results_analyzed,
            "noisy_rule_candidates": list(self.noisy_rule_candidates),
            "rules": [r.to_dict() for r in self.rules],
        }


class RuleCalibrationService:
    """Analyzes historical verification breakdowns against user dispute feedback."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def compute_calibration(self, *, limit: int = 500) -> CalibrationReport:
        results = list(
            self.session.scalars(
                select(VerificationResult)
                .order_by(VerificationResult.id.desc())
                .limit(limit)
            ).all()
        )
        if not results:
            return CalibrationReport(results_analyzed=0)

        disputed_article_ids = {
            fb.article_id
            for fb in self.session.scalars(
                select(UserFeedback).where(
                    UserFeedback.feedback_type.in_(["dispute", "false_positive", "inaccurate"])
                )
            ).all()
        }

        exec_counts: dict[str, int] = defaultdict(int)
        trig_counts: dict[str, int] = defaultdict(int)
        delta_sums: dict[str, float] = defaultdict(float)
        dispute_trigs: dict[str, int] = defaultdict(int)

        for res in results:
            try:
                details = json.loads(res.rule_details_json or "[]")
            except json.JSONDecodeError:
                details = []
            if not isinstance(details, list):
                continue
            is_disputed = res.article_id in disputed_article_ids
            for item in details:
                if not isinstance(item, dict):
                    continue
                code = str(item.get("rule_code") or "")
                if not code:
                    continue
                exec_counts[code] += 1
                if item.get("triggered"):
                    trig_counts[code] += 1
                    delta_sums[code] += float(item.get("score_delta") or 0.0)
                    if is_disputed:
                        dispute_trigs[code] += 1

        metrics: list[RuleCalibrationMetric] = []
        noisy: list[str] = []
        for code in sorted(exec_counts.keys()):
            ex = exec_counts[code]
            tr = trig_counts[code]
            trig_rate = tr / ex if ex else 0.0
            avg_d = (delta_sums[code] / tr) if tr else 0.0
            disp = dispute_trigs[code]
            disp_rate = (disp / tr) if tr else 0.0
            if tr >= 3 and disp_rate >= 0.40:
                noisy.append(code)
            metrics.append(
                RuleCalibrationMetric(
                    rule_code=code,
                    executions=ex,
                    triggers=tr,
                    trigger_rate=round(trig_rate, 3),
                    avg_delta_when_triggered=round(avg_d, 2),
                    disputed_trigger_count=disp,
                    dispute_rate=round(disp_rate, 3),
                )
            )

        metrics.sort(key=lambda m: (-m.dispute_rate, -m.triggers, m.rule_code))
        return CalibrationReport(
            results_analyzed=len(results),
            rules=metrics,
            noisy_rule_candidates=noisy,
        )

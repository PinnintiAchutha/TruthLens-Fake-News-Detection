"""Deterministic Z-score and IQR burst anomaly detector for submission telemetry."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class TimeSeriesPoint:
    """Single bucketed count/score telemetry point."""

    label: str
    value: float


@dataclass(frozen=True, slots=True)
class DetectedAnomaly:
    """Flagged outlier point with Z-score and IQR bounds."""

    label: str
    value: float
    z_score: float
    method: str  # z_score | iqr_fence | both

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "value": round(self.value, 2),
            "z_score": round(self.z_score, 3),
            "method": self.method,
        }


@dataclass(slots=True)
class AnomalyDetectionReport:
    """Statistical summary and flagged bursts over a numeric telemetry series."""

    sample_size: int
    mean: float
    std_dev: float
    iqr_upper_fence: float
    anomalies: list[DetectedAnomaly] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_size": self.sample_size,
            "mean": round(self.mean, 3),
            "std_dev": round(self.std_dev, 3),
            "iqr_upper_fence": round(self.iqr_upper_fence, 3),
            "anomaly_count": len(self.anomalies),
            "anomalies": [a.to_dict() for a in self.anomalies],
        }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = (len(sorted_vals) - 1) * pct
    low = math.floor(pos)
    high = math.ceil(pos)
    if low == high:
        return sorted_vals[low]
    frac = pos - low
    return sorted_vals[low] + (sorted_vals[high] - sorted_vals[low]) * frac


class BurstAnomalyDetector:
    """Detects abnormal submission volume or suspicion spikes using Z-score and IQR."""

    def __init__(self, *, z_threshold: float = 2.0, iqr_multiplier: float = 1.5) -> None:
        self.z_threshold = z_threshold
        self.iqr_multiplier = iqr_multiplier

    def detect(self, points: list[TimeSeriesPoint]) -> AnomalyDetectionReport:
        if len(points) < 3:
            mean_v = sum(p.value for p in points) / len(points) if points else 0.0
            return AnomalyDetectionReport(
                sample_size=len(points),
                mean=mean_v,
                std_dev=0.0,
                iqr_upper_fence=mean_v,
            )

        vals = [float(p.value) for p in points]
        mean_v = sum(vals) / len(vals)
        variance = sum((v - mean_v) ** 2 for v in vals) / len(vals)
        std_v = math.sqrt(variance)

        sorted_vals = sorted(vals)
        q1 = _percentile(sorted_vals, 0.25)
        q3 = _percentile(sorted_vals, 0.75)
        iqr = q3 - q1
        upper_fence = q3 + self.iqr_multiplier * iqr

        anomalies: list[DetectedAnomaly] = []
        for p in points:
            z = (p.value - mean_v) / std_v if std_v > 1e-9 else 0.0
            is_z = z >= self.z_threshold
            is_iqr = p.value > upper_fence and p.value > mean_v
            if is_z or is_iqr:
                method = "both" if (is_z and is_iqr) else ("z_score" if is_z else "iqr_fence")
                anomalies.append(
                    DetectedAnomaly(
                        label=p.label,
                        value=p.value,
                        z_score=round(z, 3),
                        method=method,
                    )
                )

        return AnomalyDetectionReport(
            sample_size=len(points),
            mean=round(mean_v, 3),
            std_dev=round(std_v, 3),
            iqr_upper_fence=round(upper_fence, 3),
            anomalies=anomalies,
        )

"""Unit tests for Phase 65 Z-score & IQR burst anomaly detector."""

from __future__ import annotations

from truthlens.analytics.anomaly_detector import BurstAnomalyDetector, TimeSeriesPoint


def test_burst_anomaly_detector_flags_outlier_spike() -> None:
    detector = BurstAnomalyDetector(z_threshold=2.0)
    series = [
        TimeSeriesPoint("2026-06-01", 10.0),
        TimeSeriesPoint("2026-06-02", 12.0),
        TimeSeriesPoint("2026-06-03", 11.0),
        TimeSeriesPoint("2026-06-04", 9.0),
        TimeSeriesPoint("2026-06-05", 10.0),
        TimeSeriesPoint("2026-06-06", 11.0),
        TimeSeriesPoint("2026-06-07", 58.0),
    ]
    rep = detector.detect(series)
    assert rep.sample_size == 7
    assert len(rep.anomalies) == 1
    assert rep.anomalies[0].label == "2026-06-07"
    assert rep.anomalies[0].method == "both"
    assert rep.to_dict()["anomaly_count"] == 1
    assert detector.detect([TimeSeriesPoint("d1", 5.0)]).anomalies == []

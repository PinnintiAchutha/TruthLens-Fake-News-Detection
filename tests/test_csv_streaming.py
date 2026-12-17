"""Unit tests for Phase 96 streaming formula-safe CSV exporter."""

from __future__ import annotations

from truthlens.reports.csv_streaming import render_sanitized_csv_text, stream_sanitized_csv


def test_streaming_csv_neutralizes_formula_injection() -> None:
    chunks = list(
        stream_sanitized_csv(
            headers=["id", "title", "formula"],
            rows=[
                [1, "Normal Title", "=CMD|' /C calc'!A0"],
                [2, "+HYPERLINK(\"http://evil\")", "@SUM(1,1)"],
            ],
        )
    )
    assert len(chunks) == 3
    full = render_sanitized_csv_text(
        headers=["id", "title", "formula"],
        rows=[[1, "Normal Title", "=CMD|' /C calc'!A0"]],
    )
    assert "'=CMD" in full
    assert "\n" in full
